<#
.SYNOPSIS
    Skrip Terpadu Satu-Kali-Jalan Akuisisi RAM & Minimal Targeted Disk Image (.img ext4) untuk 2 VM (LMS-VM & DB-VM)
    Output disimpan otomatis ke D:\forensik dan siap dibuka langsung di Autopsy sebagai Disk Image.

.DESCRIPTION
    Mengikuti NIST SP 800-61 Rev. 3 [RS.MA]:
      1. Order of Volatility: Akuisisi RAM (.lime.gz via avml di /dev/shm) terlebih dahulu, lalu Disk.
      2. Minimal Targeted Ext4 Disk Image (.img): Hanya mengumpulkan log & artefak forensik penting
         (Nginx, ModSecurity, Auditd, Syslog/BashTrap, UFW, Suricata, Wazuh FIM diff, MariaDB Audit,
         PostgreSQL pglog, konfigurasi aplikasi, cron, dan /tmp) ke dalam citra filesystem ext4 kecil (~80-250 MB)
         yang langsung terbaca oleh Autopsy (Add Data Source -> Disk Image or VM File).
      3. Otomatis mendeteksi apakah DB-VM dapat diakses langsung atau melalui LMS-VM (ProxyJump).
      4. Menyimpan hasil asli ke D:\forensik\<Kasus>\Master\ (Read-Only + SHA256SUMS.txt + FORM_COC.md),
         menyalin & memverifikasi hash ganda di WorkingCopy\, serta mengekstrak .img siap pakai untuk Autopsy.

.EXAMPLE
    .\akuisisi_forensik_2vm_autopsy.ps1
    .\akuisisi_forensik_2vm_autopsy.ps1 -LmsHost "10.10.202.140" -LmsUser "vm1" -DbHost "10.10.0.3" -DbUser "vm1"
#>

[CmdletBinding()]
param(
    [string]$OutputRoot = "D:\forensik",
    [string]$CaseName = "PKL-K11-XYZ-01",
    [string]$Examiner = "Alfian Reo Cokro Efendi",

    [string]$LmsHost = "",
    [string]$LmsUser = "vm1",
    [int]$LmsPort = 22,

    [string]$DbHost = "",
    [string]$DbUser = "vm1",
    [int]$DbPort = 22,

    [string]$AvmlLocalPath = "$PSScriptRoot\avml",
    [int]$MaxSingleLogMB = 60
)

$ErrorActionPreference = "Stop"

function Read-PlainPassword {
    param([string]$PromptText)
    $sec = Read-Host -Prompt $PromptText -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Test-TcpPortQuick {
    param([string]$HostAddr, [int]$Port, [int]$TimeoutMs = 2000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostAddr, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return $false
        }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Ensure-LocalSshKey {
    $privKey = Join-Path $env:USERPROFILE ".ssh\id_ed25519"
    $pubKey = "$privKey.pub"
    if (-not (Test-Path $pubKey)) {
        $sshDir = Split-Path $privKey -Parent
        New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
        Write-Host "  [INFO] Membuat SSH key lokal id_ed25519..." -ForegroundColor Yellow
        & cmd.exe /c "ssh-keygen.exe -t ed25519 -N """" -f ""$privKey""" | Out-Null
    }
    return $pubKey
}

function Ensure-SshKeyAuth {
    param(
        [string]$Target,
        [int]$Port,
        [string]$ProxyJumpTarget = ""
    )
    $baseOpts = @("-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=6", "-p", "$Port")
    if ($ProxyJumpTarget) { $baseOpts += @("-J", $ProxyJumpTarget) }

    $test = & ssh.exe @baseOpts $Target "echo KEY_OK" 2>$null
    if ($LASTEXITCODE -eq 0 -and ($test -match "KEY_OK")) {
        Write-Host "  [OK] Autentikasi SSH key siap untuk $Target" -ForegroundColor Green
        return
    }

    $pubKeyPath = Ensure-LocalSshKey
    $pubB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes((Get-Content -Raw $pubKeyPath).Trim()))
    Write-Host "  [INFO] Memasang SSH public key ke $Target (masukkan password SSH sekali)..." -ForegroundColor Yellow

    $installCmd = "mkdir -p ~/.ssh && chmod 700 ~/.ssh && PK=`$(echo $pubB64 | base64 -d) && (grep -qxF ""`$PK"" ~/.ssh/authorized_keys 2>/dev/null || echo ""`$PK"" >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys"
    $interactiveOpts = @("-o", "StrictHostKeyChecking=accept-new", "-p", "$Port")
    if ($ProxyJumpTarget) { $interactiveOpts += @("-J", $ProxyJumpTarget) }

    & ssh.exe @interactiveOpts $Target $installCmd
    if ($LASTEXITCODE -ne 0) {
        throw "Gagal memasang SSH key ke $Target."
    }
    Write-Host "  [OK] SSH key berhasil dipasang pada $Target." -ForegroundColor Green
}

function Invoke-RemoteRootText {
    param(
        [string]$Target,
        [int]$Port,
        [string]$BashScript,
        [string]$SudoPassword,
        [string]$ProxyJumpTarget = ""
    )
    $lfScript = $BashScript -replace "`r`n", "`n"
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($lfScript))
    $remoteCmd = "sudo -S -p '' bash -c 'echo $b64 | base64 -d | bash'"

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "ssh.exe"
    $argsList = @("-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-p", "$Port")
    if ($ProxyJumpTarget) { $argsList += @("-J", $ProxyJumpTarget) }
    $argsList += @($Target, $remoteCmd)
    $psi.Arguments = ($argsList | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join " "
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($SudoPassword -ne "") {
        $proc.StandardInput.Write($SudoPassword + "`n")
    }
    $proc.StandardInput.Close()

    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Stdout   = $stdout.Trim()
        Stderr   = $stderr.Trim()
    }
}

function Invoke-RemoteRootBinaryStream {
    param(
        [string]$Target,
        [int]$Port,
        [string]$BashScript,
        [string]$OutputPath,
        [string]$SudoPassword,
        [string]$ProxyJumpTarget = ""
    )
    $lfScript = $BashScript -replace "`r`n", "`n"
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($lfScript))
    $remoteCmd = "sudo -S -p '' bash -c 'echo $b64 | base64 -d | bash'"

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "ssh.exe"
    $argsList = @("-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-p", "$Port")
    if ($ProxyJumpTarget) { $argsList += @("-J", $ProxyJumpTarget) }
    $argsList += @($Target, $remoteCmd)
    $psi.Arguments = ($argsList | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    }) -join " "
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $errTask = $proc.StandardError.ReadToEndAsync()

    if ($SudoPassword -ne "") {
        $proc.StandardInput.Write($SudoPassword + "`n")
    }
    $proc.StandardInput.Close()

    $fs = [System.IO.File]::Create($OutputPath)
    try {
        $proc.StandardOutput.BaseStream.CopyTo($fs)
    } finally {
        $fs.Close()
    }
    $proc.WaitForExit()
    $stderr = $errTask.GetAwaiter().GetResult()

    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Stderr   = $stderr.Trim()
    }
}

function Expand-GzipFile {
    param([string]$GzipPath, [string]$DestinationPath)
    $inStream = [System.IO.File]::OpenRead($GzipPath)
    try {
        $gzStream = New-Object System.IO.Compression.GZipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $outStream = [System.IO.File]::Create($DestinationPath)
            try {
                $gzStream.CopyTo($outStream)
            } finally {
                $outStream.Close()
            }
        } finally {
            $gzStream.Close()
        }
    } finally {
        $inStream.Close()
    }
}

function Ensure-LocalAvmlBinary {
    param([string]$LocalPath)
    if (Test-Path $LocalPath) {
        return $true
    }
    try {
        Write-Host "  [INFO] Binary 'avml' lokal belum ada. Mencoba mengunduh rilis resmi Microsoft AVML (~7 MB)..." -ForegroundColor Yellow
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri "https://github.com/microsoft/avml/releases/latest/download/avml" -OutFile $LocalPath -TimeoutSec 12 -UseBasicParsing
        if ((Test-Path $LocalPath) -and ((Get-Item $LocalPath).Length -gt 1000000)) {
            Write-Host "  [OK] Binary 'avml' berhasil diunduh ke $LocalPath" -ForegroundColor Green
            return $true
        }
    } catch {
        Remove-Item $LocalPath -ErrorAction SilentlyContinue
        Write-Host "  [INFO] Unduh otomatis avml dilewati (jaringan lab offline). Akan cek avml di VM atau fallback volatile memory snapshot." -ForegroundColor Yellow
    }
    return $false
}

function Acquire-VmRam {
    param(
        [string]$VmLabel,
        [string]$EvdPrefix,
        [string]$Target,
        [int]$Port,
        [string]$ProxyJumpTarget,
        [string]$SudoPassword,
        [string]$MasterDir,
        [string]$AvmlLocalPath
    )
    Write-Host "  [1/2] Akuisisi RAM $VmLabel (Order of Volatility)..." -ForegroundColor Yellow
    $timeWib = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss WIB")

    $check = Invoke-RemoteRootText -Target $Target -Port $Port -ProxyJumpTarget $ProxyJumpTarget `
        -SudoPassword $SudoPassword -BashScript "command -v avml 2>/dev/null || true"

    $remoteAvml = $check.Stdout.Trim()
    $uploadedToShm = $false

    if (-not $remoteAvml -and (Test-Path $AvmlLocalPath)) {
        Write-Host "  [INFO] Mengunggah avml ke /dev/shm/avml (tmpfs RAM, tidak menyentuh disk target)..."
        $scpOpts = @("-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-P", "$Port")
        if ($ProxyJumpTarget) { $scpOpts += @("-J", $ProxyJumpTarget) }
        & scp.exe @scpOpts $AvmlLocalPath "${Target}:/dev/shm/avml"
        if ($LASTEXITCODE -eq 0) {
            $remoteAvml = "/dev/shm/avml"
            $uploadedToShm = $true
        }
    }

    if ($remoteAvml) {
        $ramFile = "$VmLabel-ram.lime.gz"
        $ramPath = Join-Path $MasterDir $ramFile
        $cleanupFlag = if ($uploadedToShm) { "yes" } else { "no" }
        $ramScript = @'
set -uo pipefail
exec 3>&1
exec 1>&2
chmod +x '__AVML__' 2>/dev/null || true
'__AVML__' /dev/stdout | gzip -1 -c >&3
RC=${PIPESTATUS[0]}
if [ '__CLEANUP__' = 'yes' ]; then rm -f /dev/shm/avml; fi
exit $RC
'@.Replace('__AVML__', $remoteAvml).Replace('__CLEANUP__', $cleanupFlag)
        $res = Invoke-RemoteRootBinaryStream -Target $Target -Port $Port -ProxyJumpTarget $ProxyJumpTarget `
            -SudoPassword $SudoPassword -BashScript $ramScript -OutputPath $ramPath
        if ($res.ExitCode -eq 0 -and (Test-Path $ramPath) -and ((Get-Item $ramPath).Length -gt 4096)) {
            $mb = [math]::Round((Get-Item $ramPath).Length / 1MB, 2)
            Write-Host "  [OK] Dump RAM LiME tersimpan: $ramFile ($mb MB)" -ForegroundColor Green
            return [PSCustomObject]@{
                EvidenceId = "EVD-RAM-$EvdPrefix"
                TimeWib    = $timeWib
                Host       = $VmLabel
                FileName   = $ramFile
                Path       = $ramPath
                IsDiskImg  = $false
            }
        }
        Remove-Item $ramPath -ErrorAction SilentlyContinue
        Write-Host "  [WARN] Dump avml gagal ($($res.Stderr)), beralih ke volatile memory snapshot..." -ForegroundColor Yellow
    }

    # Fallback apabila lingkungan offline tanpa binary avml: snapshot memori proses & koneksi volatil
    $fallbackFile = "$VmLabel-ram-volatile.tar.gz"
    $fallbackPath = Join-Path $MasterDir $fallbackFile
    $fbScript = @'
set -uo pipefail
exec 3>&1
exec 1>&2
TMPV="/dev/shm/vol_$$"
mkdir -p "$TMPV/proc_snap"
date -R > "$TMPV/timestamp.txt"
cat /proc/meminfo > "$TMPV/meminfo.txt" 2>&1 || true
cat /proc/modules > "$TMPV/modules.txt" 2>&1 || true
ps auxefww > "$TMPV/ps_auxefww.txt" 2>&1 || true
ss -tulnap > "$TMPV/ss_tulnap.txt" 2>&1 || true
lsof -nP -i > "$TMPV/lsof_net.txt" 2>&1 || true
for p in /proc/[0-9]*; do
  pid=$(basename "$p")
  mkdir -p "$TMPV/proc_snap/$pid"
  tr '\0' ' ' < "$p/cmdline" > "$TMPV/proc_snap/$pid/cmdline.txt" 2>/dev/null || true
  tr '\0' '\n' < "$p/environ" > "$TMPV/proc_snap/$pid/environ.txt" 2>/dev/null || true
  cat "$p/maps" > "$TMPV/proc_snap/$pid/maps.txt" 2>/dev/null || true
  ls -la "$p/fd" > "$TMPV/proc_snap/$pid/fd.txt" 2>/dev/null || true
  readlink "$p/exe" > "$TMPV/proc_snap/$pid/exe.txt" 2>/dev/null || true
  readlink "$p/cwd" > "$TMPV/proc_snap/$pid/cwd.txt" 2>/dev/null || true
done
tar -czf - -C "$TMPV" . >&3
rm -rf "$TMPV"
'@
    $resFb = Invoke-RemoteRootBinaryStream -Target $Target -Port $Port -ProxyJumpTarget $ProxyJumpTarget `
        -SudoPassword $SudoPassword -BashScript $fbScript -OutputPath $fallbackPath
    if ($resFb.ExitCode -ne 0 -or -not (Test-Path $fallbackPath) -or ((Get-Item $fallbackPath).Length -eq 0)) {
        throw "Gagal mengakuisisi memori volatil pada ${VmLabel}: $($resFb.Stderr)"
    }
    $mbFb = [math]::Round((Get-Item $fallbackPath).Length / 1MB, 2)
    Write-Host "  [OK] Snapshot memori volatil (/proc, proses, soket) tersimpan: $fallbackFile ($mbFb MB)" -ForegroundColor Green
    return [PSCustomObject]@{
        EvidenceId = "EVD-RAM-$EvdPrefix"
        TimeWib    = $timeWib
        Host       = $VmLabel
        FileName   = $fallbackFile
        Path       = $fallbackPath
        IsDiskImg  = $false
    }
}

function Acquire-VmTargetedExt4Disk {
    param(
        [string]$VmLabel,
        [ValidateSet("LMS", "DB")]
        [string]$Role,
        [string]$EvdPrefix,
        [string]$Target,
        [int]$Port,
        [string]$ProxyJumpTarget,
        [string]$SudoPassword,
        [string]$MasterDir,
        [int]$MaxLogMB
    )
    Write-Host "  [2/2] Membangun & mengakuisisi Minimal Targeted Ext4 Disk Image ($VmLabel) untuk Autopsy..." -ForegroundColor Yellow
    $timeWib = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss WIB")

    $roleSpecificBlock = if ($Role -eq "LMS") {
@'
# --- A. Telemetri Web, WAF ModSecurity, Suricata, Auditd, Wazuh FIM (LMS-VM) ---
for d in /srv/lms/nginx /srv/lms/modsec /var/log/nginx /var/log/lms-web /var/log/audit /var/ossec/queue/diff /var/ossec/etc /etc/audit /etc/ufw /var/spool/cron /etc/cron.d /etc/crontab; do
  copy_path_capped "$d" "$STAGE/host_fs"
done
for f in /var/log/auth.log* /var/log/syslog* /var/log/ufw.log* /var/log/kern.log* /var/log/modsec* /var/log/lms* /var/ossec/logs/ossec.log* /srv/lms/docker-compose* /srv/lms/.env /home/*/.bash_history /root/.bash_history /etc/bash.bashrc /etc/profile; do
  for item in $f; do
    [ -e "$item" ] && copy_path_capped "$item" "$STAGE/host_fs"
  done
done

# Suricata: simpan fast.log penuh + filter alert & ekor eve.json agar ukuran tetap minimal namun seluruh alert IDS utuh
if [ -d /var/log/suricata ]; then
  mkdir -p "$STAGE/host_fs/var/log/suricata"
  for sf in /var/log/suricata/fast.log* /var/log/suricata/suricata.log*; do
    [ -e "$sf" ] && cp -a "$sf" "$STAGE/host_fs/var/log/suricata/" 2>/dev/null || true
  done
  if [ -f /var/log/suricata/eve.json ]; then
    EVE_SIZE=$(stat -c '%s' /var/log/suricata/eve.json 2>/dev/null || echo 0)
    if [ "$EVE_SIZE" -le "$MAX_BYTES" ]; then
      cp -a /var/log/suricata/eve.json "$STAGE/host_fs/var/log/suricata/eve.json"
    else
      grep '"event_type":"alert"' /var/log/suricata/eve.json > "$STAGE/host_fs/var/log/suricata/eve_alerts_only.json" 2>/dev/null || true
      tail -c "$MAX_BYTES" /var/log/suricata/eve.json > "$STAGE/host_fs/var/log/suricata/eve_tail.json" 2>/dev/null || true
    fi
  fi
fi

# File artefak kecil di /tmp host (<= 25 MB)
mkdir -p "$STAGE/host_fs/tmp"
ls -la --full-time /tmp > "$STAGE/00_forensic_triage/host_tmp_listing.txt" 2>&1 || true
find /tmp -maxdepth 2 -type f -size -25M -exec cp -a --parents {} "$STAGE/host_fs/" \; 2>/dev/null || true

# --- B. Artefak Container Docker (lms-frappe-1, MariaDB, Nginx/WAF jika container) ---
if command -v docker >/dev/null 2>&1; then
  docker ps -a > "$STAGE/00_forensic_triage/docker_ps.txt" 2>&1 || true

  FRAPPE_CID=$(docker ps -aqf "name=frappe" | head -n1)
  if [ -n "$FRAPPE_CID" ]; then
    CDIR="$STAGE/container_lms_frappe"
    mkdir -p "$CDIR/sites" "$CDIR/apps_lms" "$CDIR/logs" "$CDIR/tmp" "$CDIR/etc_shell"
    docker inspect "$FRAPPE_CID" > "$STAGE/00_forensic_triage/docker_inspect_frappe.json" 2>&1 || true
    docker diff "$FRAPPE_CID" > "$STAGE/00_forensic_triage/docker_diff_frappe.txt" 2>&1 || true
    docker logs --tail 30000 "$FRAPPE_CID" > "$STAGE/00_forensic_triage/docker_logs_frappe.txt" 2>&1 || true
    docker exec "$FRAPPE_CID" crontab -l > "$STAGE/00_forensic_triage/container_crontab_frappe.txt" 2>&1 || true
    docker exec -u root "$FRAPPE_CID" crontab -l > "$STAGE/00_forensic_triage/container_crontab_root.txt" 2>&1 || true
    docker exec "$FRAPPE_CID" id > "$STAGE/00_forensic_triage/container_id.txt" 2>&1 || true
    docker exec "$FRAPPE_CID" ls -la --full-time /tmp /home/frappe > "$STAGE/00_forensic_triage/container_tmp_and_home_stat.txt" 2>&1 || true

    # Konfigurasi site, file publik/privat kecil, log aplikasi, kode aplikasi LMS (tanpa node_modules/.git)
    docker cp "$FRAPPE_CID:/home/frappe/frappe-bench/sites/common_site_config.json" "$CDIR/sites/" 2>/dev/null || true
    for s in $(docker exec "$FRAPPE_CID" sh -c 'ls -1 /home/frappe/frappe-bench/sites' 2>/dev/null | grep -vE '^(assets|apps\.txt|apps\.json|common_site_config\.json)$'); do
      mkdir -p "$CDIR/sites/$s"
      docker cp "$FRAPPE_CID:/home/frappe/frappe-bench/sites/$s/site_config.json" "$CDIR/sites/$s/" 2>/dev/null || true
      docker cp "$FRAPPE_CID:/home/frappe/frappe-bench/sites/$s/public" "$CDIR/sites/$s/" 2>/dev/null || true
      docker cp "$FRAPPE_CID:/home/frappe/frappe-bench/sites/$s/private" "$CDIR/sites/$s/" 2>/dev/null || true
      docker exec "$FRAPPE_CID" sh -c "find /home/frappe/frappe-bench/sites/$s -maxdepth 2 -type f -name '*.txt'" 2>/dev/null | while read -r tf; do
        [ -n "$tf" ] && docker cp "$FRAPPE_CID:$tf" "$CDIR/sites/$s/" 2>/dev/null || true
      done
    done
    docker cp "$FRAPPE_CID:/home/frappe/frappe-bench/sites/assets/files" "$CDIR/sites/assets_files" 2>/dev/null || true
    docker cp "$FRAPPE_CID:/home/frappe/frappe-bench/logs/." "$CDIR/logs/" 2>/dev/null || true

    # Kode sumber modul lms (tanpa .git / __pycache__ / node_modules) untuk verifikasi root cause di Autopsy
    docker exec "$FRAPPE_CID" tar -cf - --exclude='.git' --exclude='__pycache__' --exclude='node_modules' \
      -C /home/frappe/frappe-bench/apps/lms lms 2>/dev/null | tar -xf - -C "$CDIR/apps_lms" 2>/dev/null || true

    # Riwayat shell, bash trap config, cron spool, dan file kecil di /tmp & /home/frappe dalam container
    for cf in /home/frappe/.bash_history /home/frappe/.bashrc /home/frappe/.profile /etc/bash.bashrc /etc/profile; do
      docker cp "$FRAPPE_CID:$cf" "$CDIR/etc_shell/" 2>/dev/null || true
    done
    docker cp "$FRAPPE_CID:/etc/profile.d" "$CDIR/etc_shell/profile.d" 2>/dev/null || true
    docker cp "$FRAPPE_CID:/var/spool/cron" "$CDIR/etc_shell/cron_spool" 2>/dev/null || true
    docker exec "$FRAPPE_CID" sh -c 'find /tmp /home/frappe -maxdepth 2 -type f -size -25M' 2>/dev/null | while read -r fpath; do
      [ -n "$fpath" ] && docker cp "$FRAPPE_CID:$fpath" "$CDIR/tmp/" 2>/dev/null || true
    done
  fi

  # MariaDB Container: server_audit.log + ringkasan tabel tabUser/__Auth
  MDB_CID=$(docker ps -aqf "name=mariadb" | head -n1)
  if [ -n "$MDB_CID" ]; then
    MDIR="$STAGE/container_lms_mariadb"
    mkdir -p "$MDIR"
    docker logs --tail 10000 "$MDB_CID" > "$MDIR/docker_logs_mariadb.txt" 2>&1 || true
    docker cp "$MDB_CID:/etc/mysql" "$MDIR/etc_mysql" 2>/dev/null || true
    docker exec "$MDB_CID" sh -c 'find /var/log /var/lib/mysql /tmp -maxdepth 3 -type f \( -name "*audit*" -o -name "*.err" -o -name "general*.log" \)' 2>/dev/null | while read -r mf; do
      [ -n "$mf" ] && docker cp "$MDB_CID:$mf" "$MDIR/" 2>/dev/null || true
    done
    # Snapshot status akun tabUser untuk pencocokan bukti penghapusan/dump di Autopsy
    docker exec "$MDB_CID" sh -c '
      MCMD=""
      if mariadb -u root -e "SELECT 1" >/dev/null 2>&1; then MCMD="mariadb -u root"
      elif [ -n "${MARIADB_ROOT_PASSWORD:-}" ]; then MCMD="mariadb -u root -p$MARIADB_ROOT_PASSWORD"
      elif [ -n "${MYSQL_ROOT_PASSWORD:-}" ]; then MCMD="mariadb -u root -p$MYSQL_ROOT_PASSWORD"; fi
      if [ -n "$MCMD" ]; then
        $MCMD -e "SHOW VARIABLES LIKE \"server_audit%\"; SHOW DATABASES;"
        DBN=$($MCMD -N -B -e "SHOW DATABASES;" | grep "^_" | head -n1)
        if [ -n "$DBN" ]; then
          echo "=== DB: $DBN ==="
          $MCMD "$DBN" -e "SELECT COUNT(*) AS total_tabUser FROM tabUser; SELECT name, email, enabled, modified FROM tabUser LIMIT 100;"
        fi
      fi
    ' > "$MDIR/mariadb_forensic_summary.txt" 2>&1 || true
  fi
fi
'@
    } else {
@'
# --- A. Telemetri PostgreSQL (pglog), Konfigurasi, Auditd, UFW & Wazuh FIM (DB-VM) ---
for d in /var/log/postgresql /etc/postgresql /var/log/audit /var/ossec/queue/diff /var/ossec/etc /etc/audit /etc/ufw /var/spool/cron /etc/cron.d /etc/crontab; do
  copy_path_capped "$d" "$STAGE/host_fs"
done
for f in /var/log/auth.log* /var/log/syslog* /var/log/ufw.log* /var/log/kern.log* /var/ossec/logs/ossec.log* /home/*/.bash_history /root/.bash_history /etc/bash.bashrc /etc/profile; do
  for item in $f; do
    [ -e "$item" ] && copy_path_capped "$item" "$STAGE/host_fs"
  done
done

# Deteksi direktori log aktif PostgreSQL apabila berada di /var/lib/postgresql/*/main/log
if command -v psql >/dev/null 2>&1; then
  PGLOG_DIR=$(su - postgres -c "psql -t -A -c 'SHOW log_directory;'" 2>/dev/null || true)
  PGDATA_DIR=$(su - postgres -c "psql -t -A -c 'SHOW data_directory;'" 2>/dev/null || true)
  if [ -n "$PGLOG_DIR" ]; then
    case "$PGLOG_DIR" in
      /*) FULL_PGLOG="$PGLOG_DIR" ;;
      *)  FULL_PGLOG="$PGDATA_DIR/$PGLOG_DIR" ;;
    esac
    [ -d "$FULL_PGLOG" ] && copy_path_capped "$FULL_PGLOG" "$STAGE/host_fs"
  fi

  # Snapshot statistik tabel skylearn_corp (n_live_tup, n_dead_tup, jumlah baris pasca-insiden)
  su - postgres -c '
    psql -c "\l+"
    psql -c "SHOW log_statement; SHOW log_connections; SHOW log_line_prefix;"
    if psql -lqt | cut -d \| -f 1 | grep -qw skylearn_corp; then
      echo "=== SKYLEARN_CORP TABLES & STATS ==="
      psql -d skylearn_corp -c "\dt+"
      psql -d skylearn_corp -c "SELECT relname, n_live_tup, n_dead_tup, tup_inserted, tup_updated, tup_deleted, last_vacuum, last_analyze FROM pg_stat_user_tables ORDER BY relname;"
      for tbl in mahasiswa nilai_akademik dosen; do
        psql -d skylearn_corp -c "SELECT '\''$tbl'\'' AS tabel, COUNT(*) AS sisa_baris FROM $tbl;" 2>/dev/null || true
      done
    fi
  ' > "$STAGE/00_forensic_triage/postgresql_forensic_summary.txt" 2>&1 || true
fi

mkdir -p "$STAGE/host_fs/tmp"
ls -la --full-time /tmp > "$STAGE/00_forensic_triage/host_tmp_listing.txt" 2>&1 || true
find /tmp -maxdepth 2 -type f -size -25M -exec cp -a --parents {} "$STAGE/host_fs/" \; 2>/dev/null || true
'@
    }

    $maxBytesVal = [int64]$MaxLogMB * 1024 * 1024
    $diskScript = @'
set -uo pipefail
exec 3>&1
exec 1>&2

MAX_BYTES=__MAX_BYTES__
WORK_BASE="/tmp/evd_build_$$"
STAGE="$WORK_BASE/root"
mkdir -p "$STAGE/00_forensic_triage" "$STAGE/host_fs"

copy_path_capped() {
  local src="$1"
  local dst_root="$2"
  [ -e "$src" ] || return 0
  if [ -d "$src" ]; then
    find "$src" -maxdepth 4 -type f 2>/dev/null | while read -r f; do
      copy_path_capped "$f" "$dst_root"
    done
  elif [ -f "$src" ]; then
    local fsize
    fsize=$(stat -c '%s' "$src" 2>/dev/null || echo 0)
    local dest_dir="$dst_root$(dirname "$src")"
    mkdir -p "$dest_dir"
    if [ "$fsize" -le "$MAX_BYTES" ]; then
      cp -a "$src" "$dest_dir/" 2>/dev/null || true
    else
      tail -c "$MAX_BYTES" "$src" > "$dest_dir/$(basename "$src")" 2>/dev/null || true
      touch -r "$src" "$dest_dir/$(basename "$src")" 2>/dev/null || true
    fi
  fi
}

# Metadata dasar host
{
  echo "=== WAKTU AKUISISI CSIRT (WIB) ==="
  TZ='Asia/Jakarta' date
  echo "=== HOSTNAME & KERNEL ==="
  hostname; uname -a; uptime
  echo "=== NETWORK INTERFACES ==="
  ip a
  echo "=== ACTIVE SOCKETS ==="
  ss -tulnap
  echo "=== RUNNING PROCESSES ==="
  ps auxefww
  echo "=== UFW & IPTABLES ==="
  ufw status numbered 2>&1 || true
  iptables -L -n -v 2>&1 || true
} > "$STAGE/00_forensic_triage/00_host_overview.txt" 2>&1

__ROLE_SPECIFIC_BLOCK__

# Hitung ukuran image ext4 minimal (ukuran data + 35% + 48 MB overhead filesystem ext4)
USED_MB=$(du -sm "$STAGE" | awk '{print $1}')
IMG_MB=$(( USED_MB + (USED_MB / 3) + 48 ))
if [ "$IMG_MB" -lt 64 ]; then IMG_MB=64; fi

SHM_FREE_MB=$(df -Pm /dev/shm 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
if [ "$SHM_FREE_MB" -gt "$(( IMG_MB + 64 ))" ]; then
  IMG_PATH="/dev/shm/__VMLABEL__-targeted-disk.img"
else
  IMG_PATH="$WORK_BASE/__VMLABEL__-targeted-disk.img"
fi

echo "[REMOTE] Ukuran artefak terpilih: ${USED_MB} MB -> Membuat citra ext4 ${IMG_MB} MB..."
if ! mke2fs -t ext4 -q -F -L "__VMLABEL___EVD" -d "$STAGE" "$IMG_PATH" "${IMG_MB}M" 2>/dev/null; then
  truncate -s "${IMG_MB}M" "$IMG_PATH"
  mkfs.ext4 -q -F -L "__VMLABEL___EVD" "$IMG_PATH"
  MNT_DIR="$WORK_BASE/mnt"
  mkdir -p "$MNT_DIR"
  mount -o loop "$IMG_PATH" "$MNT_DIR"
  cp -a "$STAGE/." "$MNT_DIR/"
  sync
  umount "$MNT_DIR"
fi

gzip -1 -c "$IMG_PATH" >&3
rm -f "$IMG_PATH"
rm -rf "$WORK_BASE"
'@.Replace('__MAX_BYTES__', "$maxBytesVal").Replace('__ROLE_SPECIFIC_BLOCK__', $roleSpecificBlock).Replace('__VMLABEL__', $VmLabel)

    $gzFile = "$VmLabel-targeted-disk.img.gz"
    $gzPath = Join-Path $MasterDir $gzFile
    $res = Invoke-RemoteRootBinaryStream -Target $Target -Port $Port -ProxyJumpTarget $ProxyJumpTarget `
        -SudoPassword $SudoPassword -BashScript $diskScript -OutputPath $gzPath
    if ($res.ExitCode -ne 0 -or -not (Test-Path $gzPath) -or ((Get-Item $gzPath).Length -lt 4096)) {
        throw "Gagal membangun/mengakuisisi citra disk minimal $VmLabel : $($res.Stderr)"
    }
    if ($res.Stderr) {
        Write-Host "  $($res.Stderr)" -ForegroundColor DarkGray
    }
    $mb = [math]::Round((Get-Item $gzPath).Length / 1MB, 2)
    Write-Host "  [OK] Citra disk ext4 minimal tersimpan: $gzFile ($mb MB terkompresi)" -ForegroundColor Green
    return [PSCustomObject]@{
        EvidenceId = "EVD-DISK-$EvdPrefix"
        TimeWib    = $timeWib
        Host       = $VmLabel
        FileName   = $gzFile
        Path       = $gzPath
        IsDiskImg  = $true
    }
}

# ==============================================================================
# PERSIAPAN INPUT & DIREKTORI TUJUAN (D:\forensik)
# ==============================================================================
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  AKUISISI FORENSIK TERPADU 2 VM (RAM & MINIMAL EXT4 DISK)" -ForegroundColor Cyan
Write-Host "  Target Direktori Output: $OutputRoot" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

$driveRoot = [System.IO.Path]::GetPathRoot($OutputRoot)
if (-not (Test-Path $driveRoot)) {
    throw "Drive '$driveRoot' belum ditemukan di sistem ini. Pasang drive/partisi '$driveRoot' terlebih dahulu agar hasil dapat disimpan ke '$OutputRoot'."
}

if (-not $LmsHost) {
    $inpLms = Read-Host "Masukkan IP LMS-VM (tekan Enter untuk default 10.10.202.140)"
    $LmsHost = if ($inpLms.Trim()) { $inpLms.Trim() } else { "10.10.202.140" }
}
if (-not $DbHost) {
    $inpDb = Read-Host "Masukkan IP DB-VM (tekan Enter untuk default 10.10.0.3)"
    $DbHost = if ($inpDb.Trim()) { $inpDb.Trim() } else { "10.10.0.3" }
}

$ts = (Get-Date).ToString("yyyyMMdd_HHmmss")
$caseDir = Join-Path $OutputRoot "Bukti_Kasus_${CaseName}_$ts"
$masterDir = Join-Path $caseDir "Master"
$workDir = Join-Path $caseDir "WorkingCopy"
New-Item -ItemType Directory -Force -Path $masterDir, $workDir | Out-Null
Write-Host "  [OK] Direktori bukti dibuat: $caseDir" -ForegroundColor Green

Ensure-LocalAvmlBinary -LocalPath $AvmlLocalPath | Out-Null

# ==============================================================================
# KONEKSI & VERIFIKASI SUDO KEDUA VM DI AWAL (AGAR SEKALI JALAN TANPA JEDA)
# ==============================================================================
$lmsTarget = "$LmsUser@$LmsHost"
Write-Host "`n[SETUP 1/2] Menyiapkan koneksi ke LMS-VM ($lmsTarget)..." -ForegroundColor Cyan
Ensure-SshKeyAuth -Target $lmsTarget -Port $LmsPort
$lmsSudoPw = Read-PlainPassword -Prompt "Masukkan password sudo untuk $lmsTarget (Enter jika passwordless)"
$chk1 = Invoke-RemoteRootText -Target $lmsTarget -Port $LmsPort -SudoPassword $lmsSudoPw -BashScript "id -u"
if ($chk1.ExitCode -ne 0 -or $chk1.Stdout -ne "0") {
    throw "Verifikasi sudo gagal pada $lmsTarget : $($chk1.Stderr)"
}
Write-Host "  [OK] Sudo LMS-VM valid." -ForegroundColor Green

$dbTarget = "$DbUser@$DbHost"
$dbJump = ""
Write-Host "`n[SETUP 2/2] Menyiapkan koneksi ke DB-VM ($dbTarget)..." -ForegroundColor Cyan
if (Test-TcpPortQuick -HostAddr $DbHost -Port $DbPort -TimeoutMs 2000) {
    Write-Host "  [INFO] DB-VM terjangkau langsung dari Windows."
} else {
    $dbJump = "${LmsUser}@${LmsHost}:${LmsPort}"
    Write-Host "  [INFO] DB-VM berada di jaringan internal -> otomatis melalui ProxyJump ($dbJump)." -ForegroundColor Yellow
}
Ensure-SshKeyAuth -Target $dbTarget -Port $DbPort -ProxyJumpTarget $dbJump
$dbSudoInput = Read-PlainPassword -Prompt "Masukkan password sudo untuk $dbTarget (tekan Enter jika SAMA dengan LMS-VM)"
$dbSudoPw = if ($dbSudoInput -ne "") { $dbSudoInput } else { $lmsSudoPw }
$chk2 = Invoke-RemoteRootText -Target $dbTarget -Port $DbPort -ProxyJumpTarget $dbJump -SudoPassword $dbSudoPw -BashScript "id -u"
if ($chk2.ExitCode -ne 0 -or $chk2.Stdout -ne "0") {
    throw "Verifikasi sudo gagal pada $dbTarget : $($chk2.Stderr)"
}
Write-Host "  [OK] Sudo DB-VM valid. Memulai akuisisi penuh kedua VM tanpa jeda..." -ForegroundColor Green

# ==============================================================================
# EKSEKUSI AKUISISI: LMS-VM1 LALU DB-VM (MASING-MASING RAM DULU, BARU DISK)
# ==============================================================================
$evidenceList = @()

Write-Host "`n==================== [VM 1/2] LMS-VM1 ====================" -ForegroundColor Cyan
$evidenceList += Acquire-VmRam -VmLabel "LMS-VM1" -EvdPrefix "01" -Target $lmsTarget -Port $LmsPort `
    -ProxyJumpTarget "" -SudoPassword $lmsSudoPw -MasterDir $masterDir -AvmlLocalPath $AvmlLocalPath
$evidenceList += Acquire-VmTargetedExt4Disk -VmLabel "LMS-VM1" -Role "LMS" -EvdPrefix "01" -Target $lmsTarget -Port $LmsPort `
    -ProxyJumpTarget "" -SudoPassword $lmsSudoPw -MasterDir $masterDir -MaxLogMB $MaxSingleLogMB

Write-Host "`n===================== [VM 2/2] DB-VM =====================" -ForegroundColor Cyan
$evidenceList += Acquire-VmRam -VmLabel "DB-VM" -EvdPrefix "02" -Target $dbTarget -Port $DbPort `
    -ProxyJumpTarget $dbJump -SudoPassword $dbSudoPw -MasterDir $masterDir -AvmlLocalPath $AvmlLocalPath
$evidenceList += Acquire-VmTargetedExt4Disk -VmLabel "DB-VM" -Role "DB" -EvdPrefix "02" -Target $dbTarget -Port $DbPort `
    -ProxyJumpTarget $dbJump -SudoPassword $dbSudoPw -MasterDir $masterDir -MaxLogMB $MaxSingleLogMB

# ==============================================================================
# VERIFIKASI HASH SHA-256 GANDA, EKSTRAKSI .IMG AUTOPSY, FORM CoC & READ-ONLY
# ==============================================================================
Write-Host "`n================ VERIFIKASI HASH & PERSIAPAN AUTOPSY ================" -ForegroundColor Cyan
$shaLines = @()
$cocRows = @()
$autopsyImgs = @()

foreach ($ev in $evidenceList) {
    $mHash = (Get-FileHash -Algorithm SHA256 -Path $ev.Path).Hash.ToLower()
    $wPath = Join-Path $workDir $ev.FileName
    Copy-Item -Path $ev.Path -Destination $wPath -Force
    $wHash = (Get-FileHash -Algorithm SHA256 -Path $wPath).Hash.ToLower()
    $bytes = (Get-Item $ev.Path).Length
    $status = if ($mHash -eq $wHash) { "COCOK" } else { "TIDAK COCOK" }

    Write-Host ("  [{0}] {1} ({2} MB) | SHA256: {3}" -f $status, $ev.FileName, [math]::Round($bytes / 1MB, 2), $mHash) `
        -ForegroundColor $(if ($status -eq "COCOK") { "Green" } else { "Red" })
    if ($status -ne "COCOK") {
        throw "Integritas SHA-256 gagal pada $($ev.FileName)!"
    }

    $shaLines += "$mHash  $($ev.FileName)"
    $cocRows += "| $($ev.EvidenceId) | $($ev.TimeWib) | $Examiner | $($ev.Host) | $($ev.FileName) | $bytes | $mHash | $status |"

    # Dekompresi citra disk .img di WorkingCopy agar langsung dapat dibuka di Autopsy sebagai Disk Image
    if ($ev.IsDiskImg) {
        $rawImgName = $ev.FileName -replace '\.gz$', ''
        $rawImgPath = Join-Path $workDir $rawImgName
        Write-Host "  [AUTOPSY] Mengekstrak $rawImgName di WorkingCopy\..." -ForegroundColor Yellow
        Expand-GzipFile -GzipPath $wPath -DestinationPath $rawImgPath
        $rawImgHash = (Get-FileHash -Algorithm SHA256 -Path $rawImgPath).Hash.ToLower()
        $autopsyImgs += [PSCustomObject]@{ Name = $rawImgName; Path = $rawImgPath; Sha256 = $rawImgHash }
        Write-Host "  [OK] Siap dibuka di Autopsy: $rawImgPath (SHA256: $rawImgHash)" -ForegroundColor Green
    }
}

$shaFile = Join-Path $masterDir "SHA256SUMS.txt"
$shaLines | Set-Content -Path $shaFile -Encoding UTF8

$cocFile = Join-Path $masterDir "FORM_COC.md"
@'
# FORMULIR CHAIN OF CUSTODY (CoC) — KASUS __CASE__

| Evidence ID | Waktu (WIB) | Pemeriksa | Sumber Host | Nama Berkas | Ukuran (Byte) | SHA-256 | Status |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- | :---: |
__ROWS__

- Folder **Master\** dikunci atribut **Read-Only** (`attrib +R`).
- Citra disk minimal berformat **ext4** telah diekstrak ke **WorkingCopy\** untuk dianalisis langsung pada **Autopsy** (`Add Data Source -> Disk Image or VM File`).

Diserahkan oleh: ______________________        Diterima oleh: ______________________
Tanggal/Waktu (WIB): __________________        Tanda tangan: ______________________
'@.Replace('__CASE__', $CaseName).Replace('__ROWS__', ($cocRows -join "`n")) | Set-Content -Path $cocFile -Encoding UTF8

$guideFile = Join-Path $workDir "PANDUAN_AUTOPSY_WAZUH_21_RULES.md"
@'
# PANDUAN ANALISIS AUTOPSY & PENCOCOKAN 21 RULE WAZUH

## 1. Cara Membuka di Autopsy
1. Buka **Autopsy -> New Case** (`__CASE__`).
2. Pilih **Add Data Source -> Disk Image or VM File**.
3. Masukkan kedua berkas di folder `WorkingCopy\` ini satu per satu:
   - `__WORKDIR__\LMS-VM1-targeted-disk.img`
   - `__WORKDIR__\DB-VM-targeted-disk.img`
4. Aktifkan modul ingest: **Hash Lookup**, **File Type Identification**, **Extension Mismatch Detector**, dan **Keyword Search**.

## 2. Peta Lokasi Artefak di Dalam Citra Disk vs 21 Rule Wazuh
- **Rule 100109, 100103-100107, 100202 (Recon & Initial Access):**
  - `/host_fs/srv/lms/nginx/` & `/host_fs/var/log/nginx/` (`get_lms_settings`, `/api/method/login`, User-Agent pemindai)
- **Rule 100301 & 100401 (BAC Mass Assignment & SSTI):**
  - `/host_fs/srv/lms/modsec/` (`ruleId` `10701`/`10702`, `934180`/`934200`/`10710`)
  - `/container_lms_frappe/apps_lms/lms/` (kode sumber endpoint)
- **Rule 100402, 100501-100503 (RCE, Enumerasi, Kredensial, Crontab):**
  - `/host_fs/var/log/audit/`, `/host_fs/var/log/syslog*`, `/host_fs/var/log/ufw.log*`, `/host_fs/var/log/suricata/`
  - `/container_lms_frappe/sites/lms.localhost/site_config.json` & `/00_forensic_triage/container_crontab_frappe.txt`
- **Rule 100601, 100602, 100704 (MariaDB & PostgreSQL Dump / Penghapusan):**
  - `LMS-VM1`: `/container_lms_mariadb/` (`server_audit.log` & `mariadb_forensic_summary.txt`)
  - `DB-VM`: `/host_fs/var/log/postgresql/` (`pglog`) & `/00_forensic_triage/postgresql_forensic_summary.txt`
- **Rule 100701-100703, 100705, 100706 (Staging /tmp, Enkripsi, Eksfiltrasi :5555, Ransom Note, Cover Tracks):**
  - `/host_fs/var/ossec/queue/diff/` (salinan diff FIM Wazuh)
  - `/container_lms_frappe/logs/` (`worker.log`, `web.error.log`), `/container_lms_frappe/tmp/`, & `/00_forensic_triage/docker_diff_frappe.txt`
'@.Replace('__CASE__', $CaseName).Replace('__WORKDIR__', $workDir) | Set-Content -Path $guideFile -Encoding UTF8

# Kunci seluruh berkas di Master\ menjadi Read-Only
Get-ChildItem -Path $masterDir -File | ForEach-Object { attrib +R $_.FullName }

Write-Host "`n==================================================================" -ForegroundColor Green
Write-Host "  AKUISISI SELESAI & TERVERIFIKASI 100% COCOK!" -ForegroundColor Green
Write-Host "  Direktori Bukti : $caseDir" -ForegroundColor Green
Write-Host "  Master (R/O)    : $masterDir" -ForegroundColor Green
Write-Host "  WorkingCopy     : $workDir" -ForegroundColor Green
Write-Host "  Form CoC        : $cocFile" -ForegroundColor Green
Write-Host "  Panduan Autopsy : $guideFile" -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Green
