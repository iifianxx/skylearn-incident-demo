#!/usr/bin/env bash
# ==============================================================================
# Skrip Terpadu RESPOND -> HARDENING -> RECOVER (NIST SP 800-61 Rev. 3)
# Skenario : SkyLearn LMS Universitas XYZ (14 Desember 2026)
# Tiket    : INC-20261214-001 (21 Serangan, Wazuh Rules 100100-100706)
# Target   : LMS-VM (10.10.206.21 / 10.10.0.10) & DB-VM PostgreSQL (10.10.0.3)
# ==============================================================================
set -euo pipefail

ATTACKER_IP="${ATTACKER_IP:-10.10.0.5}"
ATTACKER_BRIDGE_IP="${ATTACKER_BRIDGE_IP:-10.10.204.131}"
PG_HOST="${PG_HOST:-10.10.0.3}"
PG_DB="${PG_DB:-skylearn_corp}"
PG_APP_USER="${PG_APP_USER:-skylearn_app}"
LMS_CONTAINER="${LMS_CONTAINER:-lms-frappe-1}"
MARIADB_CONTAINER="${MARIADB_CONTAINER:-mariadb}"
PG_BACKUP_FILE="${PG_BACKUP_FILE:-/var/backups/skylearn/skylearn_corp_clean.sql.gz}"
MARIADB_BACKUP_FILE="${MARIADB_BACKUP_FILE:-/var/backups/skylearn/tabUser_clean.sql}"

echo "=================================================================="
echo "  SKYLEARN LMS - RESPOND, HARDENING & RECOVER (INC-20261214-001)"
echo "  Waktu Eksekusi : $(TZ='Asia/Jakarta' date '+%Y-%m-%d %H:%M:%S WIB')"
echo "=================================================================="

# ------------------------------------------------------------------------------
# TAHAP 1: RESPOND [RS.MI] - CONTAINMENT (ISOLASI IP & EGRESS C2/EXFIL)
# ------------------------------------------------------------------------------
echo "[1/5] Containment: Blokir IP penyerang & kanal keluar C2/Exfiltration..."
sudo ufw insert 1 deny from "$ATTACKER_IP" to any
sudo ufw insert 1 deny from "$ATTACKER_BRIDGE_IP" to any
sudo ufw deny out 4444/tcp comment 'Block reverse shell egress (Rule 100402)'
sudo ufw deny out 5555/tcp comment 'Block exfiltration egress (Rule 100703)'
sudo ufw status numbered

# ------------------------------------------------------------------------------
# TAHAP 2: RESPOND [RS.MI] - ERADICATION (PEMBERSIHAN PERSISTENSI & ARTEFAK)
# ------------------------------------------------------------------------------
echo "[2/5] Eradication: Bersihkan crontab backdoor, proses shell asing, & artefak /tmp..."
sudo docker exec -u frappe "$LMS_CONTAINER" sh -c \
  'crontab -l 2>/dev/null | grep -v "/dev/tcp/" | crontab - || crontab -r 2>/dev/null || true'

sudo docker exec -u root "$LMS_CONTAINER" sh -c \
  'pkill -f "/dev/tcp/" 2>/dev/null || true; rm -f /tmp/RANSOM_NOTE.txt /home/frappe/frappe-bench/sites/lms.localhost/RANSOM_NOTE.txt /tmp/loot_*'

echo "  [OK] Crontab backdoor dan artefak RANSOM_NOTE.txt + /tmp/loot_* dibersihkan."

# ------------------------------------------------------------------------------
# TAHAP 3: PROTECT [PR.PS] - HARDENING 3 CELAH AKAR MASALAH & LEAST PRIVILEGE
# ------------------------------------------------------------------------------
echo "[3/5] Hardening Taktis: Patch CWE-200, CWE-285 (BAC), & CVE-2019-8341 (SSTI)..."
sudo docker exec -u root -i "$LMS_CONTAINER" python3 - <<'PYEOF'
import pathlib, re, py_compile

api_candidates = list(pathlib.Path("/home/frappe/frappe-bench/apps/lms").rglob("api.py"))
for api_path in api_candidates:
    src = api_path.read_text(encoding="utf-8")
    orig = src

    # 1) Patch CWE-200: Wajibkan autentikasi & hilangkan eksposur default_password pada get_lms_settings
    src = re.sub(
        r'@frappe\.whitelist\(allow_guest=True\)\s*\ndef\s+get_lms_settings',
        '@frappe.whitelist(allow_guest=False)\ndef get_lms_settings',
        src
    )
    src = re.sub(r'"default_password"\s*:\s*[^,\n]+,?', '"default_password": "[REDACTED]"', src)

    # 2) Patch CWE-285 (BAC Mass Assignment): Blokir modifikasi atribut 'roles' pada update_profile_settings
    if "def update_profile_settings" in src and "ALLOWED_PROFILE_FIELDS" not in src:
        guard = (
            '    ALLOWED_PROFILE_FIELDS = {"bio", "Full Name", "phone", "user_image"}\n'
            '    if isinstance(data, dict) and ("roles" in data or not set(data.keys()).issubset(ALLOWED_PROFILE_FIELDS)):\n'
            '        frappe.throw("Forbidden field in profile update", frappe.PermissionError)\n'
        )
        src = src.replace("data = json.loads(settings)", "data = json.loads(settings)\n" + guard, 1)

    # 3) Patch CVE-2019-8341 (SSTI Jinja2): Gunakan SandboxedEnvironment / escape input user
    if "jinja2.Environment(" in src:
        if "from jinja2.sandbox import SandboxedEnvironment" not in src:
            src = "from jinja2.sandbox import SandboxedEnvironment\n" + src
        src = src.replace("jinja2.Environment()", "SandboxedEnvironment()")

    if src != orig:
        api_path.write_text(src, encoding="utf-8")
        py_compile.compile(str(api_path), doraise=True)
        print(f"  [OK] Patched & compiled: {api_path}")
PYEOF

# Least privilege pada site_config.json & user frappe
sudo docker exec -u root "$LMS_CONTAINER" sh -c '
  gpasswd -d frappe sudo 2>/dev/null || true
  chown root:frappe /home/frappe/frappe-bench/sites/lms.localhost/site_config.json
  chmod 640 /home/frappe/frappe-bench/sites/lms.localhost/site_config.json
'
echo "  [OK] Least privilege diterapkan pada site_config.json (640) & akun frappe."

# ------------------------------------------------------------------------------
# TAHAP 4: PROTECT [PR.AA] - ROTASI KREDENSIAL DATABASE & SECRET KEY
# ------------------------------------------------------------------------------
echo "[4/5] Credential Rotation: Rotasi enc_key, developer_mode=0, & password aplikasi DB..."
NEW_ENC_KEY="$(python3 -c 'import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
sudo docker exec -u root -i "$LMS_CONTAINER" python3 - "$NEW_ENC_KEY" <<'PYEOF'
import json, sys, pathlib
cfg_path = pathlib.Path("/home/frappe/frappe-bench/sites/lms.localhost/site_config.json")
cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
cfg["developer_mode"] = 0
cfg["enc_key"] = sys.argv[1]
cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
print("  [OK] site_config.json diperbarui (developer_mode=0, enc_key baru). Pastikan rotasi password MariaDB & PostgreSQL skylearn_app disinkronkan.")
PYEOF

# ------------------------------------------------------------------------------
# TAHAP 5: RECOVER [RC.RP, RC.CO] - RESTORASI DATABASE & VERIFIKASI LAYANAN
# ------------------------------------------------------------------------------
echo "[5/5] Recovery & Verification: Restore tabel terdampak TRUNCATE/DELETE & restart LMS..."
if [ -f "$MARIADB_BACKUP_FILE" ]; then
  sudo docker exec -i "$MARIADB_CONTAINER" mariadb -u root < "$MARIADB_BACKUP_FILE"
  echo "  [OK] Tabel tabUser MariaDB berhasil direstorasi dari backup bersih."
else
  echo "  [INFO] File backup MariaDB ($MARIADB_BACKUP_FILE) tidak ditemukan di path default; jalankan restore manual sesuai lokasi backup lab."
fi

if [ -f "$PG_BACKUP_FILE" ]; then
  gunzip -c "$PG_BACKUP_FILE" | psql -h "$PG_HOST" -U postgres -d "$PG_DB"
  echo "  [OK] Database PostgreSQL $PG_DB (mahasiswa, nilai_akademik, dosen) berhasil direstorasi."
else
  echo "  [INFO] File backup PostgreSQL ($PG_BACKUP_FILE) tidak ditemukan di path default; jalankan pg_restore/psql dari backup bersih DB-VM."
fi

sudo docker restart "$LMS_CONTAINER" >/dev/null
sleep 4

echo ""
echo "================= VERIFIKASI PASCA-PEMULIHAN ================="
echo "1. HTTP Status Portal LMS        : $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/login || echo '000')"
echo "2. Retest CWE-200 (Guest Access) : $(curl -s -o /dev/null -w 'HTTP %{http_code}' http://127.0.0.1/api/method/lms.lms.api.get_lms_settings || echo 'ERR') (harus 403/401)"
echo "3. Crontab user frappe           : $(sudo docker exec -u frappe "$LMS_CONTAINER" crontab -l 2>&1 || true)"
echo "4. Artefak /tmp/RANSOM_NOTE.txt  : $(sudo docker exec "$LMS_CONTAINER" ls /tmp/RANSOM_NOTE.txt 2>&1 || true)"
echo "=============================================================="
