# 04 — Sudut Pandang SOC / Blue Team — Alert to Recovery (SkyLearn LMS)

Versi Markdown agar dapat dibaca langsung di GitHub. Versi web interaktif (lengkap dengan checklist progres, tombol Copy, pencarian navigasi, dan TOC kanan) tersedia di **[04-soc.html](04-soc.html)**.

> **Tiket Eskalasi Insiden — `INC-20261214-001` (Senin, 14 Desember 2026 · ~14:05 WIB):**
> Helpdesk IT Universitas XYZ menerima laporan serentak bahwa mahasiswa tidak dapat login ke portal **SkyLearn LMS** dengan pesan *"Email atau kata sandi salah"* meskipun tidak pernah mengganti kata sandi, disusul laporan bahwa data akademik tidak lagi tampil. Investigasi dilakukan murni dari sisi SOC melalui **Wazuh SIEM** dan akuisisi forensik 2 VM berbasis **NIST SP 800-61 Rev. 3**.

Navigasi: [00 Arsitektur](00-arsitektur.md) · [03 Penyerang (Red Team)](03-redteam.md) · **04 SOC / Blue Team** · [05 Total Per Langkah](05-total.md) · [06 Instalasi OVA](06-instalasi.md)

## Roadmap Singkat (6 Tahap)

1. **Stage 1 — Triage Tiket & Peta Telemetri:** pahami gejala tiket `INC-20261214-001`, pisahkan peran MariaDB (`tabUser`) vs PostgreSQL (`skylearn_corp`), dan kenali 9 jalur log aktif Wazuh.
2. **Stage 2 — Investigasi Wazuh SIEM (7 Fase / 21 Rules):** jalankan filter DQL bertahap (`100100–100706`) untuk merekonstruksi serangan dari Nmap hingga `TRUNCATE`/`DELETE` dan Anti-Forensics.
3. **Stage 3 — Akuisisi Forensik 2 VM:** jalankan `scripts/akuisisi_forensik_2vm_autopsy.ps1` (RAM `.lime.gz` + Disk `.img` ext4), verifikasi SHA-256 `Master\` vs `WorkingCopy\`, dan `FORM_COC.md`.
4. **Stage 4 — Analisis Autopsy, IoC & Dampak CIA Triad:** bedah citra `.img` di Autopsy dan petakan seluruh IoC ke MITRE ATT&CK.
5. **Stage 5 — Containment, Eradication & Hardening 3 Celah:** blokir UFW (`10.10.0.5`, egress `4444`/`5555`), bersihkan backdoor/artefak, patch CWE-200, CWE-285 (BAC), & CVE-2019-8341 (SSTI), serta rotasi kredensial DB.
6. **Stage 6 — Recovery, Retest & Notifikasi UU PDP:** restore backup bersih MariaDB & PostgreSQL, verifikasi serangan ulang gagal (0 alert baru), dan siapkan notifikasi UU PDP <= 3x24 jam.

---

## 01 · Triage Tiket & Peta Aset (`Govern · Identify · Protect`)

| Aset / Komponen | Identitas / IP Lab | Peran & Sumber Telemetri Aktif |
|---|---|---|
| **LMS Server (`LMS-VM`)** | `192.168.43.159` / `10.10.0.10` (`lms-vm`) | Nginx + WAF ModSecurity, container `lms-frappe-1`, container `mariadb` (`tabUser`, `__Auth`). Log: Nginx, ModSecurity, Auditd, Bash Trap, Firewall, Suricata, FIM, MariaDB Audit. |
| **Academic DB (`DB-VM`)** | `10.10.0.3` (`skylearn_corp`) | PostgreSQL (~5.000 `mahasiswa`, ~30.000 `nilai_akademik`, `dosen`). Log: PostgreSQL `pglog` & Suricata. |
| **Wazuh SIEM** | Index `wazuh-alerts-*` | Korelasi deduktif **Parent Rule** (`31100`, `100011–100017`, `550/554`, `86601`) -> **Child Rule** (`100100–100706`). |

---

## 02 · Investigasi Berurutan di Wazuh SIEM (`Detect · 21 Rules`)

Atur Time Picker Wazuh Discover ke **`Dec 14, 2026 @ 13:15:00.000` — `14:10:00.000` WIB**.

### Filter DQL Cepat per Fase

```text
# Fase 1 - Reconnaissance & Information Disclosure
rule.id:(100100 OR 100101 OR 100103 OR 100104 OR 100105 OR 100106 OR 100107 OR 100108 OR 100109 OR 100116)

# Fase 2 & 3 - Initial Access & Broken Access Control (BAC)
rule.id:(100201 OR 100202 OR 100300 OR 100301)

# Fase 4 - SSTI Jinja2 & Reverse Shell RCE
rule.id:(100401 OR 100402 OR 100403)

# Fase 5 & 6 - Post-Exploitation, Crontab Persistence, & MariaDB/PostgreSQL Dump
rule.id:(100501 OR 100502 OR 100503 OR 100601 OR 100602)

# Fase 7 - Staging, OpenSSL Ransomware, Exfiltration, DB Destruction, & Cover Tracks
rule.id:(100701 OR 100702 OR 100703 OR 100704 OR 100705 OR 100706)
```

### Rincian Bukti & Alur Deteksi 21 Rule Wazuh

#### 01. Nmap Scripting Engine / HTTP Probe (Nmap) (Rule ID: 100109 — Level 10)
- **Rule Terkait:** `100100, 100101, 100109` | **Jalur Log:** `Nginx Access Log, WAF ModSecurity (waf-audit.log)`
- 1. Output Alert (Child Rule): Rule 100109 bertindak sebagai Child Rule yang memicu alert Level 10 (MITRE ATT&CK T1595.002, grup recon, web_scan, nmap) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari salah satu Parent Rule akses web Nginx (31100, 31101, 31108) atau audit WAF ModSecurity (100011).
- 3. Pola Pencocokan (<match>): Isi log memuat string Nmap Scripting Engine atau nmaplowercheck tanpa membedakan huruf besar/kecil ((Nmap Scripting Engine|nmaplowercheck)).
- *Catatan:* Relasi Parent–Child: Parent Rule menangkap seluruh trafik HTTP/WAF umum, sedangkan Child Rule (100109) menyaring probe HTTP dari Nmap (-sV / -sC) yang membawa User-Agent Nmap Scripting Engine maupun path uji /nmaplowercheck.
- *Catatan:* Memungkinkan deteksi pemindaian Nmap langsung dari sisi web server (Nginx) dan WAF ModSecurity (waf-audit.log).

![Wazuh Discover Rule 100109](assets/results/s01-wazuh-1.png)

![local_rules.xml Rule 100109](assets/results/s01-wazuh-2.png)

#### 02. Technology Fingerprinting — WhatWeb (Rule ID: 100103 — Level 8)
- **Rule Terkait:** `100103` | **Jalur Log:** `Nginx Access Log, WAF ModSecurity (waf-audit.log)`
- 1. Output Alert (Child Rule): Rule 100103 bertindak sebagai Child Rule yang memicu alert Level 8 (MITRE ATT&CK T1595.002, grup recon, web_scan, whatweb) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari salah satu Parent Rule akses web Nginx (31100, 31101, 31108) atau audit WAF ModSecurity (100011).
- 3. Pola Pencocokan (<match>): Isi log memuat kata kunci whatweb tanpa membedakan huruf besar/kecil ((?i)whatweb).
- *Catatan:* Relasi Parent–Child: Parent Rule menangkap seluruh trafik HTTP/WAF umum, sedangkan Child Rule (100103) menyaring permintaan yang membawa identitas WhatWeb/<versi> pada header User-Agent.
- *Catatan:* Diberi Level 8 (lebih rendah dari pemindai aktif Level 10) karena WhatWeb hanya melakukan pengenalan teknologi (fingerprinting) tanpa mengirimkan payload eksploitasi.

![Wazuh Discover Rule 100103](assets/results/s02-wazuh-1.png)

![local_rules.xml Rule 100103](assets/results/s02-wazuh-2.png)

#### 03. Web Vulnerability Scanning — Nikto (Rule ID: 100104 — Level 10)
- **Rule Terkait:** `100104` | **Jalur Log:** `Nginx Access Log, WAF ModSecurity (waf-audit.log)`
- 1. Output Alert (Child Rule): Rule 100104 bertindak sebagai Child Rule yang memicu alert Level 10 (MITRE ATT&CK T1595.002, grup recon, web_scan, nikto) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule akses web Nginx (31100, 31101, 31104, 31108) atau audit WAF ModSecurity (100011).
- 3. Pola Pencocokan (<match>): Log memuat identitas atau probe khas Nikto (case-insensitive), seperti nikto, fileNikto, win.ini, /etc/hosts, /etc/passwd, cfdocs, iissamples, atau pola path traversal ../../.
- *Catatan:* Relasi Parent–Child: Menurunkan Parent Rule bawaan Wazuh 31104 (common web attack) dan WAF 100011 agar ribuan probe kerentanan dari Nikto diklasifikasikan secara spesifik ke Child Rule 100104.
- *Catatan:* Menggabungkan deteksi berbasis nama tool sekaligus path uji standar sehingga pemindaian Nikto tetap terdeteksi meskipun User-Agent diubah.

![Wazuh Discover Rule 100104](assets/results/s03-wazuh-1.png)

![local_rules.xml Rule 100104](assets/results/s03-wazuh-2.png)

#### 04. Directory Brute-Force — Gobuster (Rule ID: 100105 — Level 10)
- **Rule Terkait:** `100105` | **Jalur Log:** `Nginx Access Log (31151), WAF ModSecurity (waf-audit.log)`
- 1. Output Alert (Child Rule): Rule 100105 bertindak sebagai Child Rule yang memicu alert Level 10 (MITRE ATT&CK T1595.003, grup recon, web_scan, gobuster) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log cocok dengan Parent Rule akses web Nginx (31100, 31101, 31108), korelasi error 400 beruntun (31151), atau WAF ModSecurity (100011).
- 3. Pola Pencocokan (<match>): Isi log memuat kata kunci gobuster, dirbuster, feroxbuster, atau pesan korelasi Multiple web server 400 (case-insensitive).
- *Catatan:* Relasi Parent–Child: Selain memeriksa User-Agent (gobuster/3.8.2) dari log Nginx/WAF, rule ini menjadikan 31151 sebagai Parent Rule agar lonjakan ratusan error 404 dari wordlist tetap tertangkap sebagai directory brute-force.

![Wazuh Discover Rule 100105](assets/results/s04-wazuh-1.png)

![local_rules.xml Rule 100105](assets/results/s04-wazuh-2.png)

#### 05. API Endpoint Enumeration — ffuf (Rule ID: 100106 — Level 10)
- **Rule Terkait:** `100106, 100108, 100116` | **Jalur Log:** `Nginx Access Log, WAF ModSecurity (waf-audit.log)`
- 1. Output Alert (Child Rule): Rule 100106 bertindak sebagai Child Rule yang memicu alert Level 10 (MITRE ATT&CK T1595.003, grup recon, web_scan, ffuf) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule akses web Nginx (31100, 31101, 31108) atau WAF ModSecurity (100011).
- 3. Pola Pencocokan (<match>): Isi log memuat frasa Fuzz Faster U Fool atau kata utuh ffuf (\bffuf\b) secara case-insensitive.
- *Catatan:* Relasi Parent–Child: Child Rule menyaring trafik HTTP/WAF dari aktivitas fuzzing endpoint /api/method/lms.lms.api.FUZZ yang mengirimkan User-Agent bawaan Fuzz Faster U Fool v2.1.0-dev.
- *Catatan:* Pencocokan kata utuh (\bffuf\b) mencegah salah deteksi apabila urutan huruf ffuf muncul di tengah string acak atau parameter lain.

![Wazuh Discover Rule 100106](assets/results/s05-wazuh-1.png)

![local_rules.xml Rule 100106](assets/results/s05-wazuh-2.png)

#### 06. Information Disclosure — get_lms_settings (Rule ID: 100107 — Level 10)
- **Rule Terkait:** `100107` | **Jalur Log:** `Nginx Access Log (nginx-access.log)`
- 1. Output Alert (Child Rule): Rule 100107 bertindak sebagai Child Rule yang memicu alert Level 10 (MITRE ATT&CK T1589.001, grup recon, info_disclosure, cwe_200) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule akses web Nginx (31100, 31101, 31108).
- 3. Pola URL (<url>): Permintaan HTTP mengarah ke endpoint /api/method/lms.lms.api.get_lms_settings.
- *Catatan:* Relasi Parent–Child: Permintaan HTTP biasa yang di-decode oleh Parent Rule Nginx dinaikkan menjadi alert Level 10 oleh Child Rule karena menyasar endpoint sensitif tanpa autentikasi.
- *Catatan:* Pada skenario lab, endpoint ini mengandung kelemahan CWE-200 yang membocorkan format akun mahasiswa beserta default password untuk tahap Initial Access.

![Wazuh Discover Rule 100107](assets/results/s06-wazuh-1.png)

![local_rules.xml Rule 100107](assets/results/s06-wazuh-2.png)

#### 07. Initial Access — Login Akun Mahasiswa (Attack Chain Fase 1->3) (Rule ID: 100202 — Level 12)
- **Rule Terkait:** `100201, 100202` | **Jalur Log:** `Nginx Access Log (nginx-access.log)`
- 1. Output Alert (Child Rule): Rule 100202 bertindak sebagai Child Rule korelasi yang memicu alert kritis Level 12 (MITRE ATT&CK T1078 & T1589.001, grup attack_chain, initial_access) apabila seluruh syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid> & <if_matched_sid>): Log berasal dari Parent Rule 100201 (login Frappe LMS berhasil /api/method/login status 200) DAN sebelumnya telah terpicu Rule 100107 (akses endpoint bocor get_lms_settings).
- 3. Kondisi Korelasi (timeframe="3600" & <same_source_ip />): Kedua kejadian terjadi dalam rentang waktu 3600 detik (1 jam) dari alamat IP sumber yang sama.
- *Catatan:* Relasi Parent–Child: Login berhasil biasa (100201) hanya bernilai Level 5 karena juga dilakukan pengguna normal, namun ketika berkorelasi dengan akses get_lms_settings sebelumnya dari IP yang sama, Child Rule 100202 langsung mengangkatnya menjadi Level 12 (Attack Chain Fase 1 ke Fase 3).
- *Catatan:* Membuktikan bahwa kredensial default yang bocor dari fase Reconnaissance benar-benar dimanfaatkan untuk masuk ke sistem (Initial Access).

![Wazuh Discover Rule 100202](assets/results/s07-wazuh-1.png)

![local_rules.xml Rule 100202](assets/results/s07-wazuh-2.png)

#### 08. Broken Access Control — BAC Mass Assignment (Rule ID: 100301 — Level 13)
- **Rule Terkait:** `100300, 100301` | **Jalur Log:** `WAF ModSecurity (10701 / 10702)`
- 1. Output Alert (Child Rule): Rule 100301 bertindak sebagai Child Rule yang memicu alert kritis Level 13 (MITRE ATT&CK T1098, grup attack, bac, privilege_escalation, cwe_285) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule 100011 (audit JSON WAF ModSecurity).
- 3. Pola Pencocokan (<match>): Log audit WAF mencatat pemicuan "ruleId":"10701" atau "ruleId":"10702".
- *Catatan:* Relasi Parent–Child: Log akses Nginx biasa tidak menyimpan isi body JSON POST, sehingga deteksi diturunkan dari Parent Rule WAF ModSecurity (100011 — Level 0) yang memeriksa payload permintaan.
- *Catatan:* ID ModSecurity 10701/10702 menandakan penyisipan field roles (misalnya Instructor) pada update_profile_settings atau set_value untuk menaikkan hak akses secara ilegal (CWE-285).

![Wazuh Discover Rule 100301](assets/results/s08-wazuh-1.png)

![local_rules.xml Rule 100301](assets/results/s08-wazuh-2.png)

#### 09. Server-Side Template Injection — SSTI Jinja2 (Rule ID: 100401 — Level 14)
- **Rule Terkait:** `100401, 100403` | **Jalur Log:** `Nginx Access Log, WAF ModSecurity (934180 / 934200 / 10710)`
- 1. Output Alert (Child Rule): Rule 100401 bertindak sebagai Child Rule yang memicu alert Level 14 (MITRE ATT&CK T1190 & T1059.006, grup attack, ssti, rce, cve_2019_8341) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule akses web Nginx (31100, 31101, 31108) atau WAF ModSecurity (100011).
- 3. Pola Eksploitasi (<regex>): Log memuat rule SSTI ModSecurity (934180, 934200, 10710), atau sintaks pembuka template Jinja2 ({{ / {% maupun bentuk URL-encoded) yang diikuti ekspresi uji 7*7 atau gadget RCE Python (__class__, __mro__, __subclasses__, _TemplateReference__context, Popen, cycler, lipsum).
- *Catatan:* Relasi Parent–Child: Menggabungkan Parent Rule Nginx (untuk payload di URL/query) dan WAF ModSecurity (untuk payload di dalam body JSON POST).
- *Catatan:* Merujuk pada CVE-2019-8341 dan diberi Level 14 karena injeksi gadget Popen memungkinkan eksekusi perintah sistem secara langsung di server aplikasi.

![Wazuh Discover Rule 100401](assets/results/s09-wazuh-1.png)

![local_rules.xml Rule 100401](assets/results/s09-wazuh-2.png)

#### 10. Reverse Shell & RCE (Rule ID: 100402 — Level 15)
- **Rule Terkait:** `100402` | **Jalur Log:** `Auditd (teks & HEX), Bash Trap, Firewall Egress (LMS-EGRESS), Suricata (eve.json)`
- 1. Output Alert (Child Rule): Rule 100402 bertindak sebagai Child Rule yang memicu alert maksimum Level 15 (MITRE ATT&CK T1059.004, grup attack, reverse_shell, rce) apabila syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari salah satu dari empat jalur Parent Rule: Auditd (100012, 100013), Bash Trap (100014, 100015), Firewall (4100), atau Suricata IDS (86601).
- 3. Pola Perintah & Jaringan (<regex>): Log memuat indikator reverse shell (bash -i, /dev/tcp/, /dev/udp/, 0>&1, nc -e, mkfifo, pty.spawn), bentuk HEX-nya di Auditd (2F6465762F746370, 62617368202D69, 303E2631), koneksi keluar LMS-EGRESS ke 10.10.0.5, atau signature Suricata 9000001/9000002 — serta tidak memuat pola crontab maupun port eksfiltrasi 5555.
- *Catatan:* Relasi Parent–Child: Child Rule menyatukan empat lapis telemetri (kernel, shell container, firewall host, dan IDS jaringan) serta menerjemahkan argumen HEX dari Parent Rule Auditd.
- *Catatan:* Pengecualian crontab dan port 5555 diterapkan agar tidak terjadi tumpang tindih alert dengan rule Persistence (100503) dan Exfiltration (100703).

![Wazuh Discover Rule 100402](assets/results/s10-wazuh-1.png)

![local_rules.xml Rule 100402](assets/results/s10-wazuh-2.png)

#### 11. Post-Exploitation System Enumeration (Rule ID: 100501 — Level 9)
- **Rule Terkait:** `100501` | **Jalur Log:** `Auditd, Bash Trap (lms-bashtrap)`
- 1. Output Alert (Child Rule): Rule 100501 bertindak sebagai Child Rule yang memicu alert Level 9 (MITRE ATT&CK T1033 & T1082, grup discovery, post_exploitation) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log terlebih dahulu cocok dengan Parent Rule pemantau eksekusi perintah, yaitu Auditd (100012, 100013) atau Bash Trap (100014, 100015).
- 3. Pola Perintah (<regex>): Isi log memuat perintah pengenalan sistem (case-insensitive) pada path program (exe="/usr/bin/...") atau perintah shell (cmd=...), meliputi: whoami, id, hostname, uname, ip / ifconfig, ss, ps, env / printenv, atau groups.
- *Catatan:* Relasi Parent–Child: Parent Rule (100012–100015) menangkap seluruh log eksekusi perintah mentah (Level 0), sedangkan Child Rule (100501) menyaring perintah berpola enumerasi pasca-eksploitasi menjadi alert Level 9.
- *Catatan:* Diberi Level 9 karena perintah ini juga bisa dijalankan admin secara normal, namun menjadi indikator kuat internal recon bila muncul tepat setelah alert Reverse Shell (100402).

![Wazuh Discover Rule 100501](assets/results/s11-wazuh-1.png)

![local_rules.xml Rule 100501](assets/results/s11-wazuh-2.png)

#### 12. Credential Harvesting — site_config.json (Rule ID: 100502 — Level 12)
- **Rule Terkait:** `100502` | **Jalur Log:** `Auditd (teks, HEX, lms_cred), Bash Trap, Wazuh FIM (Syscheck)`
- 1. Output Alert (Child Rule): Rule 100502 bertindak sebagai Child Rule yang memicu alert Level 12 (MITRE ATT&CK T1552.001, grup credential_access, cwe_312) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013, 80700), Bash Trap (100014, 100015), atau Wazuh FIM (550 — integrity checksum changed).
- 3. Pola Pencocokan (<regex>): Log memuat nama file site_config.json, representasi HEX-nya di Auditd (736974655F636F6E666967), atau tag audit key="lms_cred".
- *Catatan:* Relasi Parent–Child: Mengorelasikan pembacaan perintah (Bash Trap), akses syscall file (Auditd), dan modifikasi integritas file (FIM 550) ke dalam satu Child Rule.
- *Catatan:* Berkas site_config.json menyimpan kredensial MariaDB, PostgreSQL, dan secret key aplikasi secara plaintext (CWE-312) yang menjadi kunci lateral movement penyerang.

![Wazuh Discover Rule 100502](assets/results/s12-wazuh-1.png)

![local_rules.xml Rule 100502](assets/results/s12-wazuh-2.png)

#### 13. Persistence via Crontab (Rule ID: 100503 — Level 13)
- **Rule Terkait:** `100503` | **Jalur Log:** `Auditd (lms_cron), Bash Trap, Wazuh FIM (Syscheck)`
- 1. Output Alert (Child Rule): Rule 100503 bertindak sebagai Child Rule yang memicu alert Level 13 (MITRE ATT&CK T1053.003, grup persistence, cron) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013, 80700), Bash Trap (100014, 100015), atau Wazuh FIM (550 file berubah, 554 file baru ditambahkan).
- 3. Pola Pencocokan (<regex>): Log memuat eksekusi crontab yang bukan penghapusan ((?!\s+-r)), tag audit key="lms_cron", atau perubahan pada direktori /var/spool/cron maupun /etc/cron.
- *Catatan:* Relasi Parent–Child: Baik perintah pemasangan crontab - di shell maupun penambahan file jadwal baru yang ditangkap Parent Rule FIM (554) langsung dinaikkan menjadi alert Level 13.
- *Catatan:* Opsi crontab -r sengaja dikecualikan dari rule ini agar penghapusan jejak jadwal masuk secara tepat ke rule Cover Tracks (100706).

![Wazuh Discover Rule 100503](assets/results/s13-wazuh-1.png)

![local_rules.xml Rule 100503](assets/results/s13-wazuh-2.png)

#### 14. MariaDB Enumeration & Credential Dump (Rule ID: 100601 — Level 12)
- **Rule Terkait:** `100601` | **Jalur Log:** `Auditd, Bash Trap, MariaDB Audit (server_audit.log)`
- 1. Output Alert (Child Rule): Rule 100601 bertindak sebagai Child Rule yang memicu alert Level 12 (MITRE ATT&CK T1005 & T1555, grup lateral_movement, database_dump, mariadb) apabila syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013), Bash Trap (100014, 100015), atau MariaDB Server Audit (100017).
- 3. Pola Query & Klien (<regex>): Log tidak memuat perintah destruktif (DELETE FROM, TRUNCATE, DROP TABLE), serta memuat eksekusi klien mysql/mariadb/mysqldump dengan argumen sensitif (-p..., SHOW, tabUser, __Auth) atau kueri audit MariaDB SHOW DATABASES/TABLES/GRANTS maupun SELECT penuh tanpa klausa WHERE pada tabUser / __Auth.
- *Catatan:* Relasi Parent–Child: Kueri operasional Frappe sehari-hari pada Parent Rule 100017 tetap berada di Level 0 (karena menggunakan klausa WHERE), sedangkan kueri dump massal pada tabel akun (tabUser) dan hash password (__Auth) diangkat oleh Child Rule ke Level 12.

![Wazuh Discover Rule 100601](assets/results/s14-wazuh-1.png)

![local_rules.xml Rule 100601](assets/results/s14-wazuh-2.png)

#### 15. Lateral Movement & Dump PostgreSQL 10.10.0.3 (Rule ID: 100602 — Level 13)
- **Rule Terkait:** `100602` | **Jalur Log:** `Auditd, Bash Trap, PostgreSQL (pglog), Suricata (eve.json)`
- 1. Output Alert (Child Rule): Rule 100602 bertindak sebagai Child Rule yang memicu alert Level 13 (MITRE ATT&CK T1021 & T1005, grup lateral_movement, database_dump, postgresql, cwe_284) apabila syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013), Bash Trap (100014, 100015), PostgreSQL Log (100016), atau Suricata IDS (86601).
- 3. Pola Pivot & Dump (<regex>): Log tidak memuat perintah penghapusan data (TRUNCATE, DROP, DELETE FROM), serta cocok dengan salah satu indikator: eksekusi psql/pg_dump ke 10.10.0.3 (skylearn_corp), koneksi user skylearn_app dengan application_name selain aplikasi resmi, kueri enumerasi/ekstraksi massal (information_schema, pg_catalog, SELECT * pada mahasiswa/nilai_akademik/dosen, COPY ... TO STDOUT), atau signature Suricata 9000003.
- *Catatan:* Relasi Parent–Child: Memadukan telemetri host asal (lms-vm), jaringan antar-VM (Suricata), dan server tujuan (db-vm 10.10.0.3 via Parent Rule 100016).
- *Catatan:* Pengecekan application_name membedakan trafik aplikasi resmi (tetap Level 0) dari penyalahgunaan kredensial oleh klien psql/pg_dump (CWE-284).

![Wazuh Discover Rule 100602](assets/results/s15-wazuh-1.png)

![local_rules.xml Rule 100602](assets/results/s15-wazuh-2.png)

#### 16. Data Staging & Archiving di /tmp (Rule ID: 100701 — Level 12)
- **Rule Terkait:** `100701` | **Jalur Log:** `Auditd, Bash Trap, Wazuh FIM (/tmp)`
- 1. Output Alert (Child Rule): Rule 100701 bertindak sebagai Child Rule yang memicu alert Level 12 (MITRE ATT&CK T1560.001 & T1074.001, grup collection, exfiltration) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013), Bash Trap (100014, 100015), atau Wazuh FIM (554 — file added).
- 3. Pola Pengarsipan (<regex>): Log mencatat eksekusi utilitas arsip (tar, gzip, zip, 7z) yang menyasar /tmp/ (termasuk HEX 2F746D702F), atau FIM mendeteksi berkas baru berekstensi .tar.gz, .tgz, .zip, .7z, .sql, .csv, .enc, atau .bin pada direktori /tmp container.
- *Catatan:* Relasi Parent–Child: Baik perintah kompilasi arsip di shell maupun kemunculan fisik berkas hasil dump pada Parent Rule FIM (554) dikorelasikan oleh Child Rule sebagai aktivitas pengumpulan data (Data Staging) sebelum eksfiltrasi.

![Wazuh Discover Rule 100701](assets/results/s16-wazuh-1.png)

![local_rules.xml Rule 100701](assets/results/s16-wazuh-2.png)

#### 17. Simulasi Ransomware — Enkripsi Data OpenSSL (Rule ID: 100702 — Level 15)
- **Rule Terkait:** `100702` | **Jalur Log:** `Auditd (teks & HEX), Bash Trap`
- 1. Output Alert (Child Rule): Rule 100702 bertindak sebagai Child Rule yang memicu alert maksimum Level 15 (MITRE ATT&CK T1486, grup ransomware, impact) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule pemantau perintah Auditd (100012, 100013) atau Bash Trap (100014, 100015).
- 3. Pola Enkripsi (<regex>): Isi log memuat pemanggilan openssl ... enc, gpg dengan opsi enkripsi simetris (-c atau --symmetric), atau argumen HEX Auditd 706173733A (pass:).
- *Catatan:* Relasi Parent–Child: Dari seluruh perintah yang ditangkap Parent Rule pada service account frappe, pemanggilan enkripsi file simetris langsung dinaikkan oleh Child Rule ke Level 15 karena bukan perilaku normal layanan web dan menandakan fase Impact ransomware.

![Wazuh Discover Rule 100702](assets/results/s17-wazuh-1.png)

![local_rules.xml Rule 100702](assets/results/s17-wazuh-2.png)

#### 18. Data Exfiltration — Pengiriman Data Terenkripsi (Rule ID: 100703 — Level 15)
- **Rule Terkait:** `100703` | **Jalur Log:** `Auditd, Bash Trap, Firewall Egress (DPT=5555), Suricata (eve.json)`
- 1. Output Alert (Child Rule): Rule 100703 bertindak sebagai Child Rule yang memicu alert maksimum Level 15 (MITRE ATT&CK T1041, grup exfiltration, c2) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013), Bash Trap (100014, 100015), Firewall (4100), atau Suricata IDS (86601).
- 3. Pola Eksfiltrasi (<regex>): Log memuat nama berkas loot_encrypted, soket keluar /dev/tcp/<host>/5555, trafik firewall DPT=5555, pembacaan berkas staging /tmp/ dengan cat/dd/base64, atau signature transfer besar Suricata 9000004.
- *Catatan:* Relasi Parent–Child: Child Rule menutup celah eksfiltrasi living-off-the-land (tanpa tool tambahan seperti curl/scp) dengan menggabungkan bukti pembacaan file di host dan bukti aliran data keluar port 5555 di firewall serta Suricata.

![Wazuh Discover Rule 100703](assets/results/s18-wazuh-1.png)

![local_rules.xml Rule 100703](assets/results/s18-wazuh-2.png)

#### 19. Database Destruction — TRUNCATE & DELETE (Rule ID: 100704 — Level 15)
- **Rule Terkait:** `100704` | **Jalur Log:** `Auditd, Bash Trap, PostgreSQL (pglog), MariaDB Audit (server_audit.log)`
- 1. Output Alert (Child Rule): Rule 100704 bertindak sebagai Child Rule yang memicu alert maksimum Level 15 (MITRE ATT&CK T1485, grup impact, data_destruction) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013), Bash Trap (100014, 100015), PostgreSQL Log (100016), atau MariaDB Audit (100017).
- 3. Pola Destruktif (<regex>): Log memuat perintah SQL penghapusan massal, yaitu TRUNCATE <tabel>, DROP TABLE/DATABASE/SCHEMA, DELETE FROM tabUser dengan operator pengecualian (!= atau <>), atau DELETE FROM <tabel> tanpa klausa WHERE.
- *Catatan:* Relasi Parent–Child: Dipisahkan secara tegas dari rule dump database (100601 & 100602) sehingga satu perintah penghapusan data akademik maupun akun pengguna langsung terklasifikasi sebagai Data Destruction (Level 15) tanpa memicu alert ganda.

![Wazuh Discover Rule 100704](assets/results/s19-wazuh-1.png)

![local_rules.xml Rule 100704](assets/results/s19-wazuh-2.png)

#### 20. Pembuatan Ransom Note — RANSOM_NOTE.txt (Rule ID: 100705 — Level 15)
- **Rule Terkait:** `100705` | **Jalur Log:** `Auditd, Bash Trap, Wazuh FIM (Syscheck)`
- 1. Output Alert (Child Rule): Rule 100705 bertindak sebagai Child Rule yang memicu alert maksimum Level 15 (MITRE ATT&CK T1486, grup ransomware, impact) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013), Bash Trap (100014, 100015), atau Wazuh FIM (554 file baru, 550 file dimodifikasi).
- 3. Pola Pesan Tebusan (<regex>): Log memuat kata kunci RANSOM_NOTE, YOUR DATA HAS BEEN ENCRYPTED, how_to_decrypt, atau readme_restore (case-insensitive).
- *Catatan:* Relasi Parent–Child: Mendeteksi penjatuhan catatan tebusan dari dua sisi sekaligus — saat perintah penulisan dijalankan di shell (Parent Rule Auditd/Bash Trap) dan saat berkas fisiknya muncul atau berubah di sistem file (Parent Rule FIM 554/550).

![Wazuh Discover Rule 100705](assets/results/s20-wazuh-1.png)

![local_rules.xml Rule 100705](assets/results/s20-wazuh-2.png)

#### 21. Anti-Forensics / Cover Tracks (Rule ID: 100706 — Level 13)
- **Rule Terkait:** `100706` | **Jalur Log:** `Auditd (lms_logs & rm), Bash Trap`
- 1. Output Alert (Child Rule): Rule 100706 bertindak sebagai Child Rule yang memicu alert Level 13 (MITRE ATT&CK T1070.003 & T1070.002, grup defense_evasion, anti_forensics) apabila kedua syarat berikut terpenuhi:
- 2. Syarat Parent Rule (<if_sid>): Log berasal dari Parent Rule Auditd (100012, 100013, 80700) atau Bash Trap (100014, 100015).
- 3. Pola Penghapusan Jejak (<regex>): Log memuat upaya pembersihan riwayat shell (history -c, HISTFILE=/dev/null, unset HISTFILE), pengosongan log (> *.log, worker.log, web.error.log, key="lms_logs"), pencabutan backdoor (crontab -r), penonaktifan bash trap (trap - DEBUG, unset PROMPT_COMMAND), atau penghapusan berkas (rm/shred/unlink) pada /tmp/ (HEX 2F746D702F) maupun file .log.
- *Catatan:* Relasi Parent–Child: Meskipun penyerang menghapus artefak lokal dan mematikan trap di tahap akhir, perintah penghapusan tersebut sudah lebih dulu ditangkap Parent Rule dan dikirim real-time ke Wazuh Manager sehingga terekam sebagai bukti anti-forensics pada Child Rule 100706.

![Wazuh Discover Rule 100706](assets/results/s21-wazuh-1.png)

![local_rules.xml Rule 100706](assets/results/s21-wazuh-2.png)

---

## 03 · Akuisisi & Preservasi Bukti Digital 2 VM (`Respond · RS.MA`)

```powershell
.\scripts\akuisisi_forensik_2vm_autopsy.ps1 `
  -CaseName "INC-20261214-001" `
  -Examiner "Tim SOC Kelompok 11" `
  -LmsHost "192.168.43.159" -LmsUser "vm1" `
  -DbHost "10.10.0.3" -DbUser "vm1" `
  -OutputRoot "D:\forensik"
```

- **Order of Volatility:** Akuisisi RAM (`.lime.gz` via `avml` di `/dev/shm`) dijalankan terlebih dahulu, dilanjutkan pembuatan citra filesystem `ext4` terfokus (`.img`) untuk `LMS-VM` dan `DB-VM`.
- **Non-Alteration & CoC:** Arsip asli dikunci Read-Only di `Master\` beserta `SHA256SUMS.txt` dan `FORM_COC.md`; seluruh analisis Autopsy hanya dijalankan pada `WorkingCopy\` setelah verifikasi hash ganda berstatus `COCOK`.

---

## 04 · Analisis Autopsy, IoC & Dampak CIA Triad (`Respond · RS.AN`)

- **Akar Masalah Gangguan Pukul 14:05 WIB:** Rule `100704` beserta log `server_audit.log` (MariaDB) dan `pglog` (PostgreSQL) membuktikan eksekusi `DELETE FROM tabUser WHERE name != 'Administrator';` (membuat seluruh mahasiswa ditolak login) serta `TRUNCATE mahasiswa, nilai_akademik, dosen CASCADE;` (membuat data akademik kosong).
- **Dampak CIA Triad:** *Confidentiality* terdampak kritis (eksfiltrasi dump 5.000 mahasiswa & 30.000 nilai ke `10.10.0.5:5555`), *Integrity* terdampak kritis (eskalasi role BAC, manipulasi cron, penghapusan tabel & log), *Availability* lumpuh bagi seluruh akun mahasiswa.

---

## 05 · Containment, Eradication & Hardening 3 Celah (`Respond & Protect`)

```bash
# Jalankan skrip otomasi Containment -> Eradication -> Hardening -> Verification pada LMS-VM
sudo bash scripts/respond_recover_skylearn.sh
```

1. **Containment:** Blokir IP penyerang (`10.10.0.5`) serta port keluar `4444/tcp` dan `5555/tcp` di UFW.
2. **Eradication:** Bersihkan baris `crontab` backdoor, hentikan proses `/dev/tcp/` yang menggantung, dan hapus `/tmp/RANSOM_NOTE.txt` beserta `/tmp/loot_*`.
3. **Hardening 3 Celah Akar Masalah:**
   - **CWE-200 (`get_lms_settings`):** set `allow_guest=False` dan hapus eksposur `default_password`.
   - **CWE-285 (`update_profile_settings`):** terapkan *whitelist* atribut profil dan tolak parameter `roles`.
   - **CVE-2019-8341 (SSTI Laporan PDF):** ganti rendering template mentah dengan `SandboxedEnvironment()` / sanitasi input.
4. **Rotasi Kredensial & Least Privilege:** rotasi sandi MariaDB, sandi PostgreSQL `skylearn_app` (cabut hak `TRUNCATE`), dan `enc_key` pada `site_config.json` (`chmod 640`, `developer_mode=0`).

---

## 06 · Recovery Database, Retest & Kepatuhan UU PDP (`Recover`)

1. **Restorasi Database:** restore tabel `tabUser` MariaDB dan database `skylearn_corp` PostgreSQL dari snapshot backup bersih pra-insiden, wajibkan reset sandi default mahasiswa, lalu restart `lms-frappe-1`.
2. **Verifikasi Before vs After:** pastikan login mahasiswa kembali normal, akses anonim `get_lms_settings` ditolak (`403`), injeksi `roles` menghasilkan `PermissionError`, input `{{7*7}}` tidak dievaluasi menjadi `49`, dan pantauan Wazuh Discover 15 menit menunjukkan **0 alert kritis baru**.
3. **Kewajiban Notifikasi UU PDP:** sesuai **Pasal 46 UU No. 27 Tahun 2022**, kebocoran & eksfiltrasi data pribadi ~5.000 mahasiswa wajib diberitahukan secara tertulis paling lambat **3 x 24 jam** kepada subjek data dan lembaga pelindungan data pribadi.
