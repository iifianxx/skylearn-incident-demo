# 00 — Arsitektur & Topologi Jaringan Lab

Versi web interaktif: **[00-arsitektur.html](00-arsitektur.html)**.

## Peta Aset & Zona Jaringan

| Zona | Mesin | IP Lab | Peran Utama |
|---|---|---|---|
| **Penyerang** | Kali Linux | `10.10.204.131` (Bridged) / `10.10.0.5` (Host-Only) | Menjalankan 21 langkah pengujian, listener C2 (`:4444`) & eksfiltrasi (`:5555`) |
| **Aplikasi** | `LMS-VM` | `10.10.0.10` / `10.10.206.21` | Nginx + WAF ModSecurity (`DetectionOnly` JSON), container `lms-frappe-1` (`lms.localhost`), `mariadb` (`tabUser`, `__Auth`), `redis` |
| **Data Akademik** | `DB-VM` | `10.10.0.3` | PostgreSQL 14 + `pgcrypto` (`skylearn_corp`: 5.000 mahasiswa, 30.000 nilai, 100 dosen); hanya menerima `5432/tcp` dari `LMS-VM` |
| **Monitoring** | Wazuh SIEM | Index `wazuh-alerts-*` | Mengorelasikan 9 jalur log menggunakan Parent Rules (`100011–100017`) -> 21 Child Rules (`100100–100706`) |

## Tiga Celah Akar Aplikasi + Pengungkit Pivot

1. **CWE-200 (`get_lms_settings`):** eksposur format akun & sandi default mahasiswa tanpa autentikasi (Langkah 06–07).
2. **CWE-285 (`update_profile_settings`):** *mass assignment* atribut `roles` untuk eskalasi hak akses menjadi `Instructor` (Langkah 08).
3. **CVE-2019-8341 / CWE-1336 (SSTI Laporan Akademik PDF):** evaluasi template Jinja2 tanpa sandbox pada fitur `save_report_draft` / `generate_pdf_report` milik role `Instructor` (Langkah 09–10).
4. **CWE-312 & CWE-284 (`site_config.json` -> `10.10.0.3`):** penyimpanan kredensial MariaDB & PostgreSQL secara plaintext yang memungkinkan pivot dari container LMS ke `DB-VM` (Langkah 12–15).
