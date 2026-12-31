# 01 — Infrastruktur: LMS-VM (Docker, WAF JSON Audit, & Wazuh Agent)

Versi web interaktif: **[01-infra-lms-vm.html](01-infra-lms-vm.html)**.

- **Berkas terkait:** [`lms-vm/docker-compose.yml`](../lms-vm/docker-compose.yml), [`lms-vm/init.sh`](../lms-vm/init.sh), [`lms-vm/coraza/modsec-audit-json.conf`](../lms-vm/coraza/modsec-audit-json.conf), [`lms-vm/wazuh/local_rules.xml`](../lms-vm/wazuh/local_rules.xml), dan [`db-vm/plant-db-creds-on-lms.sh`](../db-vm/plant-db-creds-on-lms.sh).

## 1. Stack Layanan Docker (`lms.localhost`)

| Service | Image | Peran |
|---|---|---|
| `waf` | `owasp/modsecurity-crs:nginx-alpine` | Reverse proxy port `80 -> 8080` (`DetectionOnly`), menulis JSON audit ke `/var/log/lms-web/waf-audit.log` |
| `frappe` | `lms-frappe:xyz` | Aplikasi Frappe LMS (`lms.localhost`) dengan 3 celah latihan (CWE-200, CWE-285, CVE-2019-8341) |
| `mariadb` | `mariadb:10.8` | Database autentikasi & operasional Frappe (`tabUser`, `__Auth`) + MariaDB Server Audit |
| `redis` | `redis:alpine` | Cache & antrean worker Frappe |

## 2. Custom Detection WAF & 8 Jalur Telemetri LMS-VM

- **ModSecurity Rule `10701`:** mendeteksi atribut `"roles"` pada body JSON `update_profile_settings` -> diteruskan ke Wazuh Rule `100301`.
- **ModSecurity Rule `10710`:** mendeteksi sintaks Jinja2 (`{{` / `{%`) pada endpoint `save_report_draft` / `generate_pdf_report` -> diteruskan ke Wazuh Rule `100401`.
- Seluruh rule SIEM lengkap (`100011–100017` & `100100–100706`) tersedia langsung di [`lms-vm/wazuh/local_rules.xml`](../lms-vm/wazuh/local_rules.xml).
