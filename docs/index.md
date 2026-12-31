# SkyLearn Cyber Kill Chain & Incident Response Lab — Dokumentasi Terpadu

Dokumentasi teknis terpadu lab **SkyLearn LMS Universitas XYZ** (`INC-20261214-001` · 14 Desember 2026) — **Kelompok 11**, PKL BSSN Dit. KSS PM, Politeknik Siber dan Sandi Negara.

## Daftar Halaman

| # | Halaman | Web (HTML) | Markdown | Fokus |
|---|---|---|---|---|
| 00 | **Arsitektur & Topologi** | [00-arsitektur.html](00-arsitektur.html) | [00-arsitektur.md](00-arsitektur.md) | 3 zona jaringan, pemetaan IP, segmentasi port, & 3 celah akar |
| 01 | **Infrastruktur — LMS VM** | [01-infra-lms-vm.html](01-infra-lms-vm.html) | [01-infra-lms-vm.md](01-infra-lms-vm.md) | Docker WAF JSON Audit + Frappe (`lms.localhost`) + MariaDB + Wazuh agent |
| 02 | **Infrastruktur — DB VM** | [02-infra-db-vm.html](02-infra-db-vm.html) | [02-infra-db-vm.md](02-infra-db-vm.md) | PostgreSQL 14 + `pgcrypto`, seed 5.000 mahasiswa sintetis, `pg_hba.conf` |
| 03 | **Sudut Pandang Penyerang (Red Team)** | [03-redteam.html](03-redteam.html) | [03-redteam.md](03-redteam.md) | 7 fase / 21 langkah eksploitasi + 25 screenshot bukti eksekusi |
| 04 | **Sudut Pandang SOC (Blue Team)** | [04-soc.html](04-soc.html) | [04-soc.md](04-soc.md) | Playbook NIST SP 800-61 Rev. 3 + 21 Rule Wazuh (42 screenshot) + Forensik & Recovery |
| 05 | **Sudut Pandang Total (Per Langkah)** | [05-total.html](05-total.html) | [05-total.md](05-total.md) | Pemetaan berdampingan Langkah 01–21 (Aksi & SS Penyerang vs Rule & SS Wazuh) |
| 06 | **Instalasi Lab (OVA)** | [06-instalasi.html](06-instalasi.html) | [06-instalasi.md](06-instalasi.md) | Panduan import OVA VirtualBox tinggal pakai & lampiran build manual |
