# SkyLearn Cyber Kill Chain & Incident Response Lab

> Dokumentasi teknis end-to-end simulasi serangan dan penanganan insiden siber pada **SkyLearn LMS Universitas XYZ** (**Tiket Insiden `INC-20261214-001` · 14 Desember 2026**) — mencakup **infrastruktur lab 2 VM**, **distribusi OVA**, serta **tiga sudut pandang lengkap** (**Penyerang / Red Team**, **SOC / Blue Team**, dan **Total Per Langkah**) dengan **67 tangkapan layar bukti eksekusi & deteksi SIEM**.
>
> Disusun oleh **Kelompok 11** — Praktik Kerja Lapangan (PKL) di **BSSN (Dit. KSS PM)** · Politeknik Siber dan Sandi Negara.

---

## Web Guide (HTML Interaktif & Markdown)

Panduan dibangun dengan tema **Notebook Read-the-Docs** (pencarian sidebar, checklist progres per langkah yang tersimpan di browser, tombol **Copy** di setiap command/DQL, panel accordion rule XML, dan daftar isi kanan *On this page*).

- **Buka Lokal:** clone/download ZIP repositori ini lalu buka **`docs/index.html`** di browser.
- **GitHub Pages (jika diaktifkan pada `/docs`):** `https://iifianxx.github.io/skylearn-incident-demo/`
- **Render Langsung via Browser (tanpa download):** klik tautan pada kolom **Web (HTML)** di bawah:

| # | Halaman Dokumentasi | Web (HTML) | GitHub Markdown | Ringkasan Isi |
|---|---|---|---|---|
| ◆ | **Beranda** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/index.html) | [docs/index.md](docs/index.md) | Pintu masuk skenario `INC-20261214-001` & navigasi 3 sudut pandang |
| 00 | **Arsitektur & Topologi** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/00-arsitektur.html) | [docs/00-arsitektur.md](docs/00-arsitektur.md) | 3 zona jaringan, pemetaan IP, segmentasi port, & rantai 3 celah akar |
| 01 | **Infrastruktur — LMS VM** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/01-infra-lms-vm.html) | [docs/01-infra-lms-vm.md](docs/01-infra-lms-vm.md) | Stack Docker WAF JSON Audit + Frappe (`lms.localhost`) + MariaDB + 8 jalur log |
| 02 | **Infrastruktur — DB VM** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/02-infra-db-vm.html) | [docs/02-infra-db-vm.md](docs/02-infra-db-vm.md) | PostgreSQL 14 + `pgcrypto` (5.000 mahasiswa sintetis), `pg_hba.conf`, & `pglog` |
| 03 | **Sudut Pandang Penyerang (Red Team)** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/03-redteam.html) | [docs/03-redteam.md](docs/03-redteam.md) | 7 fase / 21 langkah eksploitasi lengkap dengan **25 tangkapan layar eksekusi** |
| 04 | **Sudut Pandang SOC (Blue Team)** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/04-soc.html) | [docs/04-soc.md](docs/04-soc.md) | Playbook **NIST SP 800-61 Rev. 3**, DQL 21 Rule Wazuh (**42 tangkapan layar**), Forensik 2 VM & Autopsy, Patching, Recovery, & UU PDP |
| 05 | **Sudut Pandang Total (Per Langkah)** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/05-total.html) | [docs/05-total.md](docs/05-total.md) | Korelasi berdampingan 1-lawan-1 Langkah 01–21 (Aksi & SS Penyerang vs Rule & SS Wazuh) |
| 06 | **Instalasi Lab (OVA)** | [Buka Web](https://htmlpreview.github.io/?https://github.com/iifianxx/skylearn-incident-demo/blob/main/docs/06-instalasi.html) | [docs/06-instalasi.md](docs/06-instalasi.md) | Panduan import appliance VirtualBox (`.ova`) siap pakai & pemasangan `local_rules.xml` |

---

## Ringkasan Skenario (`INC-20261214-001`)

| Komponen | Detail |
|---|---|
| **Target Aplikasi (`LMS-VM`)** | Portal e-Learning Frappe LMS Universitas XYZ (`10.10.0.10` / `192.168.43.159`) + WAF ModSecurity (`DetectionOnly`) + MariaDB (`tabUser`, `__Auth`) |
| **Target Database (`DB-VM`)** | PostgreSQL 14 + `pgcrypto` (`10.10.0.3`, DB `skylearn_corp`: ~5.000 mahasiswa & ~30.000 nilai akademik sintetis) |
| **Rantai 3 Celah Akar** | **CWE-200** (`get_lms_settings`) -> **CWE-285** (`update_profile_settings` BAC `roles`) -> **CVE-2019-8341** (Jinja2 SSTI Laporan PDF) + pivot **CWE-312/CWE-284** (`site_config.json`) |
| **Monitoring & Deteksi** | **Wazuh SIEM** — 9 jalur telemetri aktif, Parent Rules `100011–100017` -> **21 Child Rules `100100–100706`** |
| **Respons & Forensik** | **NIST SP 800-61 Rev. 3** — akuisisi RAM (`.lime.gz`) & Disk (`.img` ext4) 2 VM siap Autopsy, SHA-256 Chain of Custody, Containment UFW, Patch 3 celah, Recovery DB, & Notifikasi UU PDP <= 3x24 jam |

---

## Struktur Repositori

```text
skylearn-incident-demo/
├── README.md                                      # Ringkasan terpadu & navigasi Web Guide
├── docs/                                          # Situs dokumentasi interaktif Notebook (HTML + Markdown)
│   ├── index.html / index.md                      # Beranda & peta navigasi
│   ├── 00-arsitektur.html / .md                   # Topologi 3 zona & alur jaringan
│   ├── 01-infra-lms-vm.html / .md                 # Provisioning LMS-VM, WAF JSON, & telemetri host
│   ├── 02-infra-db-vm.html / .md                  # Provisioning DB-VM PostgreSQL + pgcrypto
│   ├── 03-redteam.html / .md                      # Sudut Pandang Penyerang (21 langkah + 25 screenshot)
│   ├── 04-soc.html / .md                          # Sudut Pandang SOC / Blue Team (NIST + 42 screenshot)
│   ├── 05-total.html / .md                        # Sudut Pandang Total berdampingan per langkah (01–21)
│   ├── 06-instalasi.html / .md                    # Panduan import OVA VirtualBox
│   └── assets/                                    # style.css, app.js, & 67 screenshot bukti di results/
├── lms-vm/                                        # Konfigurasi infrastruktur & deteksi LMS-VM
│   ├── docker-compose.yml                         # Stack WAF, Frappe, MariaDB, Redis
│   ├── init.sh                                    # Inisialisasi site lms.localhost
│   ├── coraza/modsec-audit-json.conf              # Konfigurasi WAF JSON audit + custom rule 10701 & 10710
│   └── wazuh/local_rules.xml                      # 21 Rule deteksi Wazuh SIEM (100100–100706) + Parent Rules
├── db-vm/                                         # Konfigurasi infrastruktur DB-VM
│   ├── setup-postgresql-db-vm.sh                  # Provisioning PostgreSQL 14, pgcrypto, pg_hba, & pglog
│   ├── generate-seed-mahasiswa.py                 # Generator 5.000 data mahasiswa sintetis
│   ├── plant-db-creds-on-lms.sh                   # Helper registrasi academic_db pada site_config.json
│   └── README.md
└── scripts/                                       # Skrip operasional Blue Team / CSIRT
    ├── akuisisi_forensik_2vm_autopsy.ps1          # Akuisisi RAM (.lime.gz) & Disk (.img) 2 VM + SHA-256 & CoC
    └── respond_recover_skylearn.sh                # Otomasi Containment, Eradication, Hardening 3 celah, & Retest
```

---

## Tim Penyusun — Kelompok 11

- **Delon Nelson**
- **Alfian Reo**
- **Hotmaria Margaretha**
- **Keisha Naila**
- **Anita Nafisa**

**Politeknik Siber dan Sandi Negara** · PKL BSSN — Dit. KSS PM · 2026

> **Disclaimer:** Seluruh konfigurasi, data mahasiswa sintetis, dan dokumentasi pada repositori ini disusun murni untuk tujuan pendidikan, pelatihan pertahanan siber (Bimtek), dan riset di lingkungan lab terisolasi.
