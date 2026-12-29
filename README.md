# skylearn-incident-demo

Dokumentasi lab simulasi serangan dan penanganan insiden siber pada **SkyLearn LMS Universitas XYZ** (**Tiket Insiden `INC-20261214-001` · 14 Desember 2026**), disajikan dengan panduan web interaktif step-by-step bergaya Read-the-Docs / Notebook.

| Halaman | Sudut Pandang | Ringkasan |
|---|---|---|
| 00 | **Overview & Arsitektur** | Gambaran skenario `INC-20261214-001`, topologi 3 zona (`Kali`, `LMS-VM`, `DB-VM` + `Wazuh`), dan struktur skrip |
| 01 | **Sudut Pandang Penyerang (Red Team)** | Baseline 21 langkah eksploitasi (Recon -> Info Leak CWE-200 -> BAC CWE-285 -> SSTI RCE -> DB Dump -> Exfil & Destruction) |
| 02 | **Sudut Pandang SOC / Blue Team** | **Playbook lengkap NIST SP 800-61 Rev. 3:** investigasi DQL 21 Rule Wazuh (`100100–100706`), akuisisi forensik RAM/Disk 2 VM + Autopsy, patching 3 celah, recovery database, retest, & notifikasi UU PDP |
| 03 | **Sudut Pandang Total (Per Langkah)** | Pemetaan berdampingan 1-lawan-1 aksi penyerang vs deteksi Rule Wazuh & jalur log pada ke-21 langkah |

## Web Guide

Buka **[docs/index.html](docs/index.html)** atau langsung halaman lengkap Blue Team **[docs/02-soc.html](docs/02-soc.html)** di browser lokal setelah clone/download ZIP (atau aktifkan **GitHub Pages** pada branch `main` folder `/docs` untuk mengaksesnya langsung via `https://iifianxx.github.io/skylearn-incident-demo/`).

| Halaman | Web Interaktif (HTML) | GitHub Markdown |
|---|---|---|
| 00 Overview & Arsitektur | [docs/index.html](docs/index.html) | [docs/index.md](docs/index.md) |
| 01 Sudut Pandang Penyerang | [docs/01-attacker.html](docs/01-attacker.html) | [docs/01-attacker.md](docs/01-attacker.md) |
| **02 Sudut Pandang SOC / Blue Team** | **[docs/02-soc.html](docs/02-soc.html)** | **[docs/02-soc.md](docs/02-soc.md)** |
| 03 Sudut Pandang Total (Per Langkah) | [docs/03-total.html](docs/03-total.html) | [docs/03-total.md](docs/03-total.md) |

Fitur halaman Web (HTML): pencarian sidebar, progress bar & checklist tersimpan di browser (`localStorage`), daftar isi kanan (*On this page*), panel accordion `<details>` untuk rincian 21 rule Wazuh & tangkapan layar `local_rules.xml`, serta tombol **Copy** di setiap blok perintah/DQL.

## Repository Layout

```text
README.md                                      # Ringkasan repo & pintu masuk Web Guide
scripts/
  akuisisi_forensik_2vm_autopsy.ps1            # Akuisisi RAM (.lime.gz) + Targeted Ext4 (.img) 2 VM + SHA-256 & CoC
  respond_recover_skylearn.sh                  # Containment UFW, Eradication, Patch 3 celah, Rotasi secret, & Retest
docs/
  index.html / index.md                        # Halaman 00: Overview & Arsitektur
  01-attacker.html / 01-attacker.md            # Halaman 01: Sudut Pandang Penyerang
  02-soc.html / 02-soc.md                      # Halaman 02: Playbook Lengkap SOC / Blue Team
  03-total.html / 03-total.md                  # Halaman 03: Pemetaan Per Langkah (Attacker vs SOC)
  assets/
    style.css                                  # Tema Notebook
    app.js                                     # Checklist, Copy button, Search, Breadcrumb, TOC
    results/                                   # 67 screenshot bukti serangan, Wazuh Discover, & local_rules.xml
```
