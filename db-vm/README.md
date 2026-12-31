# DB-VM Setup — PostgreSQL 14 + pgcrypto (`10.10.0.3`)

Direktori ini berisi skrip provisioning server database akademik **Universitas XYZ (`skylearn_corp`)** untuk skenario **`INC-20261214-001`**.

## Spesifikasi & Skema Database

- **OS & Engine:** Ubuntu Server 22.04 LTS · PostgreSQL 14 + ekstensi `pgcrypto` (AES-256)
- **IP Operasional:** `10.10.0.3` (Host-Only Network `10.10.0.0/24`)
- **Database / User Aplikasi:** `skylearn_corp` / `skylearn_app`
- **Tabel Akademik Sintetis:**
  - `mahasiswa` (`5.000` baris, email `@student.univ-xyz.ac.id`, kolom `ipk_enc` & `tgl_lahir_enc` terenkripsi `bytea`)
  - `nilai_akademik` (`30.000` baris, kolom `nilai_angka_enc` & `nilai_huruf_enc` terenkripsi `bytea`)
  - `dosen` (`100` baris, kolom `gaji_enc` & `mk_enc` terenkripsi `bytea`)

## Langkah Provisioning

```bash
# 1. Di DB-VM (10.10.0.3): install PostgreSQL, aktifkan pglog untuk Wazuh, & seed data sintetis
sudo bash setup-postgresql-db-vm.sh

# 2. Di LMS-VM (10.10.0.10): daftarkan koneksi academic_db ke sites/lms.localhost/site_config.json
bash plant-db-creds-on-lms.sh
```

## Kontrol Akses & Telemetri Wazuh

- **`pg_hba.conf` & UFW:** Port `5432/tcp` hanya dibuka untuk `LMS-VM` (`10.10.0.10/32`). Koneksi langsung dari host lain ditolak.
- **Audit Logging (`postgresql.conf`):** `log_connections = on`, `log_disconnections = on`, dan `log_statement = 'all'` mengalirkan seluruh aktivitas kueri ke Wazuh SIEM (Parent Rule `100016` -> Child Rule `100602` untuk dump/pivot dan `100704` untuk `TRUNCATE`).
