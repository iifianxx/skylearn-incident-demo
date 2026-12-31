# 02 — Infrastruktur: DB-VM (PostgreSQL 14, pgcrypto, & Audit Log)

Versi web interaktif: **[02-infra-db-vm.html](02-infra-db-vm.html)**.

- **Berkas terkait:** [`db-vm/setup-postgresql-db-vm.sh`](../db-vm/setup-postgresql-db-vm.sh), [`db-vm/generate-seed-mahasiswa.py`](../db-vm/generate-seed-mahasiswa.py), dan [`db-vm/plant-db-creds-on-lms.sh`](../db-vm/plant-db-creds-on-lms.sh).
- **Database `skylearn_corp`:** memuat ~5.000 baris `mahasiswa`, ~30.000 baris `nilai_akademik`, dan ~100 baris `dosen` (seluruhnya data sintetis terenkripsi `pgcrypto`).
- **Isolasi & Telemetri:** `pg_hba.conf` + UFW hanya mengizinkan port `5432/tcp` dari `10.10.0.10` (`LMS-VM`). Pengaturan `log_statement = 'all'` mengalirkan log ke Wazuh Parent Rule `100016` untuk mendeteksi dump massal (`100602`) dan `TRUNCATE` destruktif (`100704`).
