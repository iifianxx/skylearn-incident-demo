#!/bin/bash
# DB-VM Provisioning (10.10.0.3) — PostgreSQL 14 + pgcrypto (skylearn_corp)
# Koheren dengan Skenario Final INC-20261214-001 (5.000 mahasiswa, 30.000 nilai_akademik, 100 dosen)
set -euo pipefail

DB_NAME="${DB_NAME:-skylearn_corp}"
DB_USER="${DB_USER:-skylearn_app}"
DB_PASS="${DB_PASS:-SkyL3arn@ppP4ss}"
LMS_IP="${LMS_IP:-10.10.0.10}"

echo "=== [1/5] Install PostgreSQL & contrib (pgcrypto) ==="
apt-get update -qq
apt-get install -y postgresql postgresql-contrib
systemctl enable --now postgresql

echo "=== [2/5] Konfigurasi postgresql.conf (audit pglog untuk Wazuh) & pg_hba.conf ==="
PG_VERSION=$(psql --version | awk '{print $3}' | cut -d. -f1)
PG_CONF="/etc/postgresql/${PG_VERSION}/main/postgresql.conf"
PG_HBA="/etc/postgresql/${PG_VERSION}/main/pg_hba.conf"

sed -i "s/#listen_addresses = 'localhost'/listen_addresses = '*'/" "$PG_CONF"

if ! grep -q "log_statement = 'all'" "$PG_CONF"; then
cat >> "$PG_CONF" <<EOF

# Telemetri Wazuh SIEM (Parent Rule 100016 -> Child Rules 100602 & 100704)
log_connections = on
log_disconnections = on
log_statement = 'all'
log_min_duration_statement = 0
EOF
fi

if ! grep -q "${LMS_IP}/32" "$PG_HBA"; then
  echo "host    ${DB_NAME}    ${DB_USER}    ${LMS_IP}/32    md5" >> "$PG_HBA"
fi

systemctl restart postgresql

echo "=== [3/5] Buat database ${DB_NAME}, user ${DB_USER}, & ekstensi pgcrypto ==="
sudo -u postgres psql <<EOF
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${DB_USER}') THEN
    CREATE USER ${DB_USER} WITH PASSWORD '${DB_PASS}';
  END IF;
END
\$\$;
SELECT 'CREATE DATABASE ${DB_NAME} OWNER ${DB_USER}'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${DB_NAME}')\gexec
EOF

sudo -u postgres psql -d "${DB_NAME}" <<'SQLEOF'
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS mahasiswa (
    id SERIAL PRIMARY KEY,
    nim VARCHAR(12) UNIQUE NOT NULL,
    nama_lengkap VARCHAR(100) NOT NULL,
    program_studi VARCHAR(50),
    angkatan INTEGER,
    email VARCHAR(120) UNIQUE NOT NULL,
    status VARCHAR(20) DEFAULT 'Aktif',
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT NOW(),
    ipk_enc BYTEA,
    tgl_lahir_enc BYTEA
);

CREATE TABLE IF NOT EXISTS dosen (
    id SERIAL PRIMARY KEY,
    nidn VARCHAR(10) UNIQUE NOT NULL,
    nama_lengkap VARCHAR(100) NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL,
    program_studi VARCHAR(50),
    jabatan VARCHAR(30),
    status VARCHAR(20) DEFAULT 'Aktif',
    created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT NOW(),
    gaji_enc BYTEA,
    mk_enc BYTEA
);

CREATE TABLE IF NOT EXISTS nilai_akademik (
    id SERIAL PRIMARY KEY,
    nim VARCHAR(12) REFERENCES mahasiswa(nim) ON DELETE CASCADE,
    kode_mk VARCHAR(10) NOT NULL,
    nama_mk VARCHAR(100) NOT NULL,
    semester INTEGER,
    tahun_akademik VARCHAR(10),
    nilai_angka_enc BYTEA,
    nilai_huruf_enc BYTEA
);
SQLEOF

sudo -u postgres psql -d "${DB_NAME}" -c "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO ${DB_USER}; GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO ${DB_USER};"

echo "=== [4/5] Seed data sintetis (5.000 mahasiswa, 100 dosen, 30.000 nilai_akademik) ==="
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "${SCRIPT_DIR}/generate-seed-mahasiswa.py"
sudo -u postgres psql -d "${DB_NAME}" -f "${SCRIPT_DIR}/seed_mahasiswa.sql"

echo "=== [5/5] Kunci UFW DB-VM (PostgreSQL 5432 hanya dari LMS-VM ${LMS_IP}) ==="
ufw allow 22/tcp comment 'SSH Management' || true
ufw allow from "${LMS_IP}" to any port 5432 proto tcp comment 'PostgreSQL only from LMS-VM' || true
ufw deny 5432/tcp comment 'Deny direct PostgreSQL from other hosts' || true

echo "[OK] Provisioning DB-VM (${DB_NAME}) selesai."
