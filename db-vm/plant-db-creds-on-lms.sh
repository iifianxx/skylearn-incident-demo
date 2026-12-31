#!/usr/bin/env bash
# Lab provisioning helper: register academic PostgreSQL connection settings in Frappe site_config.json
# Synchronized with Scenario INC-20261214-001 (Rule 100502 telemetry target: sites/lms.localhost/site_config.json)
set -euo pipefail

DB_VM_IP="${DB_VM_IP:-10.10.0.3}"
CONTAINER="${CONTAINER:-lms-frappe-1}"
SITE_CFG="/home/frappe/frappe-bench/sites/lms.localhost/site_config.json"

echo "[*] Menambahkan konfigurasi koneksi academic_db ke ${SITE_CFG} di container ${CONTAINER}..."

docker exec -i "${CONTAINER}" python3 - "${SITE_CFG}" "${DB_VM_IP}" <<'PYEOF'
import json, pathlib, sys

cfg_path = pathlib.Path(sys.argv[1])
db_ip = sys.argv[2]
cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
cfg["academic_db"] = {
    "engine": "postgresql",
    "host": db_ip,
    "port": 5432,
    "name": "skylearn_corp",
    "username": "skylearn_app",
    "password": "<SET_LAB_DB_PASSWORD>"
}
cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PYEOF

# Catatan lab: izin longgar 644 adalah kondisi awal pra-hardening (CWE-312); ubah ke 640 saat tahap Hardening
docker exec "${CONTAINER}" chmod 644 "${SITE_CFG}"
echo "[OK] Konfigurasi academic_db terdaftar pada ${SITE_CFG}"
