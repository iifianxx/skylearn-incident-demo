#!/usr/bin/env python3
"""
Generator data akademik sintetis Universitas XYZ untuk DB-VM (PostgreSQL + pgcrypto).
Menghasilkan seed_mahasiswa.sql dengan:
  - 5.000 baris tabel `mahasiswa` (@student.univ-xyz.ac.id)
  - 100 baris tabel `dosen` (@univ-xyz.ac.id)
  - 30.000 baris tabel `nilai_akademik` (6 mata kuliah x 5.000 mahasiswa)
Seluruh identitas bersifat acak & sintetis (koheren dengan skenario INC-20261214-001).
"""
import os
import random
from datetime import date, timedelta

random.seed(20261214)
ENC_KEY = os.environ.get("SKYLEARN_PG_ENC_KEY", "skylearn-demo-pgcrypto-key-2026")

NAMA_DEPAN = [
    "Adi", "Ahmad", "Budi", "Cahya", "Dian", "Eka", "Fajar", "Gilang", "Hendra",
    "Indra", "Joko", "Kevin", "Lina", "Maya", "Nanda", "Oki", "Putri", "Reza",
    "Sari", "Toni", "Umar", "Vina", "Wahyu", "Yudi", "Zara", "Aditya", "Bagas",
    "Cindy", "Dafa", "Elsa", "Fika", "Gunawan", "Hani", "Irfan", "Jihan",
]
NAMA_BELAKANG = [
    "Agustina", "Akbar", "Arifin", "Ashari", "Ernawati", "Fajarwati", "Santoso",
    "Wijaya", "Kusuma", "Pratama", "Rahayu", "Putra", "Dewi", "Nugroho", "Utama",
    "Wibowo", "Susanto", "Hidayat", "Setiawan", "Purnomo", "Suryadi", "Hartono",
    "Siregar", "Nasution", "Munawir", "Aprilia", "Saputra", "Permata", "Lestari",
]
PRODI = [
    "Teknik Informatika", "Sistem Informasi", "Rekayasa Keamanan Siber",
    "Ilmu Komputer", "Manajemen", "Akuntansi", "Hukum", "Ilmu Komunikasi",
]
MATA_KULIAH = [
    ("MK101", "Pengantar Keamanan Siber"),
    ("MK102", "Jaringan Komputer"),
    ("MK201", "Basis Data Terapan"),
    ("MK202", "Pemrograman Web"),
    ("MK301", "Forensik Digital"),
    ("MK302", "Manajemen Risiko & Insiden"),
]

def esc_sql(val: str) -> str:
    return val.replace("'", "''")

def rand_date(y1=2001, y2=2006) -> str:
    d0 = date(y1, 1, 1)
    return str(d0 + timedelta(days=random.randint(0, (date(y2, 12, 31) - d0).days)))

script_dir = os.path.dirname(os.path.abspath(__file__))
out_path = os.path.join(script_dir, "seed_mahasiswa.sql")

with open(out_path, "w", encoding="utf-8") as f:
    f.write("-- Seed Data Sintetis SkyLearn Academic DB (skylearn_corp)\n")
    f.write("CREATE EXTENSION IF NOT EXISTS pgcrypto;\n")
    f.write("TRUNCATE nilai_akademik, mahasiswa, dosen RESTART IDENTITY CASCADE;\n\n")

    # 1. Seed 100 dosen
    dosen_rows = []
    for i in range(1, 101):
        nd = random.choice(NAMA_DEPAN)
        nb = random.choice(NAMA_BELAKANG)
        nidn = f"04{100000 + i:06d}"
        nama = f"{nd} {nb}"
        email = f"{nd.lower()}.{nb.lower()}{i:02d}@univ-xyz.ac.id"
        prodi = random.choice(PRODI)
        jabatan = random.choice(["Lektor", "Asisten Ahli", "Lektor Kepala"])
        gaji = str(random.randint(8, 18) * 1000000)
        mk = random.choice(MATA_KULIAH)[1]
        dosen_rows.append(
            f"('{nidn}','{esc_sql(nama)}','{esc_sql(email)}','{esc_sql(prodi)}','{jabatan}','Aktif',"
            f"pgp_sym_encrypt('{gaji}','{ENC_KEY}'),pgp_sym_encrypt('{esc_sql(mk)}','{ENC_KEY}'))"
        )
    f.write("INSERT INTO dosen (nidn,nama_lengkap,email,program_studi,jabatan,status,gaji_enc,mk_enc) VALUES\n")
    f.write(",\n".join(dosen_rows) + ";\n\n")

    # 2. Seed 5.000 mahasiswa + 30.000 nilai_akademik
    mhs_batch = []
    nilai_batch = []
    nims = []
    for i in range(1, 5001):
        angk = random.choice([2021, 2022, 2023, 2024])
        yy = str(angk)[2:]
        nim = f"{yy}{i:06d}"
        nims.append((nim, angk))
        if i == 696:
            nd, nb, nim = "Adi", "Fajarwati", "22000696"
            email = "adi.fajarwati220696@student.univ-xyz.ac.id"
        else:
            nd = random.choice(NAMA_DEPAN)
            nb = random.choice(NAMA_BELAKANG)
            email = f"{nd.lower()}.{nb.lower()}{yy}{i:04d}@student.univ-xyz.ac.id"
        nama = f"{nd} {nb}"
        prodi = random.choice(PRODI)
        ipk = f"{random.uniform(2.75, 3.98):.2f}"
        tgl = rand_date()
        mhs_batch.append(
            f"('{nim}','{esc_sql(nama)}','{esc_sql(prodi)}',{angk},'{esc_sql(email)}','Aktif',"
            f"pgp_sym_encrypt('{ipk}','{ENC_KEY}'),pgp_sym_encrypt('{tgl}','{ENC_KEY}'))"
        )
        if len(mhs_batch) == 250:
            f.write("INSERT INTO mahasiswa (nim,nama_lengkap,program_studi,angkatan,email,status,ipk_enc,tgl_lahir_enc) VALUES\n")
            f.write(",\n".join(mhs_batch) + ";\n")
            mhs_batch.clear()

    # 6 mata kuliah per mahasiswa = 30.000 nilai_akademik
    all_nims = [ ("22000696", 2022) if idx == 696 else (f"{str(a)[2:]}{idx:06d}", a) for idx, (_, a) in enumerate(nims, start=1) ]
    for nim, angk in all_nims:
        for sem_idx, (kode_mk, nama_mk) in enumerate(MATA_KULIAH, start=1):
            angka = random.randint(70, 96)
            huruf = "A" if angka >= 85 else ("AB" if angka >= 80 else ("B" if angka >= 75 else "BC"))
            thn = f"{angk + (sem_idx - 1)//2}/{angk + (sem_idx - 1)//2 + 1}"
            nilai_batch.append(
                f"('{nim}','{kode_mk}','{esc_sql(nama_mk)}',{sem_idx},'{thn}',"
                f"pgp_sym_encrypt('{angka}','{ENC_KEY}'),pgp_sym_encrypt('{huruf}','{ENC_KEY}'))"
            )
            if len(nilai_batch) == 500:
                f.write("INSERT INTO nilai_akademik (nim,kode_mk,nama_mk,semester,tahun_akademik,nilai_angka_enc,nilai_huruf_enc) VALUES\n")
                f.write(",\n".join(nilai_batch) + ";\n")
                nilai_batch.clear()

print("[+] Generated 100 dosen, 5.000 mahasiswa, and 30.000 nilai_akademik ->", out_path)
