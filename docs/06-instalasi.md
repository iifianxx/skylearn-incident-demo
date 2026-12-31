# 06 — Panduan Instalasi Lab (OVA VirtualBox & Rule Wazuh)

Versi web interaktif: **[06-instalasi.html](06-instalasi.html)**.

1. Buat jaringan **Host-Only `10.10.0.1/24`** (DHCP nonaktif) di VirtualBox.
2. Import ketiga appliance (`LMS-VM.ova` `10.10.0.10`, `DB-VM.ova` `10.10.0.3`, `Kali.ova` `10.10.0.5`).
3. Pastikan `lms-vm/wazuh/local_rules.xml` terpasang pada Wazuh Manager (`/var/ossec/etc/rules/local_rules.xml`) lalu restart `wazuh-control`.
4. Untuk membangun ulang manual dari skrip provisioning, lihat [01-infra-lms-vm.md](01-infra-lms-vm.md) dan [02-infra-db-vm.md](02-infra-db-vm.md).
