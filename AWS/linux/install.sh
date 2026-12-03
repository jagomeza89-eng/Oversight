#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'Ejecutar como administrador del servidor Defender.' >&2
    exit 1
fi
for unit in defender-suricata.service defender-arp.service; do
    if systemctl is-active --quiet "$unit"; then
        printf 'Detener %s antes de actualizar el software.\n' "$unit" >&2
        exit 1
    fi
done
for template in defender-notify defender-collect defender-console defender-respond; do
    if systemctl list-units --plain --no-legend "$template@*" | grep -q .; then
        printf 'Detener las instancias %s@ antes de actualizar el software.\n' "$template" >&2
        exit 1
    fi
done
if systemctl is-active --quiet defender-contain.path; then
    printf 'Detener defender-contain.path antes de actualizar el software.\n' >&2
    exit 1
fi

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$here"
umask 022
/usr/bin/python3 -B defender-suricata.py check-engine
install -d -m 0755 /usr/local/lib/defender-suricata /etc/defender-suricata
install -m 0644 defender-suricata.py defender_arp.py suricata.yaml /usr/local/lib/defender-suricata/
install -d -m 0755 /usr/local/lib/defender-store /usr/local/lib/defender-notify /usr/local/lib/defender-console
install -d -m 0755 /usr/local/lib/defender-respond /usr/local/lib/defender-analysis /usr/local/lib/defender-containment
install -d -m 0755 /etc/defender-notify /etc/defender-console /etc/defender-respond /etc/defender-containment
install -m 0644 defender-store.py defender_storage.py defender_endpoint.py /usr/local/lib/defender-store/
install -m 0644 defender-notify.py defender_storage.py defender_endpoint.py defender_channel.py \
    /usr/local/lib/defender-notify/
install -m 0644 defender-console.py defender_storage.py defender_endpoint.py /usr/local/lib/defender-console/
install -m 0644 defender-respond.py defender_storage.py defender_endpoint.py defender_channel.py \
    /usr/local/lib/defender-respond/
install -m 0644 defender-vpn-containment.py defender-containment.py /usr/local/lib/defender-containment/
install -m 0644 ../cloud/defender_analysis.py defender_endpoint.py \
    defender_knowledge.py defender_storage.py /usr/local/lib/defender-analysis/
# Prepare the analysis dependency environment before enabling any services.
/usr/bin/python3 -m venv /usr/local/lib/defender-analysis/.venv
/usr/local/lib/defender-analysis/.venv/bin/python -m pip install --require-hashes -r ../requirements.lock
groupadd --force defender-orders
install -d -m 0755 /var/lib/defender-containment /var/lib/defender-containment/results
install -d -m 3770 -g defender-orders /var/lib/defender-containment/orders
install -m 0644 defender-suricata.service defender-arp.service /etc/systemd/system/
install -m 0644 defender-notify@.service defender-notify@.timer /etc/systemd/system/
install -m 0644 defender-collect@.service defender-collect@.timer /etc/systemd/system/
install -m 0644 defender-respond@.service defender-respond@.timer /etc/systemd/system/
install -m 0644 defender-console@.service /etc/systemd/system/
install -m 0644 defender-contain.service defender-contain.path /etc/systemd/system/
install -D -m 0644 journal-retention.conf /etc/systemd/journald@defender-suricata.conf.d/90-defender.conf
systemd-analyze verify /etc/systemd/system/defender-suricata.service /etc/systemd/system/defender-arp.service \
    /etc/systemd/system/defender-notify@.service /etc/systemd/system/defender-collect@.service \
    /etc/systemd/system/defender-console@.service /etc/systemd/system/defender-respond@.service \
    /etc/systemd/system/defender-contain.service /etc/systemd/system/defender-contain.path
systemctl daemon-reload
printf '%s\n' 'Archivos instalados. El servicio requiere configuracion y arranque explicitos.'
