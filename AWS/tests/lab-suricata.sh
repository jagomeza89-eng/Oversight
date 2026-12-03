
#!/bin/sh
# Execute as root in a disposable Ubuntu VM with Suricata 8.0 already installed.
set -eu

base=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$(id -u)" != 0 ] || [ -e /etc/defender-suricata/site.json ]; then
    printf '%s\n' 'Requiere Ubuntu de laboratorio sin una configuracion de sitio existente.' >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rmdir "$work"' EXIT
ip link add dfendlab0 type veth peer name dfendlab1
trap 'systemctl stop defender-suricata.service defender-arp.service; ip link delete dfendlab0; rm -f "$work/lab.rules" "$work/rejected.rules" "$work/invalid.rules" "$work/domains.txt" "$work/events.jsonl" "$work/arp.jsonl" /etc/defender-suricata/site.json; rmdir "$work"' EXIT
sysctl -qw net.ipv6.conf.dfendlab0.disable_ipv6=1
sysctl -qw net.ipv6.conf.dfendlab1.disable_ipv6=1
ip link set dfendlab0 up
ip link set dfendlab1 up

sh "$base/linux/install.sh"
cli=/usr/local/lib/defender-suricata/defender-suricata.py
python3 -B - "$cli" <<'PY'
from datetime import datetime, timedelta, timezone
from pathlib import Path
import runpy
import sys

path = Path(sys.argv[1])
sys.path.insert(0, str(path.parent))
health = runpy.run_path(str(path))["capture_health"]
now = datetime.now(timezone.utc)
def sample(seconds, packets, drops):
    return {
        "timestamp": (now - timedelta(seconds=seconds)).isoformat(),
        "stats": {"capture": {"kernel_packets": packets, "kernel_drops": drops}},
    }
assert health([sample(2, 100, 1)], now)["condition"] == "capture_loss"
assert health([sample(12, 90, 1), sample(2, 100, 2)], now)["condition"] == "capture_loss"
assert health([sample(12, 90, 2), sample(2, 100, 2)], now)["condition"] == "traffic_observed"
assert health([sample(12, 90, 2), sample(2, 10, 0)], now)["condition"] == "capture_counters_reset"
PY
printf '%s\n' 'alert udp any any -> $HOME_NET 35191 (msg:"Defender lab UDP"; content:"DEFENDER_TEST_MARKER"; sid:1000001; rev:1;)' > "$work/lab.rules"
printf '%s\n' 'otro.dominio-lab.example' 'phishing-lab.example' > "$work/domains.txt"
configure() {
    python3 "$cli" configure --interface dfendlab0 --home-net 192.0.2.0/24 \
        --capture-net 192.0.2.2/32 --rules "$1" --arp-watch 192.0.2.2=02:11:22:33:44:55 \
        --flood-window 10 --syn-flood-packets 4 --udp-flood-packets 4 \
        --domain-blocklist "$work/domains.txt"
}
configure "$work/lab.rules"
original=$(sha256sum /etc/defender-suricata/site.json)
sed 's/^alert /reject /' "$work/lab.rules" > "$work/rejected.rules"
if configure "$work/rejected.rules"; then
    printf '%s\n' 'Se acepto incorrectamente una regla activa.' >&2
    exit 1
fi
test "$original" = "$(sha256sum /etc/defender-suricata/site.json)"
printf '%s\n' 'alert udp any any -> any any (not_a_valid_keyword; sid:1000002; rev:1;)' > "$work/invalid.rules"
if configure "$work/invalid.rules"; then
    printf '%s\n' 'Se acepto incorrectamente una regla invalida.' >&2
    exit 1
fi
test "$original" = "$(sha256sum /etc/defender-suricata/site.json)"

systemctl start defender-suricata.service defender-arp.service
sleep 3
send_frames() {
python3 - "$1" <<'PY'
import socket
import struct
import sys
from pathlib import Path

def mac(interface):
    return bytes.fromhex(Path(f"/sys/class/net/{interface}/address").read_text().replace(":", ""))

destination_mac = mac("dfendlab0")
source_mac = mac("dfendlab1")

def checksum(raw):
    value = sum(struct.unpack(f"!{len(raw) // 2}H", raw))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return struct.pack("!H", (~value) & 0xffff)

def ip_frame(source, destination, payload, protocol):
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0,
        socket.inet_aton(source), socket.inet_aton(destination),
    )
    return destination_mac + source_mac + b"\x08\x00" + ip[:10] + checksum(ip) + ip[12:] + payload

def udp_frame(source, destination, payload):
    udp = struct.pack("!4H", 40513, 35191, 8 + len(payload), 0)
    return ip_frame(source, destination, udp + payload, 17)

def syn_frame(source, destination):
    tcp = struct.pack("!HHIIBBHHH", 40613, 443, 0, 0, 0x50, 0x02, 4096, 0, 0)
    pseudo = socket.inet_aton(source) + socket.inet_aton(destination) + struct.pack("!BBH", 0, 6, len(tcp))
    return ip_frame(source, destination, tcp[:16] + checksum(pseudo + tcp) + tcp[18:], 6)

def arp_frame(claimed, sender):
    header = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
    fields = sender + socket.inet_aton(claimed) + destination_mac + socket.inet_aton("192.0.2.30")
    return destination_mac + sender + b"\x08\x06" + header + fields

def dns_frame(source, name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    payload = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    udp = struct.pack("!4H", 40700, 53, 8 + len(payload), 0)
    return ip_frame(source, "198.51.100.9", udp + payload, 17)

with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
    sender.bind(("dfendlab1", 0))
    if sys.argv[1] == "capture":
        sender.send(udp_frame("192.0.2.1", "192.0.2.2", b"DEFENDER_TEST_MARKER"))
        sender.send(udp_frame("192.0.2.1", "192.0.2.3", b"DEFENDER_TEST_MARKER"))
    else:
        for number in range(5, 11):
            source = f"192.0.2.{number}"
            sender.send(syn_frame(source, "192.0.2.2"))
            sender.send(udp_frame(source, "192.0.2.2", b"LAB"))
        valid = bytes.fromhex("021122334455")
        invalid = bytes.fromhex("021122334456")
        sender.send(arp_frame("192.0.2.2", valid))
        sender.send(arp_frame("192.0.2.3", invalid))
        sender.send(arp_frame("192.0.2.2", invalid))
        sender.send(arp_frame("192.0.2.2", invalid))
        sender.send(dns_frame("192.0.2.2", "sub.phishing-lab.example"))
PY
}
send_frames capture

attempts=0
while ! python3 "$cli" status; do
    attempts=$((attempts + 1))
    test "$attempts" -lt 10
    sleep 2
done
invocation=$(systemctl show defender-suricata.service -p InvocationID --value)
journalctl --namespace=defender-suricata -o cat "_SYSTEMD_INVOCATION_ID=$invocation" \
    SYSLOG_IDENTIFIER=defender-eve > "$work/events.jsonl"
python3 - "$work/events.jsonl" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    records = [json.loads(line) for line in source]
alert, = [record for record in records if record.get("alert", {}).get("signature_id") == 1000001]
assert alert["alert"]["action"] == "allowed"
assert alert["dest_ip"] == "192.0.2.2"
assert {"packet", "payload", "payload_printable", "http"}.isdisjoint(alert)
assert all("DEFENDER_TEST_MARKER" not in json.dumps(record) for record in records)
assert max(record["stats"]["capture"]["kernel_packets"] for record in records if "stats" in record) == 1
print("OK: solo entro la trama autorizada. Hay alerta, contadores y ausencia de contenido en EVE.")
PY

send_frames attacks
sleep 2
journalctl --namespace=defender-suricata -o cat "_SYSTEMD_INVOCATION_ID=$invocation" \
    SYSLOG_IDENTIFIER=defender-eve > "$work/events.jsonl"
arp_invocation=$(systemctl show defender-arp.service -p InvocationID --value)
journalctl --namespace=defender-suricata -o cat "_SYSTEMD_INVOCATION_ID=$arp_invocation" \
    SYSLOG_IDENTIFIER=defender-arp > "$work/arp.jsonl"
python3 - "$work/events.jsonl" "$work/arp.jsonl" <<'PY'
from collections import Counter
import json
from pathlib import Path
import sys

def read(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]

floods = [item for item in read(sys.argv[1]) if item.get("alert", {}).get("signature_id") in {1999101, 1999102}]
assert Counter(item["alert"]["signature_id"] for item in floods) == {1999101: 1, 1999102: 1}, floods
assert all(item["dest_ip"] == "192.0.2.2" and item["alert"]["action"] == "allowed" for item in floods)
phishing = [item for item in read(sys.argv[1]) if item.get("alert", {}).get("signature_id") == 1999202]
assert phishing and all(item["src_ip"] == "192.0.2.2" for item in phishing), phishing
conflict, = [item for item in read(sys.argv[2]) if item["event_type"] == "arp_identity_conflict"]
assert conflict["claimed_ip"] == "192.0.2.2"
assert conflict["arp_sender_mac"] == "02:11:22:33:44:56"
assert conflict["reason"] == "unexpected_sender_mac"
print("OK: rafagas TCP SYN y UDP, dominio malicioso consultado por DNS y conflicto ARP de identidad autorizada.")
PY
