
"""Validate and run the local passive Defender deployment on Ubuntu."""

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from defender_arp import identities, observe

CONFIG = Path("/etc/defender-suricata")
SITE = CONFIG / "site.json"
SURICATA = "/usr/bin/suricata"
YAML = Path(__file__).with_name("suricata.yaml")
UNIT = "defender-suricata.service"
NAMESPACE = "defender-suricata"
MAX_RULE_BYTES = 32 * 1024 * 1024


def command(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def check_engine():
    version = command(SURICATA, "-V")
    match = re.search(r"\bversion 8\.0\.(\d+)\b", version)
    if not match or int(match[1]) < 8:
        raise ValueError(f"Se requiere Suricata 8.0.8 o posterior de la rama 8.0: {version}")
    return version


def interface_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", value):
        raise ValueError("Nombre de interfaz Ethernet invalido.")
    if value in {"lo", "default", "any"}:
        raise ValueError("Se requiere una interfaz Ethernet concreta y dedicada.")
    return value


def site_networks(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 64:
        raise ValueError("Indicar entre 1 y 64 redes CIDR observadas en este sitio.")
    networks = []
    for value in values:
        if not isinstance(value, str) or "/" not in value:
            raise ValueError("Cada red debe llevar prefijo CIDR explicito.")
        network = ipaddress.ip_network(value, strict=True)
        if not network.prefixlen or network.is_multicast or network.is_loopback:
            raise ValueError(f"Red de monitoreo invalida: {network}")
        networks.append(str(network))
    return sorted(set(networks))


def capture_filter(networks):
    clauses = []
    for cidr in networks:
        protocol = "ip6" if ":" in cidr else "ip"
        clauses.append(f"({protocol} and net {cidr})")
    return " or ".join(clauses) + "\n"


def verify_interface(interface):
    data = json.loads(command("/usr/sbin/ip", "-json", "address", "show", "dev", interface))
    if len(data) != 1:
        raise ValueError("La interfaz indicada no esta disponible.")
    link = data[0]
    if link.get("link_type") != "ether" or link.get("master") or link.get("addr_info"):
        raise ValueError(f"{interface} debe ser Ethernet dedicada, sin IP ni puente.")
    if "UP" not in link["flags"] or "LOWER_UP" not in link["flags"]:
        raise ValueError(f"{interface} requiere enlace activo.")
    ipv6 = Path("/proc/sys/net/ipv6/conf") / interface / "disable_ipv6"
    if ipv6.exists() and ipv6.read_text().strip() != "1":
        raise ValueError(f"Desactivar IPv6 en la interfaz dedicada {interface} antes de capturar.")


def read_rules(path):
    with path.open("rb") as source:
        return source.read(MAX_RULE_BYTES + 1)


def validate_rules(content):
    if len(content) > MAX_RULE_BYTES:
        raise ValueError("El archivo de reglas supera 32 MiB.")
    statements = 0
    continuation = False
    text = content.decode("utf-8").replace("\r\n", "\n")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text):
        raise ValueError("El archivo de reglas contiene caracteres de control inadmisibles.")
    for number, line in enumerate(text.split("\n"), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not continuation:
            if not re.match(r"^alert\s+", line):
                raise ValueError(f"Regla {number}: el sensor acepta exclusivamente la accion alert.")
            statements += 1
        continuation = line.endswith("\\")
    if not statements or continuation:
        raise ValueError("El archivo debe contener reglas alert completas.")
    return statements


def flood_rules(window, syn_packets, udp_packets):
    if window is None and syn_packets is None and udp_packets is None:
        return b""
    if window is None or not 1 <= window <= 300 or (syn_packets is None and udp_packets is None):
        raise ValueError("Indicar ventana de 1 a 300 segundos y al menos un umbral de paquetes.")
    rules = []
    for transport, packets, sid, options in (
        ("tcp", syn_packets, 1999101, "flow:stateless; flags:S,CE;"),
        ("udp", udp_packets, 1999102, ""),
    ):
        if packets is None:
            continue
        if not 2 <= packets <= 10000000:
            raise ValueError("El umbral de cada rafaga debe estar entre 2 y 10000000 paquetes.")
        title = "TCP SYN" if transport == "tcp" else "UDP"
        rules.append(
            f'alert {transport} any any -> $HOME_NET any (msg:"Defender {title} burst to destination"; '
            f'{options} threshold:type both, track by_dst, count {packets}, seconds {window}; '
            f'classtype:attempted-dos; sid:{sid}; rev:1;)\n'
        )
    return "".join(rules).encode("ascii")


def domain_rules(path):
    if path is None:
        return b""
    with path.open("rb") as source:
        raw = source.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024:
        raise ValueError("La lista de dominios supera 256 KiB.")
    domains = set()
    for number, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
        line = line.strip().lower().rstrip(".")
        if not line or line.startswith("#"):
            continue
        if len(line) > 253 or not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", line,
        ):
            raise ValueError(f"Linea {number}: dominio invalido en la lista aprobada.")
        domains.add(line)
    if not domains:
        raise ValueError("La lista de dominios aprobada esta vacia.")
    if len(domains) > 350:
        raise ValueError("La lista admite hasta 350 dominios por sitio.")
    rules = []
    for index, domain in enumerate(sorted(domains)):
        for offset, (protocol, buffer, title) in enumerate(
            (("dns", "dns.query", "DNS"), ("tls", "tls.sni", "TLS")),
        ):
            rules.append(
                f'alert {protocol} $HOME_NET any -> any any '
                f'(msg:"Defender dominio bloqueado {title} {domain}"; {buffer}; dotprefix; '
                f'content:".{domain}"; nocase; endswith; '
                f'threshold:type limit, track by_src, count 1, seconds 60; '
                f'classtype:bad-unknown; sid:{1999200 + index * 2 + offset}; rev:1;)\n'
            )
    return "".join(rules).encode("ascii")


def engine_args(networks, rules):
    return [
        SURICATA, "--init-errors-fatal", "-c", str(YAML), "-S", str(rules),
        "--set", f"vars.address-groups.HOME_NET=[{','.join(networks)}]",
    ]


def atomic_write(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".staged-", delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(content)
            file.flush()
            os.fchmod(file.fileno(), 0o644)
            os.fsync(file.fileno())
            os.replace(temporary, path)
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


def configure(args):
    if os.geteuid() != 0:
        raise ValueError("Configurar con una cuenta administradora del servidor.")
    check_engine()
    interface = interface_name(args.interface)
    networks = site_networks(args.home_net)
    capture_networks = site_networks(args.capture_net)
    identities(args.arp_watch, capture_networks)
    raw_rules = read_rules(args.rules) if args.rules is not None else b""
    generated = flood_rules(args.flood_window, args.syn_flood_packets, args.udp_flood_packets)
    generated += domain_rules(args.domain_blocklist)
    content = raw_rules + (b"\n" if raw_rules and generated else b"") + generated
    statements = validate_rules(content)
    digest = hashlib.sha256(content).hexdigest()
    with tempfile.TemporaryDirectory(prefix="defender-check-") as work:
        candidate = Path(work) / "candidate.rules"
        candidate.write_bytes(content)
        validation = subprocess.run(
            engine_args(networks, candidate) + [
                "-T", "-v", "-l", work, "--set", "outputs.0.eve-log.filetype=regular",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=240,
        )
        print(validation.stdout, end="")
        summary = re.search(
            r"(\d+) rules successfully loaded, (\d+) rules failed, (\d+) rules skipped",
            validation.stdout,
        )
        if validation.returncode or not summary or tuple(map(int, summary.groups())) != (statements, 0, 0):
            raise ValueError("Suricata debe cargar todas las reglas aprobadas sin fallos ni omisiones.")
    rules = CONFIG / f"rules-{digest}.rules"
    atomic_write(rules, content)
    site = {
        "interface": interface,
        "home_net": networks,
        "capture_net": capture_networks,
        "arp_watch": args.arp_watch,
        "rules_sha256": digest,
    }
    atomic_write(SITE, (json.dumps(site, indent=2) + "\n").encode())
    print(f"Configuracion validada. SHA-256 de reglas: {digest}")


def load_site():
    site = json.loads(SITE.read_text(encoding="utf-8"))
    interface = interface_name(site["interface"])
    networks = site_networks(site["home_net"])
    capture_networks = site_networks(site["capture_net"])
    digest = site["rules_sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Huella de reglas invalida en site.json.")
    rules = CONFIG / f"rules-{digest}.rules"
    content = read_rules(rules)
    if hashlib.sha256(content).hexdigest() != digest:
        raise ValueError("La huella de reglas no corresponde a la configuracion aprobada.")
    bindings = identities(site.get("arp_watch", []), capture_networks)
    return interface, networks, capture_networks, rules, bindings


def run():
    check_engine()
    interface, networks, capture_networks, rules, _ = load_site()
    verify_interface(interface)
    scope = Path("/run/defender-suricata/security-scope.bpf")
    scope.write_text(capture_filter(capture_networks), encoding="ascii")
    args = engine_args(networks, rules) + [f"--af-packet={interface}", "-F", str(scope)]
    os.execv(SURICATA, args)


def run_arp():
    interface, _, _, _, bindings = load_site()
    verify_interface(interface)
    observe(interface, bindings)


def capture_health(samples, now):
    if not samples:
        return {"condition": "no_stats"}
    latest = samples[-1]
    sampled_at = datetime.fromisoformat(latest["timestamp"])
    if not 0 <= (now - sampled_at).total_seconds() <= 30:
        return {"condition": "stale_stats"}
    capture = latest["stats"].get("capture", {})
    packets = capture.get("kernel_packets")
    drops = capture.get("kernel_drops")
    if any(type(value) is not int or value < 0 for value in (packets, drops)):
        return {"condition": "capture_counters_missing"}
    result = {
        "sample_time": latest["timestamp"], "kernel_packets_total": packets, "kernel_drops_total": drops,
        "coverage": "capture_interface_only",
    }
    if len(samples) >= 2:
        previous = samples[-2]
        gap = (sampled_at - datetime.fromisoformat(previous["timestamp"])).total_seconds()
        previous_capture = previous["stats"].get("capture", {})
        previous_drops = previous_capture.get("kernel_drops")
        previous_packets = previous_capture.get("kernel_packets")
        if 0 < gap <= 30 and all(type(value) is int and value >= 0 for value in (previous_drops, previous_packets)):
            if previous_drops > drops or previous_packets > packets:
                return result | {"condition": "capture_counters_reset"}
            result["kernel_drops_delta"] = drops - previous_drops
            result["kernel_packets_delta"] = packets - previous_packets
    if result.get("kernel_drops_delta", drops):
        result["condition"] = "capture_loss"
    else:
        result["condition"] = "traffic_observed" if packets else "no_packets_observed"
    return result


def status():
    result = {"service": UNIT, "condition": "inactive"}
    state = command("/usr/bin/systemctl", "show", UNIT, "-p", "ActiveState", "--value")
    result["systemd_state"] = state
    if state == "active":
        invocation = command("/usr/bin/systemctl", "show", UNIT, "-p", "InvocationID", "--value")
        journal = subprocess.run(
            [
                "/usr/bin/journalctl", f"--namespace={NAMESPACE}", "-o", "cat", "-n", "2",
                "--grep", r'"event_type"\s*:\s*"stats"',
                f"_SYSTEMD_INVOCATION_ID={invocation}", "SYSLOG_IDENTIFIER=defender-eve",
            ],
            capture_output=True, text=True, timeout=15,
        )
        if journal.returncode == 1 and not journal.stdout and not journal.stderr:
            raw = ""
        else:
            if journal.returncode and journal.stderr:
                print(journal.stderr, end="", file=sys.stderr)
            journal.check_returncode()
            raw = journal.stdout.strip()
        result.update(capture_health([json.loads(line) for line in raw.splitlines()], datetime.now(timezone.utc)))
    print(json.dumps(result))
    return 0 if result["condition"] == "traffic_observed" else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("check-engine")
    commands.add_parser("run")
    commands.add_parser("run-arp")
    commands.add_parser("status")
    setup = commands.add_parser("configure")
    setup.add_argument("--interface", required=True)
    setup.add_argument("--home-net", action="append", required=True, help="Repetir por cada CIDR.")
    setup.add_argument("--capture-net", action="append", required=True, help="CIDR de seguridad autorizado.")
    setup.add_argument("--rules", type=Path)
    setup.add_argument("--domain-blocklist", type=Path,
                       help="Lista aprobada de dominios maliciosos para alertar por DNS y TLS.")
    setup.add_argument("--arp-watch", action="append", default=[], help="Par IPv4=MAC autorizado.")
    setup.add_argument("--flood-window", type=int)
    setup.add_argument("--syn-flood-packets", type=int)
    setup.add_argument("--udp-flood-packets", type=int)
    args = parser.parse_args()
    try:
        if args.action == "check-engine":
            print(check_engine())
        elif args.action == "configure":
            configure(args)
        elif args.action == "run":
            run()
        elif args.action == "run-arp":
            run_arp()
        else:
            return status()
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Defender: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
