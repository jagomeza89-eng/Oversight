
"""Apply locally approved, time-limited blocks to a dedicated WireGuard peer."""
import argparse
import base64
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import syslog
import tempfile
import time
import uuid

NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"
WG = "/usr/bin/wg"
SSH = "/usr/bin/ssh-keygen"
NAMESPACE = "defender-containment"
NAMESPACE_AUTO = "defender-containment-auto"
APPROVAL_WINDOW_NS = 180 * 10**9
MAX_BLOCK_SECONDS = 7200
MAX_AUTHORIZATION_DAYS = 90
MAX_ORDER_BYTES = 4096
PRIORITY = -500


def command(executable, *args, data=None):
    result = subprocess.run([executable, *args], input=data, capture_output=True, timeout=15)
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or f"Fallo de {Path(executable).name}.")
    return result.stdout


def read_file(path, protected=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or (
            protected and (info.st_uid != 0 or info.st_mode & 0o022)
        ):
            raise ValueError("La entrada debe ser un archivo regular y la politica debe pertenecer a root.")
        data = source.read(65537)
    if not data or len(data) > 65536:
        raise ValueError("El archivo esta vacio o excede 64 KiB.")
    return data


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value):
        raise ValueError("Identificador invalido.")
    return value


def strict_json(raw):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("La politica o la orden contiene campos JSON duplicados.")
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def wireguard_key(value):
    decoded = base64.b64decode(value, validate=True)
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Clave publica WireGuard invalida.")
    return value


def policy_data(path):
    raw = read_file(path, protected=True)
    policy = strict_json(raw)
    site = identifier(policy["station"])
    interface = identifier(policy["interface"])
    if len(interface) > 15 or interface == "lo":
        raise ValueError("Se requiere un tunel WireGuard dedicado a un proveedor.")
    local_key = wireguard_key(policy["interface_public_key"])
    peer_key = wireguard_key(policy["peer_public_key"])
    if local_key == peer_key:
        raise ValueError("Las identidades local y remota deben ser distintas.")
    peer_ip = ipaddress.IPv4Address(policy["peer_ipv4"])
    vendor = ipaddress.IPv4Network(policy["vendor_cidr"], strict=True)
    critical = [ipaddress.ip_network(item, strict=True) for item in policy["protected_cidrs"]]
    if (
        not vendor.prefixlen or not any(item.version == 4 for item in critical)
        or vendor.overlaps(ipaddress.IPv4Network("127.0.0.0/8"))
    ):
        raise ValueError("La zona de proveedores y las redes protegidas requieren limites explicitos.")
    if (
        peer_ip.is_unspecified or peer_ip.is_multicast or peer_ip.is_link_local
        or peer_ip not in vendor or any(item.version == 4 and item.overlaps(vendor) for item in critical)
    ):
        raise ValueError("La zona de proveedores debe estar separada de todas las redes protegidas.")
    approvers = policy["approvers"]
    if not isinstance(approvers, dict) or not 1 <= len(approvers) <= 32:
        raise ValueError("La politica requiere aprobadores locales verificados.")
    for name, key in approvers.items():
        identifier(name)
        if not re.fullmatch(r"(?:ssh-ed25519|sk-ssh-ed25519@openssh.com) [A-Za-z0-9+/]+={0,2}", key):
            raise ValueError("La clave del aprobador debe ser una public key OpenSSH Ed25519.")
    name_hash = hashlib.sha256(interface.encode("ascii")).hexdigest()[:16]
    return {
        "station": site, "interface": interface, "peer_ip": str(peer_ip),
        "peer_key": peer_key, "local_key": local_key, "approvers": approvers,
        "digest": hashlib.sha256(raw).hexdigest(), "table": f"defender_vpn_{name_hash}",
    }


def ip_json(*args):
    return json.loads(command(IP, "-json", *args))


def wg_value(interface, field):
    return command(WG, "show", interface, field).decode("ascii").strip()


def live_binding(policy, require_session=True):
    name = policy["interface"]
    (link,) = ip_json("-details", "link", "show", "dev", name)
    if link["linkinfo"]["info_kind"] != "wireguard" or "UP" not in link["flags"] or link.get("master"):
        raise ValueError("La interfaz aprobada no es un tunel WireGuard activo e independiente.")
    peer_key = policy["peer_key"]
    peer_ip = policy["peer_ip"]
    if wg_value(name, "public-key") != policy["local_key"]:
        raise ValueError("La identidad local de WireGuard cambio.")
    if wg_value(name, "allowed-ips").split() != [peer_key, f"{peer_ip}/32"]:
        raise ValueError("La interfaz debe tener un unico peer autorizado y una sola IP /32.")
    (route,) = ip_json("route", "get", peer_ip)
    if route.get("dev") != name:
        raise ValueError("La ruta actual al peer no coincide con el punto de control.")
    endpoint_key, endpoint = wg_value(name, "endpoints").split()
    handshake_key, raw_handshake = wg_value(name, "latest-handshakes").split()
    handshake = int(raw_handshake)
    if require_session and (
        endpoint_key != peer_key or handshake_key != peer_key or endpoint == "(none)"
        or not 0 <= time.time() - handshake <= 180
    ):
        raise ValueError("No hay una sesion WireGuard reciente y verificable para ese peer.")
    return {
        "ifindex": link["ifindex"], "endpoint": endpoint, "handshake_utc": handshake,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "network_namespace": os.stat("/proc/self/ns/net").st_ino,
    }


def clock_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def check_seconds(seconds):
    if type(seconds) is not int or not 1 <= seconds <= MAX_BLOCK_SECONDS:
        raise ValueError("La duracion del bloqueo debe estar entre 1 y 7200 segundos.")
    return seconds


def prepare(args, policy):
    approver = identifier(args.approver)
    if approver not in policy["approvers"]:
        raise ValueError("El aprobador no figura en la politica local.")
    return {
        "version": 1, "action": "block_peer", "id": str(uuid.uuid4()),
        "case": identifier(args.case), "approver": approver,
        "seconds": check_seconds(args.seconds), "issued_boottime_ns": clock_ns(),
        "station": policy["station"], "interface": policy["interface"],
        "peer_ip": policy["peer_ip"], "peer_key": policy["peer_key"],
        "policy_sha256": policy["digest"], "binding": live_binding(policy),
    }


def verify_signature(request_bytes, signature, approver, public_key, namespace=NAMESPACE):
    with tempfile.TemporaryDirectory(prefix="defender-verify-") as temporary:
        directory = Path(temporary)
        signers = directory / "allowed_signers"
        signers.write_text(f'{approver} namespaces="{namespace}" {public_key}\n', encoding="ascii")
        signed = directory / "request.sig"
        signed.write_bytes(signature)
        try:
            command(SSH, "-Y", "verify", "-f", str(signers), "-I", approver,
                    "-n", namespace, "-s", str(signed), data=request_bytes)
        except ValueError as error:
            raise ValueError("La firma no corresponde al aprobador ni a la orden.") from error


def validate_request(raw, signature, policy):
    request = strict_json(raw)
    approver = identifier(request["approver"])
    if approver not in policy["approvers"]:
        raise ValueError("Aprobador fuera de la politica local.")
    verify_signature(raw, signature, approver, policy["approvers"][approver])
    if request["version"] != 1 or request["action"] != "block_peer" or request["policy_sha256"] != policy["digest"]:
        raise ValueError("La orden firmada utiliza otra politica o accion.")
    for key in ("station", "interface", "peer_ip", "peer_key"):
        if request[key] != policy[key]:
            raise ValueError("La orden no corresponde al destino verificado.")
    identifier(request["case"])
    if str(uuid.UUID(request["id"], version=4)) != request["id"]:
        raise ValueError("Identificador de aprobacion invalido.")
    check_seconds(request["seconds"])
    issued = request["issued_boottime_ns"]
    if type(issued) is not int or issued <= 0 or not 0 <= clock_ns() - issued <= APPROVAL_WINDOW_NS:
        raise ValueError("La aprobacion esta vencida.")
    if request["binding"] != live_binding(policy):
        raise ValueError("La sesion o la interfaz cambio desde la aprobacion. Revisar el incidente.")
    return request


def own_table(policy):
    table = policy["table"]
    rows = json.loads(command(NFT, "--json", "list", "tables"))["nftables"]
    if not any(row.get("table", {}).get("name") == table and row["table"]["family"] == "netdev" for row in rows):
        return None
    rows = json.loads(command(NFT, "--json", "list", "table", "netdev", table))["nftables"]
    sets = [row["set"] for row in rows if "set" in row]
    if len(sets) != 1 or sets[0]["name"] != "blocked" or sets[0]["type"] != "ipv4_addr" or "timeout" not in sets[0]["flags"]:
        raise ValueError("La tabla encontrada no pertenece al actuador de Defender.")
    chains = {
        (row["chain"]["name"], row["chain"]["hook"], row["chain"]["prio"], row["chain"]["policy"])
        for row in rows if "chain" in row
    }
    if not chains <= {("inbound", "ingress", PRIORITY, "accept"), ("outbound", "egress", PRIORITY, "accept")}:
        raise ValueError("La tabla encontrada tiene cadenas fuera de la politica esperada.")
    return sets[0].get("elem", [])


def lease_batch(policy, request, table_exists):
    table = policy["table"]
    prefix = f"delete table netdev {table}\n" if table_exists else ""
    nic = json.dumps(policy["interface"])
    index = request["binding"]["ifindex"]
    address = policy["peer_ip"]
    return (prefix + f"""
create table netdev {table}
add set netdev {table} blocked {{ type ipv4_addr; flags timeout; size 1; }}
add element netdev {table} blocked {{ {address} timeout {request["seconds"]}s comment "{request["case"]}" }}
add chain netdev {table} inbound {{ type filter hook ingress device {nic} priority {PRIORITY}; policy accept; }}
add chain netdev {table} outbound {{ type filter hook egress device {nic} priority {PRIORITY}; policy accept; }}
add rule netdev {table} inbound iifname {nic} meta iif {index} ip saddr {address} ip saddr @blocked counter drop
add rule netdev {table} outbound oifname {nic} meta oif {index} ip daddr {address} ip daddr @blocked counter drop
""").encode("ascii")


def use_once(directory, policy, request):
    with closing(sqlite3.connect(directory / "used-approvals.sqlite3", timeout=5)) as ledger, ledger:
        ledger.execute("PRAGMA synchronous=FULL")
        ledger.execute("CREATE TABLE IF NOT EXISTS used (id TEXT PRIMARY KEY, site TEXT, policy TEXT, boot TEXT, issued INTEGER)")
        ledger.execute(
            "DELETE FROM used WHERE boot != ? OR issued < ?",
            (request["binding"]["boot_id"], clock_ns() - APPROVAL_WINDOW_NS),
        )
        try:
            ledger.execute(
                "INSERT INTO used VALUES (?, ?, ?, ?, ?)",
                (request["id"], policy["station"], policy["digest"],
                 request["binding"]["boot_id"], request["issued_boottime_ns"]),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("Esta aprobacion ya se utilizo.") from error


def audit(phase, **details):
    syslog.syslog(syslog.LOG_NOTICE, json.dumps({"phase": phase, **details}, sort_keys=True))


def apply(args, policy, directory):
    raw = read_file(args.request)
    signature = read_file(args.signature)
    request = validate_request(raw, signature, policy)
    active = own_table(policy)
    if active:
        raise ValueError("El peer ya tiene un bloqueo vigente. La orden no lo prolonga.")
    batch = lease_batch(policy, request, active is not None)
    command(NFT, "-c", "-f", "-", data=batch)
    use_once(directory, policy, request)
    audit("block_requested", station=policy["station"], case=request["case"], approval=request["id"],
          approver=request["approver"], peer=policy["peer_ip"], seconds=request["seconds"])
    if policy["digest"] != policy_data(args.policy)["digest"]:
        raise ValueError("La politica cambio durante la operacion.")
    validate_request(raw, signature, policy)
    command(NFT, "-f", "-", data=batch)
    audit("block_applied", station=policy["station"], case=request["case"], approval=request["id"])
    return {"state": "blocked", "peer_ip": policy["peer_ip"], "seconds": request["seconds"], "case": request["case"]}


def prepare_auto(args, policy):
    approver = identifier(args.approver)
    if approver not in policy["approvers"]:
        raise ValueError("El aprobador no figura en la politica local.")
    if type(args.days) is not int or not 1 <= args.days <= MAX_AUTHORIZATION_DAYS:
        raise ValueError(f"La vigencia admite de 1 a {MAX_AUTHORIZATION_DAYS} dias.")
    if type(args.max_blocks_per_day) is not int or not 1 <= args.max_blocks_per_day <= 48:
        raise ValueError("El tope diario admite de 1 a 48 bloqueos automaticos.")
    now = datetime.now(timezone.utc)
    return {
        "version": 1, "action": "auto_block_peer", "station": policy["station"],
        "interface": policy["interface"], "peer_ip": policy["peer_ip"], "peer_key": policy["peer_key"],
        "policy_sha256": policy["digest"], "approver": approver,
        "max_seconds": check_seconds(args.max_seconds), "max_blocks_per_day": args.max_blocks_per_day,
        "not_before": now.isoformat(timespec="seconds"),
        "not_after": (now + timedelta(days=args.days)).isoformat(timespec="seconds"),
    }


def aware_date(value):
    stamp = datetime.fromisoformat(value)
    if stamp.utcoffset() is None:
        raise ValueError("La vigencia requiere fechas con zona horaria explicita.")
    return stamp


def validate_authorization(raw, signature, policy):
    authorization = strict_json(raw)
    approver = identifier(authorization["approver"])
    if approver not in policy["approvers"]:
        raise ValueError("Aprobador fuera de la politica local.")
    verify_signature(raw, signature, approver, policy["approvers"][approver], namespace=NAMESPACE_AUTO)
    if (authorization["version"] != 1 or authorization["action"] != "auto_block_peer"
            or authorization["policy_sha256"] != policy["digest"]):
        raise ValueError("La autorizacion firmada usa otra politica o accion.")
    for key in ("station", "interface", "peer_ip", "peer_key"):
        if authorization[key] != policy[key]:
            raise ValueError("La autorizacion no corresponde al destino verificado.")
    check_seconds(authorization["max_seconds"])
    per_day = authorization["max_blocks_per_day"]
    if type(per_day) is not int or not 1 <= per_day <= 48:
        raise ValueError("Tope diario de bloqueos automaticos invalido.")
    begin = aware_date(authorization["not_before"])
    end = aware_date(authorization["not_after"])
    now = datetime.now(timezone.utc)
    if not begin <= now <= end or end - begin > timedelta(days=MAX_AUTHORIZATION_DAYS):
        raise ValueError("La autorizacion automatica esta vencida o fuera de vigencia.")
    return authorization


def auto_allowance(directory, policy, limit):
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    with closing(sqlite3.connect(directory / "auto-usage.sqlite3", timeout=5)) as ledger, ledger:
        ledger.execute("PRAGMA synchronous=FULL")
        ledger.execute("CREATE TABLE IF NOT EXISTS usage (at TEXT, day TEXT, policy TEXT)")
        ledger.execute("DELETE FROM usage WHERE day < ?", (today,))
        used = ledger.execute("SELECT count(*) FROM usage WHERE day=? AND policy=?",
                              (today, policy["digest"])).fetchone()[0]
        if used >= limit:
            raise ValueError("Se alcanzo el tope diario de bloqueos automaticos de la autorizacion.")
        ledger.execute("INSERT INTO usage VALUES (?,?,?)", (now.isoformat(), today, policy["digest"]))


def publish_result(results, name, outcome):
    with tempfile.NamedTemporaryFile(dir=results, prefix=".result-", delete=False) as stream:
        stage = Path(stream.name)
        try:
            stream.write(json.dumps(outcome, sort_keys=True).encode("ascii"))
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            os.replace(stage, results / name)
        finally:
            stage.unlink(missing_ok=True)


def handle_order(path, authorization, policy, directory):
    order = strict_json(read_file(path))
    if order["version"] != 1:
        raise ValueError("Version de orden automatica invalida.")
    case = identifier(order["case"])
    seconds = min(check_seconds(order["seconds"]), authorization["max_seconds"])
    active = own_table(policy)
    if active:
        return {"state": "already_blocked", "case": case, "peer_ip": policy["peer_ip"]}
    binding = live_binding(policy, require_session=False)
    auto_allowance(directory, policy, authorization["max_blocks_per_day"])
    batch = lease_batch(policy, {"seconds": seconds, "case": case, "binding": binding}, active is not None)
    command(NFT, "-c", "-f", "-", data=batch)
    audit("auto_block_requested", station=policy["station"], case=case,
          approver=authorization["approver"], peer=policy["peer_ip"], seconds=seconds)
    command(NFT, "-f", "-", data=batch)
    audit("auto_block_applied", station=policy["station"], case=case)
    return {"state": "blocked", "case": case, "peer_ip": policy["peer_ip"], "seconds": seconds}


def spool_directory(path, group_writable):
    info = path.stat()
    world = info.st_mode & 0o002 and not info.st_mode & stat.S_ISVTX
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or world or (
        not group_writable and info.st_mode & 0o022
    ):
        raise ValueError(f"El directorio {path} debe pertenecer a root con escritura controlada.")
    return path


def auto_consume(args, policy, directory):
    orders = spool_directory(args.orders, group_writable=True)
    results = spool_directory(args.results, group_writable=False)
    try:
        authorization = validate_authorization(
            read_file(args.authorization, protected=True), read_file(args.auth_signature, protected=True), policy,
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        audit("auto_authorization_invalid", station=policy["station"], error=str(error))
        for order_path in sorted(orders.glob("order-*.json")):
            if order_path.is_file():
                publish_result(results, order_path.stem + ".result.json",
                               {"state": "rejected", "error": str(error)})
                order_path.unlink(missing_ok=True)
        return {"processed": [], "error": str(error)}
    processed = []
    for order_path in sorted(orders.glob("*")):
        name = order_path.name
        if not order_path.is_file() or not re.fullmatch(r"order-[A-Za-z0-9._-]{1,80}\.json", name):
            if order_path.is_file() and time.time() - order_path.stat().st_mtime > 120:
                audit("auto_order_discarded", station=policy["station"], order=name)
                order_path.unlink(missing_ok=True)
            continue
        try:
            outcome = handle_order(order_path, authorization, policy, directory)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            outcome = {"state": "rejected", "error": str(error)}
            audit("auto_block_rejected", station=policy["station"], order=name, error=str(error))
        publish_result(results, name[: -len(".json")] + ".result.json", outcome)
        order_path.unlink(missing_ok=True)
        processed.append({"order": name} | outcome)
    horizon = time.time() - 72 * 3600
    for stale in results.glob("*.result.json"):
        if stale.stat().st_mtime < horizon:
            stale.unlink(missing_ok=True)
    return {"processed": processed}


@contextmanager
def operation_directory(policy_path):
    parent = policy_path.parent.stat()
    if parent.st_uid != 0 or parent.st_mode & 0o022:
        raise ValueError("La politica debe estar en un directorio protegido de root.")
    directory = policy_path.parent / ".defender-state"
    directory.mkdir(mode=0o700, exist_ok=True)
    attributes = directory.lstat()
    if not stat.S_ISDIR(attributes.st_mode) or attributes.st_uid != 0 or attributes.st_mode & 0o077:
        raise ValueError("El directorio de estado debe pertenecer a root y usar modo 0700.")
    with (directory / "operations.lock").open("a", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=Path("/etc/defender-containment/site.json"))
    operations = parser.add_subparsers(dest="operation", required=True)
    plan = operations.add_parser("prepare")
    plan.add_argument("--case", required=True)
    plan.add_argument("--approver", required=True)
    plan.add_argument("--seconds", type=int, required=True)
    submit = operations.add_parser("apply")
    submit.add_argument("--request", type=Path, required=True)
    submit.add_argument("--signature", type=Path, required=True)
    standing = operations.add_parser("prepare-auto")
    standing.add_argument("--approver", required=True)
    standing.add_argument("--max-seconds", type=int, required=True)
    standing.add_argument("--days", type=int, required=True)
    standing.add_argument("--max-blocks-per-day", type=int, required=True)
    consume = operations.add_parser("auto-consume")
    consume.add_argument("--orders", type=Path, default=Path("/var/lib/defender-containment/orders"))
    consume.add_argument("--results", type=Path, default=Path("/var/lib/defender-containment/results"))
    consume.add_argument("--authorization", type=Path,
                         default=Path("/etc/defender-containment/auto-authorization.json"))
    consume.add_argument("--auth-signature", type=Path,
                         default=Path("/etc/defender-containment/auto-authorization.json.sig"))
    operations.add_parser("release").add_argument("--case", required=True)
    operations.add_parser("status")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("Ejecutar bajo la autoridad local del firewall.")
        os.umask(0o077)
        syslog.openlog("defender-vpn-containment", facility=syslog.LOG_AUTHPRIV)
        with operation_directory(args.policy) as directory:
            policy = policy_data(args.policy)
            if args.operation == "prepare":
                result = prepare(args, policy)
            elif args.operation == "prepare-auto":
                result = prepare_auto(args, policy)
            elif args.operation == "auto-consume":
                result = auto_consume(args, policy, directory)
            elif args.operation == "apply":
                result = apply(args, policy, directory)
            elif args.operation == "release":
                case = identifier(args.case)
                if own_table(policy) is not None:
                    command(NFT, "delete", "table", "netdev", policy["table"])
                audit("released", station=policy["station"], case=case, peer=policy["peer_ip"])
                result = {"state": "released", "case": case}
            else:
                result = {"table": policy["table"], "blocked": own_table(policy) or []}
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(f"Defender: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
