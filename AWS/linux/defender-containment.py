
"""Inspect or retire an existing legacy Ethernet containment policy."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import syslog

NFT = "/usr/sbin/nft"
FAMILY = "netdev"
TABLE = "defender_containment_v1"
RUNTIME = Path("/run/defender-containment")
PRIORITY = -500


def command(executable, *args, data=None):
    result = subprocess.run(
        [executable, *args], input=data, capture_output=True, text=True, timeout=15,
    )
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"{executable}: codigo {result.returncode}")
    return result.stdout


def nft_batch(script):
    command(NFT, "-f", "-", data=script)


def nft_objects(*args):
    return json.loads(command(NFT, "--json", *args))["nftables"]


def mac_address(value):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise argparse.ArgumentTypeError("Se requiere una MAC Ethernet individual.")
    address = value.lower()
    if address == "00:00:00:00:00:00" or int(address[:2], 16) & 1:
        raise argparse.ArgumentTypeError("La MAC debe ser unicast y distinta de cero.")
    return address


def case_id(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value):
        raise argparse.ArgumentTypeError("Usar un identificador de cambio o incidente.")
    return value

@contextmanager
def local_lock():
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    with (RUNTIME / "operations.lock").open("a", encoding="ascii") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def audit(action, phase, args, **details):
    data = {
        "action": action, "phase": phase, "case": args.case,
        "operator_uid": os.environ.get("SUDO_UID", str(os.getuid())), **details,
    }
    syslog.syslog(syslog.LOG_NOTICE, json.dumps(data, sort_keys=True))

def state():
    tables = nft_objects("list", "tables")
    if not any(
        row.get("table", {}).get("family") == FAMILY and row["table"]["name"] == TABLE
        for row in tables
    ):
        return None
    rows = nft_objects("list", "table", FAMILY, TABLE)
    chains = {row["chain"]["name"]: row["chain"] for row in rows if "chain" in row}
    sets = {row["set"]["name"]: row["set"] for row in rows if "set" in row}
    if set(chains) != {"ingress", "egress"} or set(sets) != {"blocked", "eligible"}:
        raise ValueError("La tabla de Defender no corresponde a una politica armada.")
    for name, flag in (("eligible", "constant"), ("blocked", "timeout")):
        if sets[name]["type"] != "ether_addr" or sets[name]["flags"] != [flag]:
            raise ValueError("Un conjunto de Defender no tiene el tipo y los atributos esperados.")
    interfaces = set()
    for hook, meta_key, address_field in (("ingress", "iifname", "saddr"), ("egress", "oifname", "daddr")):
        chain = chains[hook]
        if (chain["hook"], chain["prio"], chain["policy"]) != (hook, PRIORITY, "accept"):
            raise ValueError("La cadena de Defender no corresponde a la politica esperada.")
        rules = [row["rule"]["expr"] for row in rows if row.get("rule", {}).get("chain") == hook]
        if len(rules) != 1 or len(rules[0]) != 5:
            raise ValueError("Falta una regla de contencion esperada.")
        location, scope, block, counter, verdict = rules[0]
        match = location["match"]
        iface = match["right"]
        expected = [
            {"match": {"op": "==", "left": {"payload": {"protocol": "ether", "field": address_field}},
                       "right": f"@{name}"}}
            for name in ("eligible", "blocked")
        ]
        if (
            match["left"] != {"meta": {"key": meta_key}} or match["op"] != "=="
            or [scope, block] != expected or "counter" not in counter or verdict != {"drop": None}
        ):
            raise ValueError("La regla de Defender no corresponde al alcance esperado.")
        interfaces.add(iface)
    if len(interfaces) != 1:
        raise ValueError("Las cadenas de Defender no corresponden a una interfaz unica.")
    return {
        "armed": True, "interface": interfaces.pop(),
        "eligible": sets["eligible"].get("elem", []), "blocked": sets["blocked"].get("elem", []),
    }


def mutate(args, policy):
    if policy is None:
        raise ValueError("Armar primero una interfaz aprobada.")
    if args.action == "disarm":
        audit("disarm", "requested", args, interface=policy["interface"])
        nft_batch(f"delete table {FAMILY} {TABLE}\n")
        audit("disarm", "applied", args, interface=policy["interface"])
        print(json.dumps({"armed": False}))
        return

    target = args.mac
    if target not in policy["eligible"]:
        raise ValueError("La MAC no esta en el alcance aprobado para esta interfaz.")
    details = {"mac": target, "interface": policy["interface"]}
    operation = f"delete element {FAMILY} {TABLE} blocked {{ {target} }}"
    audit(args.action, "requested", args, **details)
    nft_batch(operation + "\n")
    audit(args.action, "applied", args, **details)
    print(json.dumps({"action": args.action, "case": args.case, **details}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    release = commands.add_parser("release")
    release.add_argument("--mac", required=True, type=mac_address)
    release.add_argument("--case", required=True, type=case_id)
    commands.add_parser("disarm").add_argument("--case", required=True, type=case_id)
    commands.add_parser("status")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("Se requiere la cuenta administradora del punto de control.")
        syslog.openlog("defender-containment", facility=syslog.LOG_AUTHPRIV)
        with local_lock():
            policy = state()
            if args.action == "status":
                print(json.dumps(policy or {"armed": False}))
            else:
                mutate(args, policy)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Defender: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
