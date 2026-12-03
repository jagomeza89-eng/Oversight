
"""Create a WireGuard host-to-host configuration for Defender."""
import argparse
import base64
import binascii
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

WG = "/usr/bin/wg"
RFC1918 = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def interface_name(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", value) or value == "lo":
        raise ValueError("Interfaz WireGuard invalida.")
    return value


def private_ip(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in RFC1918):
        raise ValueError("La direccion VPN debe ser IPv4 privada (RFC 1918).")
    return str(address)


def host(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        labels = value.split(".")
        if len(value) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
            raise ValueError("Nombre de host invalido.") from None
        return value.lower()
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local:
        raise ValueError("Direccion del endpoint invalida.")
    return str(address)


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError("Puerto fuera de rango.")
    return number


def private_file(path, maximum=4096):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        attributes = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(attributes.st_mode)
            or attributes.st_uid != os.geteuid()
            or stat.S_IMODE(attributes.st_mode) not in {0o600, 0o400}
        ):
            raise ValueError("El secreto debe ser un archivo propio con modo 0600 o 0400.")
        data = stream.read(maximum + 1)
        if not data or len(data) > maximum:
            raise ValueError("Longitud invalida del archivo secreto.")
        return data


def wireguard_key(value):
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError("Formato de clave WireGuard invalido.") from error
    if len(decoded) != 32 or not any(decoded) or base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Longitud o representacion de clave WireGuard invalida.")
    return value


def publish(path, raw, replace):
    if not path.is_absolute() or path.suffix != ".conf":
        raise ValueError("Usar una ruta absoluta .conf.")
    interface_name(path.stem)
    parent = path.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise ValueError("El directorio de configuracion debe ser propio y protegido.")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".defender-wg-", delete=False) as stream:
        stage = Path(stream.name)
        try:
            stream.write(raw.encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
            if replace:
                os.replace(stage, path)
            else:
                os.link(stage, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            stage.unlink(missing_ok=True)


def configure(args):
    own_address = private_ip(args.address)
    peer_address = private_ip(args.peer_address)
    if own_address == peer_address:
        raise ValueError("Las direcciones de los dos peers deben ser distintas.")
    key = wireguard_key(private_file(args.key_file, maximum=128).decode("ascii").strip())
    local_public = subprocess.check_output([WG, "pubkey"], input=key + "\n", text=True, timeout=5).strip()
    peer_public = wireguard_key(args.peer_key)
    if local_public == peer_public:
        raise ValueError("Cada equipo requiere una identidad WireGuard distinta.")

    local = ["[Interface]", f"Address = {own_address}/32", f"PrivateKey = {key}"]
    peer = ["[Peer]", f"PublicKey = {peer_public}", f"AllowedIPs = {peer_address}/32"]
    if args.role == "hub":
        local.append(f"ListenPort = {port(args.listen_port)}")
    else:
        endpoint = host(args.endpoint)
        endpoint = f"[{endpoint}]" if ":" in endpoint else endpoint
        peer += [f"Endpoint = {endpoint}:{port(args.endpoint_port)}", "PersistentKeepalive = 25"]

    publish(args.output, "\n".join(local + [""] + peer) + "\n", args.replace)
    return {"role": args.role, "interface": args.output.stem, "address": own_address, "peer_address": peer_address}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    roles = parser.add_subparsers(dest="role", required=True)
    for role in ("hub", "station"):
        command = roles.add_parser(role)
        command.add_argument("--address", required=True)
        command.add_argument("--peer-address", required=True)
        command.add_argument("--key-file", required=True, type=Path)
        command.add_argument("--peer-key", required=True)
        command.add_argument("--output", required=True, type=Path)
        command.add_argument("--replace", action="store_true")
        if role == "hub":
            command.add_argument("--listen-port", required=True)
        else:
            command.add_argument("--endpoint", required=True)
            command.add_argument("--endpoint-port", required=True)
    try:
        print(json.dumps(configure(parser.parse_args())))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Defender VPN: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
