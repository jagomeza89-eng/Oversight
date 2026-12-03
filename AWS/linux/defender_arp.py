
"""Observe unexpected Ethernet/IPv4 ARP claims on a security mirror."""

from datetime import datetime, timezone
import ipaddress
import json
import re
import socket
import struct
import time

ETH_P_ARP = 0x0806
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
PACKET_IGNORE_OUTGOING = 23
HEARTBEAT_INTERVAL = 30


def identities(claims, capture_networks):
    networks = [ipaddress.ip_network(item) for item in capture_networks]
    if not isinstance(claims, list) or len(claims) > 256:
        raise ValueError("Se admiten hasta 256 asociaciones ARP aprobadas.")
    expected = {}
    for value in claims:
        address, hardware = value.split("=", maxsplit=1)
        address = ipaddress.IPv4Address(address)
        if address.is_unspecified or not any(address in network for network in networks):
            raise ValueError("La identidad ARP debe estar dentro del alcance IPv4 de captura.")
        if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", hardware):
            raise ValueError("La identidad ARP requiere una MAC Ethernet valida.")
        mac = bytes.fromhex(hardware.replace(":", ""))
        if not any(mac) or mac[0] & 1:
            raise ValueError("La MAC aprobada debe ser unicast y distinta de cero.")
        expected.setdefault(address.packed, set()).add(mac)
    return expected


def unexpected_claim(frame, expected):
    if len(frame) < 42 or frame[12:14] != b"\x08\x06" or frame[14:20] != b"\x00\x01\x08\x00\x06\x04":
        return None
    if frame[20:22] not in {b"\x00\x01", b"\x00\x02"}:
        return None
    address = frame[28:32]
    permitted = expected.get(address)
    if not permitted:
        return None
    sender = frame[22:28]
    ethernet_source = frame[6:12]
    if sender in permitted and sender == ethernet_source:
        return None
    return {
        "claimed_ip": str(ipaddress.IPv4Address(address)),
        "arp_sender_mac": sender.hex(":"),
        "ethernet_source_mac": ethernet_source.hex(":"),
        "reason": "unexpected_sender_mac" if sender not in permitted else "ethernet_source_mismatch",
    }


def observe(interface, expected):
    if not expected:
        raise ValueError("Configurar al menos una identidad con --arp-watch para iniciar esta unidad.")
    membership = struct.pack("=IHH8s", socket.if_nametoindex(interface), PACKET_MR_PROMISC, 0, b"\0" * 8)
    last_alert = {}
    inspected = 0
    suppressed = 0
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP)) as capture:
        capture.bind((interface, ETH_P_ARP))
        capture.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, membership)
        capture.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
        capture.settimeout(2)
        heartbeat_at = time.monotonic()
        while True:
            try:
                frame = capture.recv(64)
            except TimeoutError:
                frame = b""
            now = time.monotonic()
            if now >= heartbeat_at:
                record("stats", interface, arp_frames=inspected, suppressed_alerts=suppressed)
                heartbeat_at = now + HEARTBEAT_INTERVAL
            if not frame:
                continue
            inspected += 1
            anomaly = unexpected_claim(frame, expected)
            if not anomaly:
                continue
            address = anomaly["claimed_ip"]
            if now - last_alert.get(address, float("-inf")) < HEARTBEAT_INTERVAL:
                suppressed += 1
                continue
            last_alert[address] = now
            record("arp_identity_conflict", interface, **anomaly)


def record(kind, interface, **details):
    print(json.dumps({
        "event_type": kind, "interface": interface,
        "timestamp": datetime.now(timezone.utc).isoformat(), **details,
    }), flush=True)
