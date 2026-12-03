
"""Run in an Ubuntu lab using sudo unshare --mount --propagation private --net python3 -B tests/lab-containment.py."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "linux/defender-vpn-containment.py"
LEGACY = ROOT / "linux/defender-containment.py"
VENDOR = "defender-vendor-lab"
CRITICAL = "defender-critical-lab"
SERVER = ("10.157.31.1", 43001)
CLIENT = ("10.157.31.2", 43002)
CRITICAL_SERVER = ("198.51.100.1", 43001)
CRITICAL_CLIENT = ("198.51.100.2", 43002)


def run(*command, data=None, expected=True):
    result = subprocess.run(command, input=data, text=True, capture_output=True, timeout=15)
    if (result.returncode == 0) != expected:
        raise AssertionError(f"{Path(command[0]).name}: rc={result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


def receive(sock, expected):
    try:
        actual = sock.recv(64)
    except TimeoutError:
        assert expected is None, f"no se recibio {expected}"
    else:
        assert actual == expected, f"se recibio {actual} en lugar de {expected}"


def client_command(client, text, response):
    client.stdin.write(text + "\n")
    client.stdin.flush()
    assert client.stdout.readline().strip() == response


def client_process(namespace, local, remote):
    script = """
import socket
import sys
local_ip, local_port, remote_ip, remote_port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((local_ip, int(local_port)))
    sock.settimeout(0.45)
    print("ready")
    for line in sys.stdin:
        if line.strip() == "send":
            sock.sendto(b"ping", (remote_ip, int(remote_port)))
            print("sent")
        else:
            try:
                print(sock.recv(64).decode())
            except TimeoutError:
                print("blocked")
"""
    return subprocess.Popen(
        ["ip", "netns", "exec", namespace, "python3", "-u", "-c", script,
         local[0], str(local[1]), remote[0], str(remote[1])],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )


@contextmanager
def continuity_probe():
    script = """
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("198.51.100.2", 43003))
    print("ready", flush=True)
    while True:
        data, address = sock.recvfrom(64)
        sock.sendto(data, address)
"""
    with subprocess.Popen(
        ["ip", "netns", "exec", CRITICAL, "python3", "-u", "-c", script], stdout=subprocess.PIPE, text=True,
    ) as responder:
        if responder.stdout.readline().strip() != "ready":
            raise RuntimeError("El servicio critico de laboratorio no inicio.")
        stop = threading.Event()
        result = {"probes": 0, "failures": 0, "longest_ms": 0.0}

        def probe():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("198.51.100.2", 43003))
                sock.settimeout(0.25)
                while not stop.is_set():
                    token = result["probes"].to_bytes(8, "big")
                    began = time.monotonic()
                    try:
                        sock.send(token)
                        if sock.recv(64) != token:
                            result["failures"] += 1
                        elapsed_ms = (time.monotonic() - began) * 1000
                        result["longest_ms"] = max(result["longest_ms"], elapsed_ms)
                    except OSError:
                        result["failures"] += 1
                    result["probes"] += 1
                    stop.wait(0.02)

        thread = threading.Thread(target=probe)
        thread.start()
        try:
            yield result
        finally:
            stop.set()
            thread.join(timeout=2)
            responder.terminate()


def pair(namespace, link, addresses):
    gateway, node = addresses
    run("ip", "link", "add", link, "type", "veth", "peer", "name", "ethlab")
    run("ip", "link", "set", "ethlab", "netns", namespace)
    run("ip", "addr", "add", gateway, "dev", link)
    run("ip", "link", "set", link, "up")
    run("ip", "-n", namespace, "addr", "add", node, "dev", "ethlab")
    run("ip", "-n", namespace, "link", "set", "ethlab", "up")


def wg_key(path):
    private = run("wg", "genkey").stdout
    path.write_text(private, encoding="ascii")
    return run("wg", "pubkey", data=private).stdout.strip()


def setup(directory):
    pair(VENDOR, "vendor-wire", ("192.0.2.1/30", "192.0.2.2/30"))
    pair(CRITICAL, "critical-wire", ("198.51.100.1/30", "198.51.100.2/30"))
    local_key = wg_key(directory / "gateway.key")
    peer_key = wg_key(directory / "peer.key")
    run("ip", "link", "add", "vendor-wg", "type", "wireguard")
    run("wg", "set", "vendor-wg", "private-key", str(directory / "gateway.key"), "listen-port", "25181",
        "peer", peer_key, "allowed-ips", f"{CLIENT[0]}/32")
    run("ip", "addr", "add", f"{SERVER[0]}/32", "dev", "vendor-wg")
    run("ip", "link", "set", "vendor-wg", "up")
    run("ip", "route", "add", f"{CLIENT[0]}/32", "dev", "vendor-wg")
    run("ip", "-n", VENDOR, "link", "add", "client-wg", "type", "wireguard")
    run("ip", "netns", "exec", VENDOR, "wg", "set", "client-wg", "private-key", str(directory / "peer.key"),
        "peer", local_key, "allowed-ips", f"{SERVER[0]}/32", "endpoint", "192.0.2.1:25181")
    run("ip", "-n", VENDOR, "addr", "add", f"{CLIENT[0]}/32", "dev", "client-wg")
    run("ip", "-n", VENDOR, "link", "set", "client-wg", "up")
    run("ip", "-n", VENDOR, "route", "add", f"{SERVER[0]}/32", "dev", "client-wg")
    run("nft", "-f", "-", data="""
table inet lab_baseline {
    chain input {
        type filter hook input priority 0; policy accept;
        ct state established counter accept
    }
}
""")
    key = directory / "approver"
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
    approver = " ".join(key.with_suffix(".pub").read_text(encoding="ascii").split()[:2])
    policy = {
        "station": "lab", "interface": "vendor-wg", "interface_public_key": local_key,
        "peer_public_key": peer_key, "peer_ipv4": CLIENT[0], "vendor_cidr": "10.157.31.0/24",
        "protected_cidrs": ["198.51.100.0/30"], "approvers": {"security": approver},
    }
    (directory / "site.json").write_text(json.dumps(policy), encoding="ascii")
    return policy


def exercise(directory, policy, vendor, critical):
    cli = ("python3", "-B", str(CLI), "--policy", str(directory / "site.json"))

    def request(name, seconds=30, edit=None):
        payload = run(*cli, "prepare", "--case", name, "--approver", "security", "--seconds", str(seconds)).stdout
        item = directory / f"{name}.json"
        if edit:
            data = json.loads(payload)
            edit(data)
            payload = json.dumps(data)
        item.write_text(payload, encoding="ascii")
        run("ssh-keygen", "-Y", "sign", "-f", str(directory / "approver"), "-n", "defender-containment", str(item))
        return "apply", "--request", str(item), "--signature", str(item) + ".sig"

    def check_pair(server, client, address):
        client_command(client, "send", "sent")
        receive(server, b"ping")
        server.sendto(b"pong", address)
        client_command(client, "receive", "pong")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as vital:
        server.bind(SERVER)
        server.settimeout(0.6)
        vital.bind(CRITICAL_SERVER)
        vital.settimeout(0.6)
        check_pair(server, vendor, CLIENT)
        check_pair(vital, critical, CRITICAL_CLIENT)
        assert not json.loads(run(*cli, "status").stdout)["blocked"]

        # An approved target cannot overlap the independent critical range.
        bad_policy = directory / "overlap.json"
        bad_policy.write_text(json.dumps(policy | {"protected_cidrs": ["10.157.31.0/24"]}), encoding="ascii")
        assert "separada" in run("python3", "-B", str(CLI), "--policy", str(bad_policy), "status", expected=False).stderr

        wrong_age = request("expired", edit=lambda data: data.update(issued_boottime_ns=0))
        assert "vencida" in run(*cli, *wrong_age, expected=False).stderr
        changed = request("tampered")
        with Path(changed[2]).open("a", encoding="ascii") as order:
            order.write(" ")
        assert "firma" in run(*cli, *changed, expected=False).stderr
        drift = request("drift")
        run("wg", "set", "vendor-wg", "peer", policy["peer_public_key"], "allowed-ips", "10.157.31.3/32")
        assert "unico peer" in run(*cli, *drift, expected=False).stderr
        run("wg", "set", "vendor-wg", "peer", policy["peer_public_key"], "allowed-ips", f"{CLIENT[0]}/32")

        order = request("target")
        run(*cli, *order)
        client_command(vendor, "send", "sent")
        receive(server, None)
        server.sendto(b"pong", CLIENT)
        client_command(vendor, "receive", "blocked")
        check_pair(vital, critical, CRITICAL_CLIENT)
        run(*cli, "release", "--case", "target")
        check_pair(server, vendor, CLIENT)
        assert "ya se utilizo" in run(*cli, *order, expected=False).stderr

        timed = request("timed", seconds=3)
        run(*cli, *timed)
        client_command(vendor, "send", "sent")
        receive(server, None)
        time.sleep(3.1)
        check_pair(server, vendor, CLIENT)
        check_pair(vital, critical, CRITICAL_CLIENT)
        assert not json.loads(run(*cli, "status").stdout)["blocked"]
        assert "lab_baseline" in run("nft", "list", "tables").stdout
        assert "defender_containment_v1" not in run("nft", "list", "tables").stdout

        autonomous(directory, cli, server, vendor, lambda: check_pair(vital, critical, CRITICAL_CLIENT))

    assert "invalid choice" in run("python3", str(LEGACY), "block", expected=False).stderr


def write_order(orders, name, case, seconds=30):
    body = json.dumps({"version": 1, "case": case, "seconds": seconds, "requested_at": "lab"})
    path = orders / name
    path.write_text(body, encoding="ascii")
    path.chmod(0o644)


def sign_auto(directory, path):
    run("ssh-keygen", "-Y", "sign", "-f", str(directory / "approver"),
        "-n", "defender-containment-auto", str(path))


def autonomous(directory, cli, server, vendor, critical_flow):
    orders = directory / "orders"
    results = directory / "results"
    orders.mkdir()
    orders.chmod(0o770)
    results.mkdir()
    results.chmod(0o755)
    authorization = directory / "auto.json"
    authorization.write_text(run(
        *cli, "prepare-auto", "--approver", "security", "--max-seconds", "60",
        "--days", "7", "--max-blocks-per-day", "1",
    ).stdout, encoding="ascii")
    sign_auto(directory, authorization)
    consume = (*cli, "auto-consume", "--orders", str(orders), "--results", str(results),
               "--authorization", str(authorization), "--auth-signature", f"{authorization}.sig")

    write_order(orders, "order-lab1.json", "auto-lab")
    (first,) = json.loads(run(*consume).stdout)["processed"]
    assert first["state"] == "blocked" and first["seconds"] == 30, first
    assert json.loads((results / "order-lab1.result.json").read_text(encoding="ascii"))["state"] == "blocked"
    assert not list(orders.glob("order-*"))
    client_command(vendor, "send", "sent")
    receive(server, None)
    server.sendto(b"pong", CLIENT)
    client_command(vendor, "receive", "blocked")
    critical_flow()

    write_order(orders, "order-lab2.json", "auto-lab-bis")
    (second,) = json.loads(run(*consume).stdout)["processed"]
    assert second["state"] == "already_blocked", second
    run(*cli, "release", "--case", "auto-lab")

    write_order(orders, "order-lab3.json", "auto-lab-tope")
    (third,) = json.loads(run(*consume).stdout)["processed"]
    assert third["state"] == "rejected" and "tope diario" in third["error"], third

    expired = json.loads(authorization.read_text(encoding="ascii"))
    expired["not_before"] = "2020-01-01T00:00:00+00:00"
    expired["not_after"] = "2020-01-02T00:00:00+00:00"
    stale = directory / "auto-vencida.json"
    stale.write_text(json.dumps(expired), encoding="ascii")
    sign_auto(directory, stale)
    write_order(orders, "order-lab4.json", "auto-lab-vencida")
    outdated = json.loads(run(*cli, "auto-consume", "--orders", str(orders), "--results", str(results),
                              "--authorization", str(stale), "--auth-signature", f"{stale}.sig").stdout)
    assert "vencida" in outdated["error"]
    assert json.loads((results / "order-lab4.result.json").read_text(encoding="ascii"))["state"] == "rejected"

    with authorization.open("a", encoding="ascii") as handle:
        handle.write(" ")
    write_order(orders, "order-lab5.json", "auto-lab-firma")
    tampered = json.loads(run(*consume).stdout)
    assert "firma" in tampered["error"]
    assert not list(orders.glob("order-*"))
    assert not json.loads(run(*cli, "status").stdout)["blocked"]


def test():
    links = json.loads(run("ip", "-json", "link", "show").stdout)
    if os.geteuid() != 0 or {link["ifname"] for link in links} != {"lo"} or run("nft", "list", "tables").stdout:
        raise RuntimeError("Ejecutar como root en un namespace sin interfaces de produccion ni reglas.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="defender-containment-lab-") as path, ExitStack() as stack:
        directory = Path(path)
        for namespace in (VENDOR, CRITICAL):
            run("ip", "netns", "add", namespace)
            stack.callback(run, "ip", "netns", "delete", namespace)
        policy = setup(directory)
        with client_process(VENDOR, CLIENT, SERVER) as vendor, client_process(CRITICAL, CRITICAL_CLIENT, CRITICAL_SERVER) as vital:
            try:
                assert vendor.stdout.readline().strip() == "ready"
                assert vital.stdout.readline().strip() == "ready"
                with continuity_probe() as continuity:
                    exercise(directory, policy, vendor, vital)
                assert continuity["probes"] > 100 and continuity["failures"] == 0, continuity
                print(f"Servicio critico de laboratorio: {continuity['probes']} sondas UDP, 0 fallas.")
            finally:
                for client in (vendor, vital):
                    client.stdin.close()
                    client.wait(timeout=3)
    print("OK: firma, vigencia, no repeticion, identidad cambiante, flujo protegido intacto, revocacion, expiracion "
          "y contencion automatica con autorizacion firmada, tope diario y rechazo de firmas o vigencias invalidas.")


if __name__ == "__main__":
    test()
