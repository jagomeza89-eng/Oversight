
"""Exercise the Defender console: authentication, read views and incident actions."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
PY = ["python3", "-B"]
STORE = str(ROOT / "linux/defender-store.py")
CONSOLE = str(ROOT / "linux/defender-console.py")
PRIVATE = "MARKER_PRIVATE"


def run(args, stdin=None, expect=0):
    result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=30)
    if result.returncode != expect:
        raise AssertionError(f"{args}\nrc={result.returncode} esperado={expect}\n{result.stdout}\n{result.stderr}")
    return result


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def request(port, path, token=None, body=None, expect=200):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode("ascii")
    query = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, headers=headers)
    try:
        with urllib.request.urlopen(query, timeout=10) as response:
            status, payload = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, payload = error.code, error.read()
    if status != expect:
        raise AssertionError(f"{path}: HTTP {status} esperado {expect}: {payload[:400]}")
    if payload.startswith(b"<!doctype html>"):
        return payload.decode("utf-8")
    return json.loads(payload)


def write_config(path, directory, viewer, operator, **overrides):
    doc = {
        "bind": "127.0.0.1", "port": overrides.pop("port"),
        "events_db": str(directory / "events.sqlite3"),
        "notify_db": str(directory / "notify.sqlite3"),
        "respond_db": str(directory / "respond.sqlite3"),
        "viewer_token_file": str(viewer), "operator_token_file": str(operator),
        "store_script": STORE,
    } | overrides
    path.write_text(json.dumps(doc), encoding="ascii")
    path.chmod(0o600)


def token_file(directory, name):
    path = directory / name
    path.write_text(secrets.token_urlsafe(24), encoding="ascii")
    path.chmod(0o600)
    return path, path.read_text(encoding="ascii")


def lab():
    with tempfile.TemporaryDirectory(prefix="defender-console-lab-") as name:
        directory = Path(name)
        station, sensor = str(uuid.uuid4()), str(uuid.uuid4())
        base = PY + [STORE, "--db", str(directory / "events.sqlite3")]
        run(base + ["init", "--station", station, "--sensor", sensor])
        run(base + ["import", "--source", "suricata"], stdin=json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "alert",
            "src_ip": "192.0.2.15", "dest_ip": "192.0.2.20", "proto": "TCP", "dest_port": 443,
            "alert": {"signature_id": 9001, "severity": 2, "signature": PRIVATE}, "payload": PRIVATE,
        }))
        viewer_path, viewer = token_file(directory, "viewer.token")
        operator_path, operator = token_file(directory, "operator.token")
        config = directory / "site.json"
        port = free_port()
        write_config(config, directory, viewer_path, operator_path, port=port)

        bad = directory / "bad.json"
        write_config(bad, directory, viewer_path, operator_path, port=port, bind="0.0.0.0")
        failure = run(PY + [CONSOLE, "--config", str(bad), "--validate"], expect=1)
        assert "TLS" in failure.stderr

        process = subprocess.Popen(PY + [CONSOLE, "--config", str(config)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            for _ in range(50):
                if process.poll() is not None:
                    raise AssertionError(process.stderr.read())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            page = request(port, "/")
            assert "Consola Defender" in page
            request(port, "/api/events", expect=401)
            request(port, "/api/events", token="token-incorrecto-123456", expect=401)

            events = request(port, "/api/events?limit=10", token=viewer)
            assert events and events[0]["kind"] == "network_alert"
            assert PRIVATE not in json.dumps(events)
            overview = request(port, "/api/overview", token=viewer)
            assert overview["station"]["id"] == station and overview["events"] == 1
            assert request(port, "/api/endpoints", token=viewer) == []
            assert request(port, "/api/notices", token=viewer) == []
            assert request(port, "/api/actions", token=viewer) == {"actions": [], "pending_orders": []}
            request(port, "/api/ruta-inexistente", token=viewer, expect=404)

            request(port, "/api/action", token=viewer, body={"action": "open", "title": "x"}, expect=403)
            opened = request(port, "/api/action", token=operator, body={"action": "open", "title": "Caso consola"})
            case = opened["incident"]
            request(port, "/api/action", token=operator, body={"action": "attach", "incident": case, "event": 1})
            request(port, "/api/action", token=operator,
                    body={"action": "attach", "incident": case, "event": 999}, expect=400)
            request(port, "/api/action", token=operator, body={"action": "borrar"}, expect=400)
            detail = request(port, f"/api/incident?id={case}", token=viewer)
            assert [row["action"] for row in detail["history"]] == ["opened", "attached"]
            assert detail["events"][0]["id"] == 1
            request(port, "/api/action", token=operator, body={"action": "close", "incident": case})
            incidents = run(base + ["incidents"])
            assert json.loads(incidents.stdout)[0]["closed"]
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == "__main__":
    if os.name != "posix":
        raise RuntimeError("Ejecutar esta prueba en el Ubuntu de laboratorio.")
    lab()
    print("OK: consola con autenticacion por token, roles, vistas y gestion de incidentes contra el almacen real.")
