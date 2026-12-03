
"""Exercise the Defender notification digest against a local store and a fake WhatsApp endpoint."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import uuid

ROOT = Path(__file__).resolve().parents[1]
PY = ["python3", "-B"]
STORE = str(ROOT / "linux/defender-store.py")
NOTIFY = str(ROOT / "linux/defender-notify.py")
PRIVATE = "MARKER_PRIVATE"
PHONE_ID = "104857600000001"
RECIPIENT = "5215512345678"


def run(args, stdin=None, expect=0):
    result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=30)
    if result.returncode != expect:
        raise AssertionError(f"{args}\nrc={result.returncode} esperado={expect}\n{result.stdout}\n{result.stderr}")
    return result


def time_iso(seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def suricata_event(severity, signature):
    return json.dumps({
        "timestamp": time_iso(), "event_type": "alert", "src_ip": "192.0.2.15", "dest_ip": "192.0.2.20",
        "proto": "TCP", "dest_port": 443, "alert": {"signature_id": signature, "severity": severity},
        "payload": PRIVATE,
    })


def windows_report(station, endpoint, end_offset_seconds, coverage):
    end = time_iso(end_offset_seconds)
    start = time_iso(end_offset_seconds - 600)
    report = {
        "schema_version": 1, "station_id": station, "endpoint_id": endpoint,
        "window_start_utc": start, "window_end_utc": end, "coverage_status": coverage,
        "channels": [{"status": "unavailable" if coverage == "degraded" else "readable"}],
        "events": [],
    }
    if coverage == "degraded":
        report["events"] = [{
            "timestamp_utc": time_iso(end_offset_seconds - 60), "signal": "logon_failed", "event_id": 4625,
            "record_id": 12, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
        }]
    return json.dumps(report)


def endpoint_report(station):
    return json.dumps({
        "schema_version": 1, "collector": "apple_mdm", "platform": "ios",
        "station_id": station, "endpoint_id": str(uuid.uuid4()), "observed_utc": time_iso(),
        "checks": {"passcode": "missing", "passcode_policy": "unknown"},
    })


def write_config(path, directory, **overrides):
    doc = {
        "station_label": "Estacion Lab",
        "events_db": str(directory / "events.sqlite3"),
        "state_db": str(directory / "notify.sqlite3"),
        "channel": "stdout",
        "min_severity": 3,
        "stale_minutes": 0,
        "min_interval_seconds": 0,
        "daily_limit": 40,
        "check_units": [],
    } | overrides
    path.write_text(json.dumps(doc), encoding="ascii")
    path.chmod(0o600)
    return path


def make_certificate(directory, name):
    key = directory / f"{name}.key"
    certificate = directory / f"{name}.pem"
    run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        "-keyout", str(key), "-out", str(certificate),
    ])
    return certificate, key


class QuietServer(HTTPServer):
    def handle_error(self, request, client_address):
        pass


def fake_whatsapp(directory, certificate, key, token):
    log = directory / "whatsapp-requests.jsonl"
    fail_flag = directory / "fail-next"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            with log.open("a", encoding="utf-8") as sink:
                sink.write(json.dumps({
                    "path": self.path, "authorization": self.headers.get("Authorization"),
                    "content_type": self.headers.get("Content-Type"), "body": raw.decode("utf-8"),
                }) + "\n")
            if fail_flag.exists():
                fail_flag.unlink()
                self.send_error(500)
                return
            if self.headers.get("Authorization") != f"Bearer {token}" or self.path != f"/v23.0/{PHONE_ID}/messages":
                self.send_error(401)
                return
            body = json.dumps({"messages": [{"id": "wamid.lab1"}]}).encode("ascii")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = QuietServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1], log, fail_flag


def notify(config, action, expect=0):
    result = run(PY + [NOTIFY, "--config", str(config), action], expect=expect)
    return json.loads(result.stdout) if result.stdout.strip() else {}


def stdout_scenarios(directory, base, station, config):
    first = notify(config, "run")
    assert first["result"] == "sent" and first["new_events"] == 4
    message = first["message"]
    for expected in ("red_sid9001_sev2", "conflicto_arp", "logon_failed", "apple_passcode_missing",
                     "windows_cobertura_degradada", "apple_mdm_cobertura_degradada", "Estacion Lab"):
        assert expected in message, f"Falta {expected} en: {message}"
    for hidden in ("192.0.2", PRIVATE, station, "\n"):
        assert hidden not in message, f"Dato prohibido {hidden} en: {message}"
    assert notify(config, "run")["result"] == "no_changes"

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(4, 9002))
    assert notify(config, "run")["result"] == "no_changes"

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(1, 9003))
    write_config(config, directory, min_interval_seconds=3600)
    assert notify(config, "run", expect=2)["result"] == "deferred_min_interval"
    write_config(config, directory, min_interval_seconds=0)
    paced = notify(config, "run")
    assert paced["result"] == "sent" and "red_sid9003_sev1" in paced["message"]

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(2, 9004))
    write_config(config, directory, daily_limit=1)
    assert notify(config, "run", expect=2)["result"] == "deferred_daily_limit"
    write_config(config, directory)
    assert notify(config, "run")["result"] == "sent"

    run(base + ["import", "--source", "windows"],
        stdin=windows_report(station, str(uuid.uuid4()), -4 * 3600, "readable"))
    write_config(config, directory, stale_minutes=60)
    stale = notify(config, "run")
    assert stale["result"] == "sent" and "windows_informe_atrasado" in stale["issues"]
    write_config(config, directory)

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(2, 9005))
    baseline = notify(config, "baseline")
    assert baseline["result"] == "baseline" and baseline["cursor"] > 0
    assert notify(config, "run")["result"] == "no_changes"

    state = notify(config, "status")
    assert state["cursor"] == baseline["cursor"] and len(state["notices"]) >= 5
    assert any(row["result"] == "entregado" for row in state["notices"])
    print("OK: digesto minimizado, deduplicacion, limites, atrasos, baseline y bitacora en canal local.")


def whatsapp_scenarios(directory, base, config):
    certificate, key = make_certificate(directory, "whatsapp")
    other_certificate, _ = make_certificate(directory, "ajena")
    token = "LabToken" + secrets.token_hex(24)
    token_file = directory / "whatsapp.token"
    token_file.write_text(token, encoding="ascii")
    token_file.chmod(0o600)
    server, port, log, fail_flag = fake_whatsapp(directory, certificate, key, token)
    channel = {
        "token_file": str(token_file), "phone_number_id": PHONE_ID, "to": RECIPIENT,
        "template": "defender_alerta", "language": "es_MX",
        "api_host": "localhost", "api_port": port, "ca_file": str(certificate),
    }
    write_config(config, directory, channel="whatsapp", whatsapp=channel)

    probe = notify(config, "test")
    assert probe["result"] == "test_sent" and probe["delivery"] == "wamid.lab1"

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(1, 9010))
    sent = notify(config, "run")
    assert sent["result"] == "sent" and sent["delivery"] == "wamid.lab1"
    request = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
    body = json.loads(request["body"])
    assert request["authorization"] == f"Bearer {token}"
    assert body["messaging_product"] == "whatsapp" and body["to"] == RECIPIENT
    template = body["template"]
    assert template["name"] == "defender_alerta" and template["language"]["code"] == "es_MX"
    text = template["components"][0]["parameters"][0]["text"]
    assert "red_sid9010_sev1" in text and "192.0.2" not in text and "\n" not in text

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(1, 9011))
    fail_flag.touch()
    assert notify(config, "run", expect=2)["result"] == "delivery_failed"
    retried = notify(config, "run")
    assert retried["result"] == "sent" and "red_sid9011_sev1" in retried["message"]

    run(base + ["import", "--source", "suricata"], stdin=suricata_event(1, 9012))
    write_config(config, directory, channel="whatsapp", whatsapp=channel | {"ca_file": str(other_certificate)})
    distrusted = notify(config, "run", expect=2)
    assert distrusted["result"] == "delivery_failed"
    write_config(config, directory, channel="whatsapp", whatsapp=channel)
    assert notify(config, "run")["result"] == "sent"

    bad_channel = channel | {"ca_file": None}
    bad_channel.pop("ca_file")
    write_config(config, directory, channel="whatsapp", whatsapp=bad_channel)
    failure = run(PY + [NOTIFY, "--config", str(config), "run"], expect=1)
    assert "laboratorio" in failure.stderr
    server.shutdown()
    print("OK: WhatsApp con TLS verificado, plantilla, reintento tras fallo y rechazo de endpoint sin CA explicita.")


def lab():
    with tempfile.TemporaryDirectory(prefix="defender-notify-lab-") as path:
        directory = Path(path)
        station, sensor = str(uuid.uuid4()), str(uuid.uuid4())
        base = PY + [STORE, "--db", str(directory / "events.sqlite3")]
        run(base + ["init", "--station", station, "--sensor", sensor])
        run(base + ["import", "--source", "suricata"], stdin=suricata_event(2, 9001))
        run(base + ["import", "--source", "arp"], stdin=json.dumps({
            "timestamp": time_iso(), "event_type": "arp_identity_conflict", "claimed_ip": "192.0.2.20",
            "arp_sender_mac": "02:11:22:33:44:55", "ethernet_source_mac": "02:11:22:33:44:56",
            "interface": "lab0", "reason": "unexpected_sender_mac",
        }))
        run(base + ["import", "--source", "windows"], stdin=windows_report(station, str(uuid.uuid4()), 5, "degraded"))
        run(base + ["import", "--source", "endpoint"], stdin=endpoint_report(station))
        config = write_config(directory / "site.json", directory)
        stdout_scenarios(directory, base, station, config)
        whatsapp_scenarios(directory, base, config)


if __name__ == "__main__":
    if os.name != "posix":
        raise RuntimeError("Ejecutar esta prueba en el Ubuntu de laboratorio.")
    lab()
    print("OK: avisos de Defender verificados con el almacen local y un canal WhatsApp de laboratorio.")
