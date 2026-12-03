"""Exercise the autonomous responder: triggers, auto cases, containment orders and LLM triage."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
PY = ["python3", "-B"]
STORE = str(ROOT / "linux/defender-store.py")
RESPOND = str(ROOT / "linux/defender-respond.py")
PRIVATE = "MARKER_PRIVATE"

TRIAGE_STUB = """
import json, sys
arguments = sys.argv[1:]
assert "--source" in arguments and arguments[arguments.index("--source") + 1] == "stored"
evidence = json.load(sys.stdin)
assert all("MARKER" not in json.dumps(row.get("details", {}).get("payload", "")) for row in evidence["events"])
print(json.dumps({"source": "stored", "signal_count": len(evidence["events"]), "analysis": {
    "risk": "critical", "classification": "network_impersonation",
    "summary": "Veredicto del contrato de laboratorio.", "actions": ["correlate_alerts"],
}}))
"""
FAILING_STUB = "import sys; print('IA de laboratorio no disponible', file=sys.stderr); sys.exit(1)"


def run(args, stdin=None, expect=0):
    result = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=30)
    if result.returncode != expect:
        raise AssertionError(f"{args}\nrc={result.returncode} esperado={expect}\n{result.stdout}\n{result.stderr}")
    return result


def time_iso(seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def analysis_block(script):
    return {
        "script": str(script), "python": "/usr/bin/python3",
        "region": "us-east-1", "model": "synthetic-contract",
        "contain_on_risk": ["critical"],
    }


def write_config(path, directory, playbooks, analysis=None, **overrides):
    doc = {
        "station_label": "Estacion Lab",
        "events_db": str(directory / "events.sqlite3"),
        "state_db": str(directory / "respond.sqlite3"),
        "store_script": STORE,
        "orders_dir": str(directory / "orders"),
        "results_dir": str(directory / "results"),
        "channel": "stdout",
        "playbooks": playbooks,
    } | overrides
    if analysis is not None:
        doc["analysis"] = analysis
    path.write_text(json.dumps(doc), encoding="ascii")
    path.chmod(0o600)
    return path


def respond(config, action="run", expect=0):
    result = run(PY + [RESPOND, "--config", str(config), action], expect=expect)
    return json.loads(result.stdout) if result.stdout.strip() else {}


def lab():
    with tempfile.TemporaryDirectory(prefix="defender-respond-lab-") as name:
        directory = Path(name)
        (directory / "orders").mkdir()
        (directory / "results").mkdir()
        stub = directory / "triage-stub.py"
        stub.write_text(TRIAGE_STUB, encoding="ascii")
        station, sensor = str(uuid.uuid4()), str(uuid.uuid4())
        base = PY + [STORE, "--db", str(directory / "events.sqlite3")]
        run(base + ["init", "--station", station, "--sensor", sensor])
        run(base + ["import", "--source", "arp"], stdin=json.dumps({
            "timestamp": time_iso(), "event_type": "arp_identity_conflict", "claimed_ip": "192.0.2.20",
            "arp_sender_mac": "02:11:22:33:44:55", "ethernet_source_mac": "02:11:22:33:44:56",
            "interface": "lab0", "reason": "unexpected_sender_mac",
        }))
        run(base + ["import", "--source", "suricata"], stdin=json.dumps({
            "timestamp": time_iso(), "event_type": "alert", "src_ip": "192.0.2.15", "dest_ip": "192.0.2.20",
            "proto": "TCP", "dest_port": 443, "alert": {"signature_id": 1999101, "severity": 1},
            "payload": PRIVATE,
        }))
        playbooks = [
            {"name": "contencion_proveedor", "kinds": ["arp_identity_conflict"], "action": "contain",
             "seconds": 600, "window_seconds": 3600, "cooldown_seconds": 3600},
            {"name": "rafagas_red", "sid_range": [1999100, 1999199], "action": "case",
             "window_seconds": 3600, "cooldown_seconds": 3600},
        ]
        config = write_config(directory / "site.json", directory, playbooks, analysis_block(stub))

        first = respond(config)
        assert len(first["triggered"]) == 2 and first["failures"] == 0, first
        by_name = {item["playbook"]: item for item in first["triggered"]}
        assert by_name["contencion_proveedor"]["contained"]
        assert by_name["rafagas_red"]["contained"], "El veredicto critico de la IA debe solicitar contencion."
        for item in first["triggered"]:
            assert "IA: riesgo critical" in item["message"] and PRIVATE not in item["message"]
            assert "192.0.2" not in item["message"]
        orders = sorted((directory / "orders").glob("order-*.json"))
        assert len(orders) == 2
        # Both orders share one cycle timestamp; UUID ordering is intentionally arbitrary.
        by_case = {json.loads(path.read_text(encoding="ascii"))["case"]:
                   json.loads(path.read_text(encoding="ascii")) for path in orders}
        payload = by_case[by_name["contencion_proveedor"]["incident"]]
        assert payload["version"] == 1 and payload["seconds"] == 600
        assert by_case[by_name["rafagas_red"]["incident"]]["seconds"] == 1800

        incidents = json.loads(run(base + ["incidents"]).stdout)
        assert len(incidents) == 2
        case = json.loads(run(base + ["incident", "--incident",
                                      by_name["contencion_proveedor"]["incident"]]).stdout)
        assert any(entry["action"] == "attached" for entry in case["history"])

        assert respond(config)["triggered"] == [], "El enfriamiento debe impedir repetir la respuesta."

        blocked_name = Path(orders[0].name).stem + ".result.json"
        (directory / "results" / blocked_name).write_text(json.dumps({"state": "blocked", "seconds": 600}))
        picked = respond(config)
        assert [item["state"] for item in picked["results"]] == ["blocked"]
        rejected_name = Path(orders[1].name).stem + ".result.json"
        (directory / "results" / rejected_name).write_text(
            json.dumps({"state": "rejected", "error": "tope diario"}))
        picked = respond(config, expect=2)
        assert [item["state"] for item in picked["results"]] == ["rejected"]
        assert respond(config, "status")["pending_orders"] == []

        failing = directory / "triage-caido.py"
        failing.write_text(FAILING_STUB, encoding="ascii")
        run(base + ["import", "--source", "windows"], stdin=json.dumps({
            "schema_version": 1, "station_id": station, "endpoint_id": str(uuid.uuid4()),
            "window_start_utc": time_iso(-300), "window_end_utc": time_iso(10), "coverage_status": "readable",
            "channels": [{"status": "readable"}],
            "events": [{"timestamp_utc": time_iso(), "signal": "external_device_connected", "event_id": 6416,
                        "record_id": 7, "channel": "Security",
                        "provider": "Microsoft-Windows-Security-Auditing"}],
        }))
        extra = [{"name": "usb_desconocido", "kinds": ["external_device_connected"], "action": "case",
                  "window_seconds": 3600, "cooldown_seconds": 3600}]
        config = write_config(directory / "site.json", directory, extra, analysis_block(failing))
        degraded = respond(config)
        (usb,) = degraded["triggered"]
        assert not usb["contained"] and "IA: sin analisis disponible" in usb["message"]

        state = respond(config, "status")
        assert len(state["actions"]) >= 5
        assert any(row["result"] == "bloqueo_solicitado" for row in state["actions"])


if __name__ == "__main__":
    if os.name != "posix":
        raise RuntimeError("Ejecutar esta prueba en el Ubuntu de laboratorio.")
    lab()
    print("OK: disparo determinista, caso automatico, orden de contencion, veredicto IA, enfriamiento y resultados.")
