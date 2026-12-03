
"""Exercise Defender's local event store in a private database."""
import concurrent.futures
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
PY = ["python3", "-B"]
STORE = ROOT / "linux/defender-store.py"


def run(base, *args, stdin=None, succeeds=True):
    answer = subprocess.run(base + list(args), input=stdin, text=True, capture_output=True, timeout=20)
    if (answer.returncode == 0) != succeeds:
        raise AssertionError(f"{args}\n{answer.stdout}\n{answer.stderr}")
    return json.loads(answer.stdout) if succeeds else answer.stderr


def time_iso(seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


def integration(directory, live):
    site, sensor, windows = (str(uuid.uuid4()) for _ in range(3))
    database = directory / "events.sqlite3"
    base = PY + [str(STORE), "--db", str(database)]
    run(base, "init", "--station", site, "--sensor", sensor)
    run(base, "init", "--station", str(uuid.uuid4()), "--sensor", sensor, succeeds=False)
    event = {
        "timestamp": time_iso(),
        "event_type": "alert",
        "src_ip": "192.0.2.1", "dest_ip": "192.0.2.7", "proto": "TCP", "dest_port": 443,
        "alert": {"signature_id": 1999101, "severity": 2, "signature": "MARKER_NOT_STORED"},
        "payload": "MARKER_NOT_STORED",
    }
    serialized = json.dumps(event)
    assert run(base, "import", "--source", "suricata", stdin=serialized)["inserted"] == 1
    assert run(base, "import", "--source", "suricata", stdin=serialized)["duplicates"] == 1
    report = {
        "schema_version": 1, "station_id": site, "endpoint_id": windows,
        "window_start_utc": time_iso(-10), "window_end_utc": time_iso(10), "coverage_status": "degraded",
        "channels": [{"status": "unavailable"}],
        "events": [{
            "timestamp_utc": time_iso(), "signal": "logon_failed", "event_id": 4625,
            "record_id": 9, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
        }],
    }
    foreign = json.dumps(report | {"station_id": str(uuid.uuid4())})
    run(base, "import", "--source", "windows", stdin=foreign, succeeds=False)
    original = json.dumps(report)
    first = run(base, "import", "--source", "windows", stdin=original)
    assert first["inserted"] == 1 and first["source"] == "windows" and first["endpoint"] == windows
    assert run(base, "import", "--source", "windows", stdin=original)["duplicates"] == 1
    assert run(base, "status")["windows"][0]["health"] == "degraded"
    assert "MARKER_NOT_STORED" not in json.dumps(run(base, "events"))

    event_row = report["events"][0]
    bad_signal = report | {"events": [dict(event_row, signal="service_installed", record_id=10)]}
    assert "catalogo" in run(base, "import", "--source", "windows", stdin=json.dumps(bad_signal), succeeds=False)
    bound = json.dumps(report | {"events": [dict(event_row, record_id=11)]})
    accepted = run(base, "import", "--source", "windows", "--expect-endpoint", windows, stdin=bound)
    assert accepted["inserted"] == 1 and accepted["endpoint"] == windows
    assert "identidad" in run(base, "import", "--source", "windows", "--expect-endpoint", str(uuid.uuid4()),
                              stdin=json.dumps(report | {"events": [dict(event_row, record_id=12)]}),
                              succeeds=False)
    assert run(base, "import", "--source", "windows", "--expect-endpoint", windows,
               "--expect-collector", "apple_mdm", stdin=bound, succeeds=False)
    sender = directory / "windows-sender"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(sender)], check=True, timeout=20)
    provisioned = run(base, "ssh-key", "--expect-endpoint", windows, "--expect-collector", "windows",
                      stdin=sender.with_suffix(".pub").read_text(encoding="ascii"))
    assert f"import --source windows --expect-endpoint {windows}" in provisioned["authorized_keys"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        script = json.dumps(event | {"timestamp": time_iso(-5)})
        futures = [executor.submit(run, base, "import", "--source", "suricata", stdin=script) for _ in range(8)]
        assert sum(item.result()["inserted"] for item in futures) == 1
    incident = run(base, "open", "--title", "Incidente de prueba")["incident"]
    run(base, "attach", "--incident", incident, "--event", "999", succeeds=False)
    run(base, "attach", "--incident", incident, "--event", "1")
    assert run(base, "attach", "--incident", incident, "--event", "1")["action"] == "already_attached"
    run(base, "close", "--incident", incident)
    assert [line["action"] for line in run(base, "incident", "--incident", incident)["history"]] == [
        "opened", "attached", "closed",
    ]
    run(base, "attach", "--incident", incident, "--event", "2", succeeds=False)

    if live:
        for kind in ("suricata", "arp"):
            assert run(base, "collect", "--source", kind)["inserted"] > 0
            assert run(base, "collect", "--source", kind)["inserted"] == 0
        assert all(item["cursor"] and item["rejected"] == 0 for item in run(base, "status")["streams"])
        resumed = run(base, "reset-stream", "--source", "arp", "--since", time_iso(-3600), "--reason", "Cursor de prueba")
        assert resumed["recorded_gap"]
        assert run(base, "collect", "--source", "arp")["inserted"] == 0
        assert run(base, "status")["recent_gaps"][0]["source"] == "arp"

    snapshot = directory / "backup.sqlite3"
    run(base, "backup", "--output", str(snapshot))
    assert run(PY + [str(STORE), "--db", str(snapshot)], "status") == run(base, "status")
    run(base, "backup", "--output", str(snapshot), succeeds=False)
    with sqlite3.connect(database) as verify:
        assert verify.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert verify.execute("PRAGMA foreign_key_check").fetchall() == []


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="defender-db-lab-") as directory:
        integration(Path(directory), "--live-journal" in sys.argv)
    print("OK: SQLite persistente, evidencia minima, deduplicacion concurrente, incidentes, respaldo y reapertura.")
