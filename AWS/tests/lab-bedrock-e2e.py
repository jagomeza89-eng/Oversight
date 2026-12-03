"""Synthetic event -> SQLite -> responder -> Bedrock SDK stub -> persisted case. No executor."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def run(script, *arguments, data=None):
    result = subprocess.run([sys.executable, "-B", str(ROOT / script), *map(str, arguments)],
                            input=json.dumps(data) if data else None, text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


with tempfile.TemporaryDirectory(prefix="defender-aws-e2e-") as directory:
    path = Path(directory)
    db = path / "events.sqlite3"
    state = path / "respond.sqlite3"
    run("linux/defender-store.py", "--db", db, "init", "--station", uuid.uuid4(), "--sensor", uuid.uuid4())
    run("linux/defender-store.py", "--db", db, "import", "--source", "suricata", data={
        "timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "alert", "proto": "TCP",
        "src_ip": "192.0.2.10", "dest_ip": "192.0.2.20", "dest_port": 443,
        "alert": {"signature_id": 1999101, "severity": 2}, "payload": "PRIVATE_MARKER",
    })
    config = {
        "station_label": "Synthetic", "events_db": str(db), "state_db": str(state), "channel": "stdout",
        "store_script": str(ROOT / "linux/defender-store.py"),
        "analysis": {"script": str(ROOT / "tests/bedrock_stub_cli.py"), "python": sys.executable,
                     "region": "us-east-1", "model": "synthetic", "contain_on_risk": []},
        "playbooks": [{"name": "synthetic-review", "kinds": ["network_alert"], "action": "case"}],
    }
    config_path = path / "config.json"
    config_path.write_text(json.dumps(config))
    config_path.chmod(0o600)
    result = run("linux/defender-respond.py", "--config", config_path, "run")
    assert len(result["triggered"]) == 1 and not result["triggered"][0]["contained"]
    assert "IA: riesgo critical" in result["triggered"][0]["message"]
    with sqlite3.connect(state) as connection:
        details = json.loads(connection.execute("SELECT detail FROM actions ORDER BY id DESC LIMIT 1").fetchone()[0])
        assert details["analysis"]["risk"] == "critical"
    assert run("linux/defender-respond.py", "--config", config_path, "run")["triggered"] == []
    config["analysis"]["model"] = "synthetic-denied"
    config["playbooks"][0]["name"] = "synthetic-unavailable"
    config_path.write_text(json.dumps(config))
    degraded = run("linux/defender-respond.py", "--config", config_path, "run")
    assert not degraded["triggered"][0]["contained"]
    assert "sin analisis disponible" in degraded["triggered"][0]["message"]
    assert not list(path.glob("**/order-*.json"))
    assert len(run("linux/defender-store.py", "--db", db, "incidents")) == 2
print("OK: synthetic Bedrock end-to-end, minimization, persisted analysis, cooldown and fail-safe case creation; no containment.")
