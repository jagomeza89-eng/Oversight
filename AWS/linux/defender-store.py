
"""Defender's Ubuntu security event and incident store."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import uuid

from defender_storage import backup, compact, database, rows, transaction, utc_date, utc_now
from defender_endpoint import WINDOWS_SIGNALS, coverage, findings, validate_report

APP_ID = 0x44464556
MAX_IMPORT = 8 * 1024 * 1024
MAX_ENDPOINT_IMPORT = 256 * 1024
JOURNAL_BATCH = 4096
ENDPOINT_INDEX = (
    "CREATE INDEX IF NOT EXISTS endpoint_coverage_latest ON events(source, endpoint, observed DESC, id DESC) "
    "WHERE kind='endpoint_coverage'"
)
SOURCE_UNITS = {
    "suricata": ("defender-suricata.service", "defender-eve"),
    "arp": ("defender-arp.service", "defender-arp"),
}
SCHEMA = (
    """CREATE TABLE station (singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL,
                             sensor TEXT NOT NULL, created TEXT NOT NULL) STRICT""",
    """CREATE TABLE events (id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, source TEXT NOT NULL,
       endpoint TEXT NOT NULL, observed TEXT NOT NULL, ingested TEXT NOT NULL, kind TEXT NOT NULL,
       details TEXT NOT NULL) STRICT""",
    "CREATE INDEX events_recent ON events(observed DESC, id DESC)",
    "CREATE INDEX events_endpoint ON events(endpoint, observed DESC)",
    ENDPOINT_INDEX,
    """CREATE TABLE windows_health (endpoint TEXT PRIMARY KEY, end_time TEXT NOT NULL,
       health TEXT NOT NULL, unreadable INTEGER NOT NULL) STRICT""",
    """CREATE TABLE streams (source TEXT PRIMARY KEY, cursor TEXT, start_time TEXT NOT NULL, updated TEXT NOT NULL,
       scanned INTEGER NOT NULL, rejected INTEGER NOT NULL) STRICT""",
    """CREATE TABLE stream_gaps (id INTEGER PRIMARY KEY, source TEXT NOT NULL, last_cursor TEXT,
       restart_time TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL, actor_uid INTEGER NOT NULL) STRICT""",
    """CREATE TABLE incidents (id TEXT PRIMARY KEY, title TEXT NOT NULL, opened TEXT NOT NULL, closed TEXT) STRICT""",
    """CREATE TABLE incident_events (incident TEXT NOT NULL REFERENCES incidents(id),
       event INTEGER NOT NULL REFERENCES events(id), PRIMARY KEY(incident, event)) STRICT""",
    "CREATE INDEX event_incidents ON incident_events(event)",
    """CREATE TABLE incident_history (id INTEGER PRIMARY KEY, incident TEXT NOT NULL REFERENCES incidents(id),
       action TEXT NOT NULL CHECK(action IN ('opened','attached','closed')), event INTEGER REFERENCES events(id),
       at TEXT NOT NULL, actor_uid INTEGER NOT NULL) STRICT""",
)


def uuid_value(value):
    parsed = uuid.UUID(value)
    if not parsed.int:
        raise ValueError("Identificador de estacion o dispositivo vacio.")
    return str(parsed)


def number(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Campo numerico fuera de rango.")
    return value


def label(value, maximum=160):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or any(ord(character) < 32 for character in value):
        raise ValueError("Etiqueta de seguridad invalida.")
    return value


def mac_address(value):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("Direccion MAC invalida.")
    return value.lower()


def network_event(source, row):
    if source == "suricata" and row["event_type"] == "alert":
        alert = row["alert"]
        details = {
            "src_ip": str(ipaddress.ip_address(row["src_ip"])), "dest_ip": str(ipaddress.ip_address(row["dest_ip"])),
            "transport": label(row["proto"], 20), "signature_id": number(alert["signature_id"], 1, 4294967295),
            "severity": number(alert["severity"], 1, 255),
        }
        for field in ("src_port", "dest_port"):
            if field in row:
                details[field] = number(row[field], 0, 65535)
        if type(row.get("flow_id")) is int:
            details["flow_id"] = row["flow_id"]
        return utc_date(row["timestamp"]), "network_alert", details
    if source == "arp" and row["event_type"] == "arp_identity_conflict":
        if row["reason"] not in {"unexpected_sender_mac", "ethernet_source_mismatch"}:
            raise ValueError("Conflicto ARP fuera del catalogo.")
        details = {
            "claimed_ip": str(ipaddress.IPv4Address(row["claimed_ip"])),
            "arp_mac": mac_address(row["arp_sender_mac"]), "ethernet_mac": mac_address(row["ethernet_source_mac"]),
            "interface": label(row["interface"], 15), "reason": row["reason"],
        }
        return utc_date(row["timestamp"]), "arp_identity_conflict", details
    return None


def windows_report(raw, station):
    if raw["schema_version"] != 1 or uuid_value(raw["station_id"]) != station:
        raise ValueError("Informe Windows de otra estacion o version.")
    endpoint = uuid_value(raw["endpoint_id"])
    start, end = utc_date(raw["window_start_utc"]), utc_date(raw["window_end_utc"])
    if start >= end or raw["coverage_status"] not in {"degraded", "readable"}:
        raise ValueError("Ventana o estado de cobertura invalido.")
    if not isinstance(raw["events"], list) or len(raw["events"]) > 15000:
        raise ValueError("Numero de eventos fuera de limite.")
    events = []
    for row in raw["events"]:
        observed = utc_date(row["timestamp_utc"])
        if not start <= observed < end:
            raise ValueError("Evento fuera de la ventana que declara el informe.")
        event_id = number(row["event_id"], 1, 65535)
        if row["signal"] not in WINDOWS_SIGNALS.get(event_id, ()):
            raise ValueError("Senal de Windows fuera del catalogo aprobado.")
        events.append((observed, row["signal"], {
            "event_id": event_id, "record_id": number(row["record_id"], 1, 2**64 - 1),
            "channel": label(row["channel"]), "provider": label(row["provider"]),
        }))
    unreadable = sum(item["status"] != "readable" for item in raw["channels"])
    return endpoint, events, (end, raw["coverage_status"], unreadable)


def store_events(connection, source, endpoint, events):
    now = utc_now()
    inserted = 0
    for observed, kind, details in events:
        fingerprint = hashlib.sha256(compact([source, endpoint, observed, kind, details]).encode()).hexdigest()
        inserted += connection.execute(
            """INSERT INTO events(fingerprint,source,endpoint,observed,ingested,kind,details) VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(fingerprint) DO NOTHING""",
            (fingerprint, source, endpoint, observed, now, kind, compact(details)),
        ).rowcount
    return inserted


def import_timeout(signum, frame):
    raise TimeoutError("Se agoto el tiempo de recepcion del informe de endpoint.")


def input_bytes(limit, remote):
    if remote:
        previous_handler = signal.signal(signal.SIGALRM, import_timeout)
        signal.setitimer(signal.ITIMER_REAL, 15)
    try:
        raw = sys.stdin.buffer.read(limit + 1)
    finally:
        if remote:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)
    if not raw or len(raw) > limit:
        raise ValueError(f"La entrada debe tener entre 1 y {limit} bytes.")
    return raw


def import_endpoint(connection, site, doc, expected_endpoint, expected_collector):
    report = validate_report(doc)
    if report["station_id"] != site["id"]:
        raise ValueError("Informe de endpoint de una estacion distinta.")
    if expected_endpoint and (
        report["endpoint_id"] != uuid_value(expected_endpoint) or report["collector"] != expected_collector
    ):
        raise ValueError("El informe no coincide con la identidad aprovisionada del remitente.")
    observed = report["observed_utc"]
    details = {"platform": report["platform"]}
    events = [(stamp, kind, details) for stamp, kind in findings(report)]
    state = coverage(report["checks"])
    snapshot = details | {
        "coverage": state, "checks": report["checks"],
    }
    if "window_start_utc" in report:
        snapshot["window_start_utc"] = report["window_start_utc"]
    events.append((observed, "endpoint_coverage", snapshot))
    with transaction(connection):
        connection.execute(ENDPOINT_INDEX)
        inserted = store_events(connection, report["collector"], report["endpoint_id"], events)
    return {
        "platform": report["platform"], "collector": report["collector"],
        "endpoint": report["endpoint_id"], "coverage": state,
        "findings": len(events) - 1, "inserted": inserted, "duplicates": len(events) - inserted,
    }


def import_events(connection, site, args):
    source = args.source
    endpoint_bound = args.expect_endpoint is not None
    collector_bound = args.expect_collector is not None
    if source == "endpoint":
        if endpoint_bound != collector_bound:
            raise ValueError("El ingreso de endpoint exige ambos parametros de identidad o ninguno.")
        remote = endpoint_bound
    elif source == "windows":
        if collector_bound:
            raise ValueError("El origen windows declara su identidad solo con --expect-endpoint.")
        remote = endpoint_bound
    elif endpoint_bound or collector_bound:
        raise ValueError("Los parametros de identidad corresponden a import --source windows o endpoint.")
    else:
        remote = False
    raw = input_bytes(MAX_ENDPOINT_IMPORT if source == "endpoint" else MAX_IMPORT, remote)
    if source == "endpoint":
        return import_endpoint(connection, site, json.loads(raw), args.expect_endpoint, args.expect_collector)
    if source == "windows":
        endpoint, events, health = windows_report(json.loads(raw), site["id"])
        if remote and endpoint != uuid_value(args.expect_endpoint):
            raise ValueError("El informe no coincide con la identidad aprovisionada del remitente.")
    else:
        endpoint = site["sensor"]
        events = [event for line in raw.splitlines() if line.strip()
                  if (event := network_event(source, json.loads(line))) is not None]
        health = None
    with transaction(connection):
        inserted = store_events(connection, source, endpoint, events)
        if health:
            connection.execute(
                """INSERT INTO windows_health(endpoint,end_time,health,unreadable) VALUES(?,?,?,?)
                   ON CONFLICT(endpoint) DO UPDATE SET end_time=excluded.end_time, health=excluded.health,
                   unreadable=excluded.unreadable WHERE excluded.end_time >= windows_health.end_time""",
                (endpoint, *health),
            )
    result = {"received": len(events), "inserted": inserted, "duplicates": len(events) - inserted}
    if source == "windows":
        result |= {"source": "windows", "endpoint": endpoint}
    return result


def journal_records(source, cursor, start):
    unit, identifier = SOURCE_UNITS[source]
    args = [
        "/usr/bin/journalctl", "--namespace=defender-suricata", "--no-pager", "--quiet", "--all", "-o", "json",
        "--output-fields=MESSAGE", f"_SYSTEMD_UNIT={unit}", f"SYSLOG_IDENTIFIER={identifier}",
    ]
    args.append(f"--cursor={cursor}" if cursor else f"--since={start}")
    with tempfile.TemporaryFile() as errors, subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors) as process:
        try:
            if cursor:
                anchor = process.stdout.readline(262145)
                if not anchor or json.loads(anchor).get("__CURSOR") != cursor:
                    raise ValueError("El cursor guardado ya no esta en el diario. Conservar la evidencia y revisar la retencion.")
            for _ in range(JOURNAL_BATCH):
                line = process.stdout.readline(262145)
                if not line:
                    break
                if len(line) > 262144:
                    raise ValueError("Un registro del diario supera el limite local.")
                item = json.loads(line)
                token = item["__CURSOR"]
                if not re.fullmatch(r"[A-Za-z0-9_=;]+", token) or len(token) > 512:
                    raise ValueError("El diario devolvio un cursor invalido.")
                yield token, item.get("MESSAGE")
            else:
                process.terminate()
                return
            if process.wait(timeout=10):
                errors.seek(0)
                raise ValueError(errors.read(4096).decode(errors="replace").strip() or "No se pudo leer el diario local.")
        finally:
            if process.poll() is None:
                process.kill()


def collect(connection, site, source, since):
    state = connection.execute("SELECT cursor,start_time FROM streams WHERE source=?", (source,)).fetchone()
    if since and state:
        raise ValueError("El flujo ya tiene punto de partida y cursor persistentes.")
    start = state["start_time"] if state else (
        utc_date(since) if since else (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    )
    before = state["cursor"] if state else None
    cursor = before
    events = []
    rejected = 0
    scanned = 0
    for cursor, message in journal_records(source, before, start):
        scanned += 1
        try:
            event = network_event(source, json.loads(message))
        except (ValueError, TypeError, KeyError):
            rejected += 1
        else:
            if event is not None:
                events.append(event)
    with transaction(connection):
        current = connection.execute("SELECT cursor,start_time FROM streams WHERE source=?", (source,)).fetchone()
        if current != state:
            raise ValueError("Otro proceso avanzo el cursor. Repetir la consulta.")
        inserted = store_events(connection, source, site["sensor"], events)
        connection.execute(
            """INSERT INTO streams(source,cursor,start_time,updated,scanned,rejected) VALUES(?,?,?,?,?,?)
               ON CONFLICT(source) DO UPDATE SET cursor=excluded.cursor,updated=excluded.updated,
               scanned=streams.scanned+excluded.scanned,rejected=streams.rejected+excluded.rejected""",
            (source, cursor, start, utc_now(), scanned, rejected),
        )
    return {"scanned": scanned, "inserted": inserted, "rejected": rejected, "more_possible": scanned == JOURNAL_BATCH}


def change_incident(connection, args):
    with transaction(connection):
        now = utc_now()
        if args.action == "open":
            incident = str(uuid.uuid4())
            connection.execute("INSERT INTO incidents(id,title,opened) VALUES(?,?,?)", (incident, label(args.title), now))
            action, event = "opened", None
        else:
            incident = uuid_value(args.incident)
            row = connection.execute("SELECT closed FROM incidents WHERE id=?", (incident,)).fetchone()
            if row is None:
                raise ValueError("Incidente inexistente.")
            if row["closed"]:
                raise ValueError("El incidente ya esta cerrado.")
            if args.action == "attach":
                event = number(args.event, 1, 2**63 - 1)
                added = connection.execute(
                    "INSERT INTO incident_events VALUES(?,?) ON CONFLICT DO NOTHING", (incident, event),
                ).rowcount
                if not added:
                    return {"incident": incident, "action": "already_attached"}
                action = "attached"
            else:
                connection.execute("UPDATE incidents SET closed=? WHERE id=?", (now, incident))
                action, event = "closed", None
        connection.execute(
            "INSERT INTO incident_history(incident,action,event,at,actor_uid) VALUES(?,?,?,?,?)",
            (incident, action, event, now, os.getuid()),
        )
    return {"incident": incident, "action": action}


def authorized_key(args):
    endpoint = uuid_value(args.expect_endpoint)
    public_key = sys.stdin.buffer.read(4097)
    if len(public_key) > 4096:
        raise ValueError("La clave supera el limite de aprovisionamiento.")
    line = public_key.decode("ascii").strip()
    match = re.fullmatch(r"ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [ -~]*)?", line)
    if match is None:
        raise ValueError("Proporcionar una sola clave publica OpenSSH ssh-ed25519.")
    wire = base64.b64decode(match[1], validate=True)
    prefix = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if not wire.startswith(prefix) or len(wire) != len(prefix) + 32:
        raise ValueError("La clave publica Ed25519 es invalida.")
    script = str(Path(__file__).resolve())
    path = str(args.db.resolve())
    if any(not re.fullmatch(r"/[A-Za-z0-9_./-]+", value) for value in (script, path)):
        raise ValueError("Usar rutas Ubuntu absolutas sin espacios para la recepcion SSH.")
    if args.expect_collector == "windows":
        forced = (
            f"/usr/bin/python3 -E -s -B {script} --db {path} import --source windows "
            f"--expect-endpoint {endpoint}"
        )
    else:
        forced = (
            f"/usr/bin/python3 -E -s -B {script} --db {path} import --source endpoint "
            f"--expect-endpoint {endpoint} --expect-collector {args.expect_collector}"
        )
    return {"authorized_keys": f'restrict,command="{forced}" ssh-ed25519 {match[1]}',
            "endpoint": endpoint, "collector": args.expect_collector}


def execute(connection, site, args):
    if args.action == "import":
        return import_events(connection, site, args)
    if args.action == "collect":
        return collect(connection, site, args.source, args.since)
    if args.action == "reset-stream":
        restart = utc_date(args.since)
        now = utc_now()
        with transaction(connection):
            row = connection.execute("SELECT cursor FROM streams WHERE source=?", (args.source,)).fetchone()
            if row is None:
                raise ValueError("El flujo aun no tiene un punto de lectura.")
            connection.execute(
                "INSERT INTO stream_gaps(source,last_cursor,restart_time,reason,at,actor_uid) VALUES(?,?,?,?,?,?)",
                (args.source, row["cursor"], restart, label(args.reason, 240), now, os.getuid()),
            )
            connection.execute("UPDATE streams SET cursor=NULL,start_time=?,updated=? WHERE source=?",
                               (restart, now, args.source))
        return {"source": args.source, "restarted_from": restart, "recorded_gap": True}
    if args.action in {"open", "attach", "close"}:
        return change_incident(connection, args)
    if args.action == "events":
        result = rows(connection.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (number(args.limit, 1, 500),)))
        for row in result:
            row["details"] = json.loads(row["details"])
        return result
    if args.action == "incidents":
        return rows(connection.execute("SELECT * FROM incidents ORDER BY opened DESC LIMIT ?",
                                       (number(args.limit, 1, 500),)))
    if args.action == "endpoints":
        result = rows(connection.execute(
            """WITH endpoints AS (SELECT DISTINCT source,endpoint FROM events WHERE kind='endpoint_coverage')
               SELECT e.source,e.endpoint,e.observed,e.details FROM endpoints AS d JOIN events AS e ON e.id=(
                   SELECT id FROM events WHERE source=d.source AND endpoint=d.endpoint AND kind='endpoint_coverage'
                   ORDER BY observed DESC,id DESC LIMIT 1
               ) ORDER BY e.observed DESC,e.id DESC LIMIT ?""", (number(args.limit, 1, 500),),
        ))
        for row in result:
            row["details"] = json.loads(row["details"])
            row["age_seconds"] = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(row["observed"])).total_seconds()))
        return result
    if args.action == "ssh-key":
        return authorized_key(args)
    if args.action == "incident":
        incident = uuid_value(args.incident)
        row = connection.execute("SELECT * FROM incidents WHERE id=?", (incident,)).fetchone()
        if row is None:
            raise ValueError("Incidente inexistente.")
        return dict(row) | {
            "history": rows(connection.execute("SELECT action,event,at,actor_uid FROM incident_history WHERE incident=? ORDER BY id", (incident,))),
        }
    if args.action == "backup":
        backup(connection, args.output)
        return {"backup": str(args.output)}
    return {
        "station": dict(site), "events": connection.execute("SELECT count(*) FROM events").fetchone()[0],
        "incidents": connection.execute("SELECT count(*) FROM incidents").fetchone()[0],
        "windows": rows(connection.execute("SELECT * FROM windows_health ORDER BY endpoint")),
        "streams": rows(connection.execute("SELECT * FROM streams ORDER BY source")),
        "recent_gaps": rows(connection.execute("SELECT * FROM stream_gaps ORDER BY id DESC LIMIT 20")),
    }


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--db", type=Path, default=Path("/var/lib/defender/events.sqlite3"))
    choices = cli.add_subparsers(dest="action", required=True)
    init = choices.add_parser("init")
    init.add_argument("--station", required=True)
    init.add_argument("--sensor", required=True)
    importer = choices.add_parser("import")
    importer.add_argument("--source", choices=["windows", "endpoint", *SOURCE_UNITS], required=True)
    importer.add_argument("--expect-endpoint")
    importer.add_argument("--expect-collector", choices=["macos_native", "apple_mdm", "android_enterprise"])
    collector = choices.add_parser("collect")
    collector.add_argument("--source", choices=list(SOURCE_UNITS), required=True)
    collector.add_argument("--since")
    reset = choices.add_parser("reset-stream")
    reset.add_argument("--source", choices=list(SOURCE_UNITS), required=True)
    reset.add_argument("--since", required=True)
    reset.add_argument("--reason", required=True)
    choices.add_parser("events").add_argument("--limit", type=int, default=50)
    choices.add_parser("incidents").add_argument("--limit", type=int, default=50)
    choices.add_parser("endpoints").add_argument("--limit", type=int, default=50)
    ssh_key = choices.add_parser("ssh-key")
    ssh_key.add_argument("--expect-endpoint", required=True)
    ssh_key.add_argument("--expect-collector", choices=["macos_native", "apple_mdm", "android_enterprise", "windows"],
                         required=True)
    choices.add_parser("status")
    choices.add_parser("open").add_argument("--title", required=True)
    attach = choices.add_parser("attach")
    attach.add_argument("--incident", required=True)
    attach.add_argument("--event", type=int, required=True)
    choices.add_parser("close").add_argument("--incident", required=True)
    choices.add_parser("incident").add_argument("--incident", required=True)
    choices.add_parser("backup").add_argument("--output", required=True, type=Path)
    return cli


def main():
    args = parser().parse_args()
    os.umask(0o077)
    try:
        if args.action == "init":
            station, sensor = uuid_value(args.station), uuid_value(args.sensor)
            def initialize(connection):
                connection.execute("INSERT INTO station VALUES(1,?,?,?)", (station, sensor, utc_now()))
            with database(args.db, APP_ID, SCHEMA, initialize) as connection:
                row = connection.execute("SELECT * FROM station").fetchone()
                if (station, sensor) != (row["id"], row["sensor"]):
                    raise ValueError("La base ya pertenece a otra estacion o sensor.")
                result = dict(row)
        else:
            with database(args.db, APP_ID) as connection:
                result = execute(connection, connection.execute("SELECT * FROM station").fetchone(), args)
        print(compact(result))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(f"Defender BD: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
