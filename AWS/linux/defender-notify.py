
"""Digest new Defender security signals and coverage issues and notify the station responder."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys

from defender_storage import database, rows, transaction, utc_now
from defender_channel import absolute_path_text, bounded, deliver, single_line, text_field, whatsapp_config

EVENTS_APP_ID = 0x44464556
STATE_APP_ID = 0x44464E4F
MAX_GROUPS = 8
EVENT_BATCH = 5000
NOTICE_HISTORY = 1000
KIND_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,64}")
CONFIG_KEYS = {
    "station_label", "events_db", "state_db", "channel", "min_severity", "stale_minutes",
    "min_interval_seconds", "daily_limit", "check_units", "whatsapp",
}
DELIVERY_ERRORS = (OSError, ValueError, KeyError, IndexError, TypeError, http.client.HTTPException)
STATE_SCHEMA = (
    """CREATE TABLE notify_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), cursor INTEGER NOT NULL,
       health TEXT NOT NULL, day TEXT NOT NULL, sent_today INTEGER NOT NULL, last_sent TEXT) STRICT""",
    """CREATE TABLE notices (id INTEGER PRIMARY KEY, created TEXT NOT NULL, channel TEXT NOT NULL,
       result TEXT NOT NULL, new_events INTEGER NOT NULL, issues TEXT NOT NULL, message TEXT NOT NULL) STRICT""",
)


def init_state(connection):
    connection.execute("INSERT INTO notify_state VALUES(1,0,'[]','',0,NULL)")


def absolute_path(value, key):
    return Path(absolute_path_text(value, key))


def load_config(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            raise ValueError("La configuracion debe ser un archivo regular protegido contra escritura ajena.")
        raw = source.read(65537)
    if not raw or len(raw) > 65536:
        raise ValueError("La configuracion esta vacia o excede 64 KiB.")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or not set(doc) <= CONFIG_KEYS:
        raise ValueError("La configuracion contiene campos fuera del catalogo.")
    units = doc.get("check_units", [])
    if not isinstance(units, list) or len(units) > 16:
        raise ValueError("check_units admite hasta 16 unidades systemd.")
    config = {
        "station_label": text_field(doc.get("station_label"), r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,59}",
                                    "Etiqueta de estacion invalida."),
        "events_db": absolute_path(doc.get("events_db", "/var/lib/defender/events.sqlite3"), "events_db"),
        "state_db": absolute_path(doc.get("state_db", "/var/lib/defender/notify.sqlite3"), "state_db"),
        "channel": doc.get("channel"),
        "min_severity": bounded(doc, "min_severity", 1, 255, 3),
        "stale_minutes": bounded(doc, "stale_minutes", 0, 10080, 0),
        "min_interval_seconds": bounded(doc, "min_interval_seconds", 0, 86400, 300),
        "daily_limit": bounded(doc, "daily_limit", 1, 500, 40),
        "check_units": [text_field(unit, r"[a-zA-Z0-9@:._-]{1,64}\.(?:service|timer)",
                                   "Nombre de unidad systemd invalido.") for unit in units],
        "whatsapp": None,
    }
    if config["channel"] not in {"stdout", "whatsapp"}:
        raise ValueError("El canal debe ser stdout o whatsapp.")
    if config["channel"] == "whatsapp":
        config["whatsapp"] = whatsapp_config(doc.get("whatsapp"))
    if config["events_db"] == config["state_db"]:
        raise ValueError("La base de avisos debe ser un archivo distinto de la base de eventos.")
    return config


def new_signals(events, cursor, min_severity):
    batch = events.execute(
        "SELECT id,kind,details FROM events WHERE id > ? AND kind != 'endpoint_coverage' ORDER BY id LIMIT ?",
        (cursor, EVENT_BATCH + 1),
    ).fetchall()
    more = len(batch) > EVENT_BATCH
    batch = batch[:EVENT_BATCH]
    groups = Counter()
    for row in batch:
        kind = row["kind"]
        if kind == "network_alert":
            details = json.loads(row["details"])
            if details["severity"] > min_severity:
                continue
            name = f"red_sid{details['signature_id']}_sev{details['severity']}"
        elif kind == "arp_identity_conflict":
            name = "conflicto_arp"
        else:
            name = kind if KIND_PATTERN.fullmatch(kind) else "otra_senal"
        groups[name] += 1
    return groups, batch[-1]["id"] if batch else cursor, more


def age_minutes(now, stamp):
    return (now - datetime.fromisoformat(stamp)).total_seconds() / 60


def health_issues(events, config, now):
    issues = set()
    stale = config["stale_minutes"]
    if stale:
        for row in rows(events.execute("SELECT source,updated FROM streams")):
            if age_minutes(now, row["updated"]) > stale:
                issues.add(f"{row['source']}_sin_lectura_reciente")
    for row in rows(events.execute("SELECT health,end_time FROM windows_health")):
        if row["health"] != "readable":
            issues.add("windows_cobertura_degradada")
        if stale and age_minutes(now, row["end_time"]) > stale:
            issues.add("windows_informe_atrasado")
    latest = events.execute(
        """WITH endpoints AS (SELECT DISTINCT source,endpoint FROM events WHERE kind='endpoint_coverage')
           SELECT e.source,e.observed,e.details FROM endpoints AS d JOIN events AS e ON e.id=(
               SELECT id FROM events WHERE source=d.source AND endpoint=d.endpoint AND kind='endpoint_coverage'
               ORDER BY observed DESC,id DESC LIMIT 1)""",
    )
    for row in rows(latest):
        if json.loads(row["details"])["coverage"] != "observed":
            issues.add(f"{row['source']}_cobertura_degradada")
        if stale and age_minutes(now, row["observed"]) > stale:
            issues.add(f"{row['source']}_informe_atrasado")
    for unit in config["check_units"]:
        state = subprocess.check_output(
            ["/usr/bin/systemctl", "show", unit, "-p", "ActiveState", "--value"], text=True, timeout=10,
        ).strip()
        if state != "active":
            issues.add(f"unidad_{unit}_inactiva")
    return issues


def compose(label, groups, more, issues):
    total = sum(groups.values())
    parts = [f"Defender {label}:"]
    if total:
        top = groups.most_common(MAX_GROUPS)
        listed = ", ".join(f"{name} x{count}" for name, count in top)
        remainder = total - sum(count for _, count in top)
        if remainder:
            listed += f", otras x{remainder}"
        parts.append(f"{total} senales nuevas: {listed}.")
    if more:
        parts.append("Quedan senales adicionales por digerir.")
    if issues:
        parts.append("Cobertura: " + ", ".join(sorted(issues)) + ".")
    parts.append("Revisar la consola local de Defender.")
    return single_line(" ".join(parts))


def note(state, channel, result, count, issues, message):
    state.execute(
        "INSERT INTO notices(created,channel,result,new_events,issues,message) VALUES(?,?,?,?,?,?)",
        (utc_now(), channel, result, count, json.dumps(sorted(issues)), message),
    )
    state.execute("DELETE FROM notices WHERE id <= (SELECT max(id) FROM notices) - ?", (NOTICE_HISTORY,))


def run(config, state):
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    with transaction(state):
        current = state.execute("SELECT * FROM notify_state").fetchone()
        with database(config["events_db"], EVENTS_APP_ID, readonly=True) as events:
            groups, cursor, more = new_signals(events, current["cursor"], config["min_severity"])
            issues = health_issues(events, config, now)
        total = sum(groups.values())
        reported = set(json.loads(current["health"]))
        if not total and not (issues - reported):
            if issues != reported:
                state.execute("UPDATE notify_state SET health=?", (json.dumps(sorted(issues)),))
            if cursor != current["cursor"]:
                state.execute("UPDATE notify_state SET cursor=?", (cursor,))
            return {"result": "no_changes"}, 0
        sent_today = current["sent_today"] if current["day"] == today else 0
        if current["last_sent"] is not None and (
            (now - datetime.fromisoformat(current["last_sent"])).total_seconds() < config["min_interval_seconds"]
        ):
            note(state, config["channel"], "diferido_intervalo", total, issues, "")
            return {"result": "deferred_min_interval", "pending_events": total}, 2
        if sent_today >= config["daily_limit"]:
            note(state, config["channel"], "diferido_limite_diario", total, issues, "")
            return {"result": "deferred_daily_limit", "pending_events": total}, 2
        message = compose(config["station_label"], groups, more, issues)
        try:
            delivery = deliver(config["channel"], config["whatsapp"], message)
        except DELIVERY_ERRORS as error:
            note(state, config["channel"], f"fallo: {error}", total, issues, message)
            return {"result": "delivery_failed", "error": str(error)}, 2
        state.execute(
            "UPDATE notify_state SET cursor=?,health=?,day=?,sent_today=?,last_sent=?",
            (cursor, json.dumps(sorted(issues)), today, sent_today + 1, utc_now()),
        )
        note(state, config["channel"], "entregado", total, issues, message)
        return {"result": "sent", "channel": config["channel"], "delivery": delivery, "new_events": total,
                "more_pending": more, "issues": sorted(issues), "message": message}, 0


def baseline(config, state):
    with transaction(state):
        with database(config["events_db"], EVENTS_APP_ID, readonly=True) as events:
            top = events.execute("SELECT max(id) FROM events").fetchone()[0] or 0
            issues = health_issues(events, config, datetime.now(timezone.utc))
        state.execute("UPDATE notify_state SET cursor=?,health=?", (top, json.dumps(sorted(issues))))
    return {"result": "baseline", "cursor": top, "issues": sorted(issues)}


def probe(config, state):
    message = f"Defender {config['station_label']}: prueba del canal de avisos."
    with transaction(state):
        try:
            delivery = deliver(config["channel"], config["whatsapp"], message)
        except DELIVERY_ERRORS as error:
            note(state, config["channel"], f"fallo_prueba: {error}", 0, set(), message)
            return {"result": "test_failed", "error": str(error)}, 2
        note(state, config["channel"], "prueba_entregada", 0, set(), message)
    return {"result": "test_sent", "channel": config["channel"], "delivery": delivery, "message": message}, 0


def status(state):
    current = dict(state.execute("SELECT * FROM notify_state").fetchone())
    current["health"] = json.loads(current["health"])
    del current["singleton"]
    return current | {"notices": rows(state.execute(
        "SELECT created,channel,result,new_events,issues,message FROM notices ORDER BY id DESC LIMIT 20"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/defender-notify/site.json"))
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("run", "status", "baseline", "test"):
        actions.add_parser(name)
    args = parser.parse_args()
    os.umask(0o077)
    code = 0
    try:
        config = load_config(args.config)
        with database(config["state_db"], STATE_APP_ID, STATE_SCHEMA, init_state) as state:
            if args.action == "run":
                result, code = run(config, state)
            elif args.action == "baseline":
                result = baseline(config, state)
            elif args.action == "test":
                result, code = probe(config, state)
            else:
                result = status(state)
        print(json.dumps(result, ensure_ascii=True))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, sqlite3.Error,
            subprocess.SubprocessError, http.client.HTTPException) as error:
        print(f"Defender avisos: {error}", file=sys.stderr)
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main())
