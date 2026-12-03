"""Autonomous Defender response: deterministic playbooks open cases, request containment and notify."""
import argparse
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile

from defender_storage import database, rows, transaction, utc_now
from defender_channel import absolute_path_text, bounded, deliver, single_line, text_field, whatsapp_config

EVENTS_APP_ID = 0x44464556
RESPOND_APP_ID = 0x44465250
MAX_PLAYBOOKS = 16
MAX_ATTACH = 20
MAX_TRIAGE = 50
ACTION_HISTORY = 1000
RESULT_WAIT_SECONDS = 3600
KIND_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,64}")
CONFIG_KEYS = {
    "station_label", "events_db", "state_db", "store_script", "orders_dir", "results_dir",
    "channel", "whatsapp", "daily_limit", "analysis", "playbooks",
}
ANALYSIS_KEYS = {
    "script", "python", "region", "model", "guardrail_id", "guardrail_version",
    "timeout", "knowledge_db", "research_query", "contain_on_risk",
}
PLAYBOOK_KEYS = {"name", "kinds", "sids", "sid_range", "min_count", "window_seconds",
                 "cooldown_seconds", "action", "seconds"}
DELIVERY_ERRORS = (OSError, ValueError, KeyError, IndexError, TypeError, http.client.HTTPException)
STATE_SCHEMA = (
    """CREATE TABLE respond_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), day TEXT NOT NULL,
       sent_today INTEGER NOT NULL) STRICT""",
    "CREATE TABLE playbook_state (name TEXT PRIMARY KEY, last_triggered TEXT NOT NULL) STRICT",
    """CREATE TABLE pending_orders (basename TEXT PRIMARY KEY, created TEXT NOT NULL, playbook TEXT NOT NULL,
       incident TEXT NOT NULL) STRICT""",
    """CREATE TABLE actions (id INTEGER PRIMARY KEY, created TEXT NOT NULL, playbook TEXT NOT NULL,
       incident TEXT, result TEXT NOT NULL, detail TEXT NOT NULL) STRICT""",
)


def init_state(connection):
    connection.execute("INSERT INTO respond_state VALUES(1,'',0)")


def absolute_path(value, key):
    return Path(absolute_path_text(value, key))


def playbook_config(doc):
    if not isinstance(doc, dict) or not set(doc) <= PLAYBOOK_KEYS:
        raise ValueError("Campos de playbook fuera del catalogo.")
    kinds = doc.get("kinds", [])
    sids = doc.get("sids", [])
    sid_range = doc.get("sid_range")
    if not isinstance(kinds, list) or len(kinds) > 16 or not isinstance(sids, list) or len(sids) > 64:
        raise ValueError("Las listas de senales del playbook exceden el limite.")
    for kind in kinds:
        if not isinstance(kind, str) or not KIND_PATTERN.fullmatch(kind):
            raise ValueError("Tipo de senal invalido en el playbook.")
    for sid in sids:
        if type(sid) is not int or not 1 <= sid <= 4294967295:
            raise ValueError("Identificador de firma invalido en el playbook.")
    if sid_range is not None:
        if (not isinstance(sid_range, list) or len(sid_range) != 2
                or any(type(item) is not int or not 1 <= item <= 4294967295 for item in sid_range)
                or sid_range[0] > sid_range[1]):
            raise ValueError("El rango de firmas del playbook es invalido.")
    if not kinds and not sids and sid_range is None:
        raise ValueError("Cada playbook declara senales por tipo, firma o rango.")
    action = doc.get("action", "case")
    if action not in {"contain", "case"}:
        raise ValueError("La accion del playbook es contain o case.")
    return {
        "name": text_field(doc.get("name"), r"[a-z0-9][a-z0-9_-]{0,39}", "Nombre de playbook invalido."),
        "kinds": kinds, "sids": sids, "sid_range": sid_range,
        "min_count": bounded(doc, "min_count", 1, 1000, 1),
        "window_seconds": bounded(doc, "window_seconds", 60, 86400, 600),
        "cooldown_seconds": bounded(doc, "cooldown_seconds", 60, 86400, 3600),
        "action": action,
        "seconds": bounded(doc, "seconds", 60, 7200, 1800),
    }


def analysis_config(doc):
    if not isinstance(doc, dict) or not set(doc) <= ANALYSIS_KEYS:
        raise ValueError("Campos de analisis fuera del catalogo.")
    risks = doc.get("contain_on_risk", [])
    if not isinstance(risks, list) or not set(risks) <= {"high", "critical"}:
        raise ValueError("contain_on_risk admite high y critical.")
    config = {
        "script": absolute_path_text(doc.get("script", "/usr/local/lib/defender-analysis/defender_analysis.py"),
                                     "script"),
        "python": absolute_path_text(doc.get("python", "/usr/local/lib/defender-analysis/.venv/bin/python"), "python"),
        "region": text_field(doc.get("region"), r"[a-z]{2}(?:-[a-z]+)+-[0-9]", "Invalid AWS region."),
        "model": text_field(doc.get("model"), r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,2047}", "Invalid Bedrock model."),
        "guardrail_id": None, "guardrail_version": None,
        "timeout": bounded(doc, "timeout", 2, 120, 40),
        "contain_on_risk": sorted(set(risks)),
        "knowledge_db": None, "research_query": None,
    }
    if ("guardrail_id" in doc) != ("guardrail_version" in doc):
        raise ValueError("Guardrail identifier and version must be supplied together.")
    if "guardrail_id" in doc:
        config["guardrail_id"] = text_field(doc["guardrail_id"], r"[A-Za-z0-9][A-Za-z0-9:/-]{0,2047}", "Invalid guardrail.")
        config["guardrail_version"] = text_field(doc["guardrail_version"], r"[1-9][0-9]{0,7}", "Use a published guardrail version.")
    if ("knowledge_db" in doc) != ("research_query" in doc):
        raise ValueError("El RAG requiere knowledge_db y research_query juntos.")
    if "knowledge_db" in doc:
        config["knowledge_db"] = absolute_path_text(doc["knowledge_db"], "knowledge_db")
        config["research_query"] = text_field(doc["research_query"], r"[ -~]{1,160}", "Consulta RAG invalida.")
    return config


def load_config(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            raise ValueError("La configuracion debe ser un archivo regular protegido contra escritura ajena.")
        raw = source.read(131073)
    if not raw or len(raw) > 131072:
        raise ValueError("La configuracion esta vacia o excede 128 KiB.")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or not set(doc) <= CONFIG_KEYS:
        raise ValueError("La configuracion contiene campos fuera del catalogo.")
    books = doc.get("playbooks", [])
    if not isinstance(books, list) or not 1 <= len(books) <= MAX_PLAYBOOKS:
        raise ValueError(f"Declarar de 1 a {MAX_PLAYBOOKS} playbooks.")
    config = {
        "station_label": text_field(doc.get("station_label"), r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,59}",
                                    "Etiqueta de estacion invalida."),
        "events_db": absolute_path(doc.get("events_db", "/var/lib/defender/events.sqlite3"), "events_db"),
        "state_db": absolute_path(doc.get("state_db", "/var/lib/defender/respond.sqlite3"), "state_db"),
        "store_script": absolute_path(
            doc.get("store_script", "/usr/local/lib/defender-store/defender-store.py"), "store_script"),
        "orders_dir": None, "results_dir": None,
        "channel": doc.get("channel"),
        "whatsapp": None,
        "daily_limit": bounded(doc, "daily_limit", 1, 500, 60),
        "analysis": analysis_config(doc["analysis"]) if "analysis" in doc else None,
        "playbooks": [playbook_config(book) for book in books],
    }
    if config["channel"] not in {"stdout", "whatsapp"}:
        raise ValueError("El canal debe ser stdout o whatsapp.")
    if config["channel"] == "whatsapp":
        config["whatsapp"] = whatsapp_config(doc.get("whatsapp"))
    if len({book["name"] for book in config["playbooks"]}) != len(config["playbooks"]):
        raise ValueError("Los nombres de playbook deben ser unicos.")
    if "orders_dir" in doc:
        config["orders_dir"] = absolute_path(doc["orders_dir"], "orders_dir")
        config["results_dir"] = absolute_path(
            doc.get("results_dir", "/var/lib/defender-containment/results"), "results_dir")
    wants_containment = any(book["action"] == "contain" for book in config["playbooks"]) or (
        config["analysis"] is not None and config["analysis"]["contain_on_risk"]
    )
    if wants_containment and config["orders_dir"] is None:
        raise ValueError("La contencion automatica requiere orders_dir y el servicio defender-contain.")
    if config["events_db"] == config["state_db"]:
        raise ValueError("La base del respondedor debe ser un archivo distinto de la base de eventos.")
    return config


def store_cli(config, *arguments):
    command = ["/usr/bin/python3", "-B", str(config["store_script"]), "--db", str(config["events_db"]), *arguments]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if done.returncode:
        raise ValueError(done.stderr.strip() or "El almacen rechazo la operacion del respondedor.")
    return json.loads(done.stdout)


def matching_events(events, play, now):
    since = (now - timedelta(seconds=play["window_seconds"])).isoformat(timespec="microseconds")
    recent = events.execute(
        """SELECT id,kind,details FROM events WHERE observed >= ? AND kind != 'endpoint_coverage'
           ORDER BY id DESC LIMIT 2000""", (since,),
    )
    matched = []
    low, high = play["sid_range"] or (0, -1)
    for row in recent:
        kind = row["kind"]
        details = json.loads(row["details"])
        if kind == "network_alert":
            sid = details["signature_id"]
            if kind not in play["kinds"] and sid not in play["sids"] and not low <= sid <= high:
                continue
        elif kind not in play["kinds"]:
            continue
        matched.append((row["id"], kind, details))
    matched.reverse()
    return matched


def triage(analysis, matched):
    evidence = {"events": [{"kind": kind, "details": details} for _, kind, details in matched[:MAX_TRIAGE]]}
    command = [
        analysis["python"], "-B", analysis["script"], "--source", "stored",
        "--region", analysis["region"], "--model", analysis["model"],
        "--timeout", str(analysis["timeout"]),
    ]
    if analysis["guardrail_id"] is not None:
        command += ["--guardrail-id", analysis["guardrail_id"], "--guardrail-version", analysis["guardrail_version"]]
    if analysis["knowledge_db"] is not None:
        command += ["--knowledge-db", analysis["knowledge_db"], "--research-query", analysis["research_query"]]
    done = subprocess.run(command, input=json.dumps(evidence), text=True,
                          capture_output=True, timeout=analysis["timeout"] + 30)
    if done.returncode:
        return None, single_line(done.stderr)[:200]
    verdict = json.loads(done.stdout)["analysis"]
    if verdict["risk"] not in {"low", "medium", "high", "critical", "unknown"}:
        return None, "veredicto fuera de contrato"
    return verdict, None


def submit_order(config, incident, seconds, now):
    basename = f"order-{now.strftime('%Y%m%d%H%M%S%f')}-{incident[:8]}.json"
    payload = json.dumps({"version": 1, "case": incident, "seconds": seconds,
                          "requested_at": utc_now()}).encode("ascii")
    with tempfile.NamedTemporaryFile(dir=config["orders_dir"], prefix=basename, suffix=".part",
                                     delete=False) as stream:
        stage = Path(stream.name)
        try:
            stream.write(payload)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            os.replace(stage, config["orders_dir"] / basename)
        finally:
            stage.unlink(missing_ok=True)
    return basename


def record(state, playbook, incident, result, detail):
    state.execute(
        "INSERT INTO actions(created,playbook,incident,result,detail) VALUES(?,?,?,?,?)",
        (utc_now(), playbook, incident, result, json.dumps(detail, ensure_ascii=True)),
    )
    state.execute("DELETE FROM actions WHERE id <= (SELECT max(id) FROM actions) - ?", (ACTION_HISTORY,))


def announce(config, state, quota, today, message):
    sent_today = quota["sent_today"] if quota["day"] == today else 0
    if sent_today >= config["daily_limit"]:
        return "aviso_diferido"
    try:
        deliver(config["channel"], config["whatsapp"], message)
    except DELIVERY_ERRORS as error:
        return f"aviso_fallido: {single_line(str(error))[:160]}"
    quota.update(day=today, sent_today=sent_today + 1)
    state.execute("UPDATE respond_state SET day=?, sent_today=?", (today, quota["sent_today"]))
    return "aviso_entregado"


def collect_results(config, state, quota, today, now):
    outcomes = []
    for row in rows(state.execute("SELECT * FROM pending_orders")):
        result_path = None
        if config["results_dir"] is not None:
            result_path = config["results_dir"] / (Path(row["basename"]).stem + ".result.json")
        if result_path is not None and result_path.exists():
            try:
                verdict = json.loads(result_path.read_bytes()[:65536])
                outcome = text_field(verdict.get("state"), r"[a-z_]{1,40}", "Estado de resultado invalido.")
            except (ValueError, KeyError, TypeError):
                verdict, outcome = {"state": "ilegible"}, "ilegible"
        elif (now - datetime.fromisoformat(row["created"])).total_seconds() > RESULT_WAIT_SECONDS:
            verdict, outcome = {"state": "sin_respuesta"}, "sin_respuesta"
        else:
            continue
        state.execute("DELETE FROM pending_orders WHERE basename=?", (row["basename"],))
        message = single_line(
            f"Defender {config['station_label']}: contencion automatica caso {row['incident'][:8]}: {outcome}."
            + (f" Motivo: {verdict.get('error', '')}" if outcome == "rejected" else "")
        )
        delivery = announce(config, state, quota, today, message)
        record(state, row["playbook"], row["incident"], f"resultado_{outcome}",
               {"order": row["basename"], "result": verdict, "delivery": delivery})
        outcomes.append({"order": row["basename"], "state": outcome})
    return outcomes


def evaluate(config, state, events, quota, today, now):
    triggered = []
    failures = 0
    cooldowns = {row["name"]: row["last_triggered"]
                 for row in rows(state.execute("SELECT * FROM playbook_state"))}
    for play in config["playbooks"]:
        previous = cooldowns.get(play["name"])
        if previous and (now - datetime.fromisoformat(previous)).total_seconds() < play["cooldown_seconds"]:
            continue
        matched = matching_events(events, play, now)
        if len(matched) < play["min_count"]:
            continue
        state.execute(
            """INSERT INTO playbook_state(name,last_triggered) VALUES(?,?)
               ON CONFLICT(name) DO UPDATE SET last_triggered=excluded.last_triggered""",
            (play["name"], utc_now()),
        )
        detail = {"events": [row[0] for row in matched[:MAX_ATTACH]], "count": len(matched)}
        try:
            incident = store_cli(config, "open", "--title", f"Respuesta automatica {play['name']}")["incident"]
            for event_id, _, _ in matched[:MAX_ATTACH]:
                store_cli(config, "attach", "--incident", incident, "--event", str(event_id))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            record(state, play["name"], None, "fallo_caso", {"error": str(error)})
            failures += 1
            continue
        verdict = reason = None
        if config["analysis"] is not None:
            try:
                verdict, reason = triage(config["analysis"], matched)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                verdict, reason = None, single_line(str(error))[:200]
            detail["analysis"] = verdict if verdict else {"unavailable": reason}
        contain = play["action"] == "contain" or (
            verdict is not None and config["analysis"] is not None
            and verdict["risk"] in config["analysis"]["contain_on_risk"]
        )
        parts = [f"Defender {config['station_label']}: respuesta automatica {play['name']}:",
                 f"{len(matched)} senales en {play['window_seconds'] // 60} min. Caso {incident[:8]}."]
        if contain:
            try:
                basename = submit_order(config, incident, play["seconds"], now)
                state.execute("INSERT INTO pending_orders VALUES(?,?,?,?)",
                              (basename, utc_now(), play["name"], incident))
                detail["order"] = basename
                parts.append(f"Bloqueo automatico solicitado por {play['seconds'] // 60} min.")
            except (OSError, ValueError) as error:
                detail["order_error"] = str(error)
                parts.append("Fallo la solicitud de bloqueo automatico.")
                failures += 1
        if verdict is not None:
            parts.append(f"IA: riesgo {verdict['risk']}, {verdict['classification']}.")
        elif config["analysis"] is not None:
            parts.append("IA: sin analisis disponible.")
        message = single_line(" ".join(parts))
        delivery = announce(config, state, quota, today, message)
        detail["delivery"] = delivery
        if delivery.startswith("aviso_fallido"):
            failures += 1
        record(state, play["name"], incident, "bloqueo_solicitado" if contain else "caso_abierto", detail)
        triggered.append({"playbook": play["name"], "incident": incident, "contained": contain,
                          "message": message})
    return triggered, failures


def run(config, state):
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    with transaction(state):
        current = state.execute("SELECT * FROM respond_state").fetchone()
        quota = {"day": current["day"], "sent_today": current["sent_today"]}
        results = collect_results(config, state, quota, today, now)
        with database(config["events_db"], EVENTS_APP_ID, readonly=True) as events:
            triggered, failures = evaluate(config, state, events, quota, today, now)
    code = 2 if failures or any(item["state"] in {"rejected", "sin_respuesta", "ilegible"}
                                for item in results) else 0
    return {"triggered": triggered, "results": results, "failures": failures}, code


def status(state):
    current = dict(state.execute("SELECT * FROM respond_state").fetchone())
    del current["singleton"]
    return current | {
        "playbooks": rows(state.execute("SELECT * FROM playbook_state ORDER BY name")),
        "pending_orders": rows(state.execute("SELECT * FROM pending_orders ORDER BY created")),
        "actions": rows(state.execute(
            "SELECT created,playbook,incident,result,detail FROM actions ORDER BY id DESC LIMIT 20")),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/defender-respond/site.json"))
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("run", "status"):
        actions.add_parser(name)
    args = parser.parse_args()
    os.umask(0o077)
    code = 0
    try:
        config = load_config(args.config)
        with database(config["state_db"], RESPOND_APP_ID, STATE_SCHEMA, init_state) as state:
            if args.action == "run":
                result, code = run(config, state)
            else:
                result = status(state)
        print(json.dumps(result, ensure_ascii=True))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, sqlite3.Error,
            subprocess.SubprocessError, http.client.HTTPException) as error:
        print(f"Defender respuesta: {error}", file=sys.stderr)
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main())
