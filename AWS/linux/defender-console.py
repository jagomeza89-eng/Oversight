
"""Serve Defender's authenticated local console for events, incidents, coverage and notices."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlsplit
import uuid

from defender_storage import database, rows
from defender_endpoint import read_token

EVENTS_APP_ID = 0x44464556
NOTIFY_APP_ID = 0x44464E4F
RESPOND_APP_ID = 0x44465250
MAX_BODY = 16 * 1024
CONFIG_KEYS = {
    "bind", "port", "events_db", "notify_db", "respond_db", "viewer_token_file", "operator_token_file",
    "store_script", "tls_cert", "tls_key",
}
ENDPOINT_COVERAGE_SQL = """
    WITH endpoints AS (SELECT DISTINCT source,endpoint FROM events WHERE kind='endpoint_coverage')
    SELECT e.source,e.endpoint,e.observed,e.details FROM endpoints AS d JOIN events AS e ON e.id=(
        SELECT id FROM events WHERE source=d.source AND endpoint=d.endpoint AND kind='endpoint_coverage'
        ORDER BY observed DESC,id DESC LIMIT 1
    ) ORDER BY e.observed DESC,e.id DESC
"""


def absolute_path(value, key):
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9_./-]+", value):
        raise ValueError(f"El campo {key} requiere una ruta absoluta sin espacios.")
    return Path(value)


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
    port = doc.get("port", 8787)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Puerto de consola invalido.")
    bind = str(ipaddress.ip_address(doc.get("bind", "127.0.0.1")))
    config = {
        "bind": bind, "port": port,
        "events_db": absolute_path(doc.get("events_db", "/var/lib/defender/events.sqlite3"), "events_db"),
        "notify_db": None, "tls_cert": None, "tls_key": None, "operator_token_file": None,
        "viewer_token_file": str(absolute_path(doc.get("viewer_token_file"), "viewer_token_file")),
        "store_script": absolute_path(
            doc.get("store_script", "/usr/local/lib/defender-store/defender-store.py"), "store_script",
        ),
    }
    if "notify_db" in doc:
        config["notify_db"] = absolute_path(doc["notify_db"], "notify_db")
    config["respond_db"] = absolute_path(doc["respond_db"], "respond_db") if "respond_db" in doc else None
    if "operator_token_file" in doc:
        config["operator_token_file"] = str(absolute_path(doc["operator_token_file"], "operator_token_file"))
    if ("tls_cert" in doc) != ("tls_key" in doc):
        raise ValueError("TLS requiere certificado y clave juntos.")
    if "tls_cert" in doc:
        config["tls_cert"] = absolute_path(doc["tls_cert"], "tls_cert")
        config["tls_key"] = absolute_path(doc["tls_key"], "tls_key")
    if not ipaddress.ip_address(bind).is_loopback and config["tls_cert"] is None:
        raise ValueError("Publicar fuera de loopback exige TLS. Para acceso remoto usar un tunel SSH o TLS local.")
    return config


def label(value, maximum=160):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or any(ord(ch) < 32 for ch in value):
        raise ValueError("Texto invalido en la solicitud.")
    return value


def limit_value(query, default=100):
    raw = query.get("limit", [str(default)])[0]
    value = int(raw)
    if not 1 <= value <= 500:
        raise ValueError("El limite admite de 1 a 500 filas.")
    return value


def event_rows(cursor):
    result = rows(cursor)
    for row in result:
        if "details" in row:
            row["details"] = json.loads(row["details"])
    return result


def api_overview(config):
    with database(config["events_db"], EVENTS_APP_ID, readonly=True) as db:
        result = {
            "station": dict(db.execute("SELECT id,sensor,created FROM station").fetchone()),
            "events": db.execute("SELECT count(*) FROM events").fetchone()[0],
            "open_incidents": db.execute("SELECT count(*) FROM incidents WHERE closed IS NULL").fetchone()[0],
            "windows": rows(db.execute("SELECT * FROM windows_health ORDER BY endpoint")),
            "streams": rows(db.execute("SELECT * FROM streams ORDER BY source")),
            "recent_gaps": rows(db.execute("SELECT * FROM stream_gaps ORDER BY id DESC LIMIT 5")),
        }
    if config["notify_db"] is not None and config["notify_db"].exists():
        with database(config["notify_db"], NOTIFY_APP_ID, readonly=True) as notify:
            state = dict(notify.execute("SELECT cursor,health,day,sent_today,last_sent FROM notify_state").fetchone())
            state["health"] = json.loads(state["health"])
            result["notify"] = state
    if config["respond_db"] is not None and config["respond_db"].exists():
        with database(config["respond_db"], RESPOND_APP_ID, readonly=True) as respond:
            result["respond"] = dict(respond.execute("SELECT day,sent_today FROM respond_state").fetchone()) | {
                "pending_orders": respond.execute("SELECT count(*) FROM pending_orders").fetchone()[0],
            }
    return result


def api_actions(config, limit):
    if config["respond_db"] is None or not config["respond_db"].exists():
        return {"actions": [], "pending_orders": []}
    with database(config["respond_db"], RESPOND_APP_ID, readonly=True) as respond:
        actions = rows(respond.execute(
            "SELECT created,playbook,incident,result,detail FROM actions ORDER BY id DESC LIMIT ?", (limit,)))
        for row in actions:
            row["detail"] = json.loads(row["detail"])
        return {"actions": actions,
                "pending_orders": rows(respond.execute("SELECT * FROM pending_orders ORDER BY created"))}


def api_notices(config, limit):
    if config["notify_db"] is None or not config["notify_db"].exists():
        return []
    with database(config["notify_db"], NOTIFY_APP_ID, readonly=True) as notify:
        return rows(notify.execute(
            "SELECT created,channel,result,new_events,issues,message FROM notices ORDER BY id DESC LIMIT ?", (limit,),
        ))


def api_incident(config, identifier):
    case = str(uuid.UUID(identifier))
    with database(config["events_db"], EVENTS_APP_ID, readonly=True) as db:
        row = db.execute("SELECT * FROM incidents WHERE id=?", (case,)).fetchone()
        if row is None:
            raise ValueError("Incidente inexistente.")
        return dict(row) | {
            "history": rows(db.execute(
                "SELECT action,event,at,actor_uid FROM incident_history WHERE incident=? ORDER BY id", (case,),
            )),
            "events": event_rows(db.execute(
                """SELECT e.* FROM incident_events AS link JOIN events AS e ON e.id=link.event
                   WHERE link.incident=? ORDER BY e.id""", (case,),
            )),
        }


def store_action(config, doc):
    if not isinstance(doc, dict):
        raise ValueError("La accion requiere un objeto JSON.")
    action = doc.get("action")
    command = ["/usr/bin/python3", "-B", str(config["store_script"]), "--db", str(config["events_db"])]
    if action == "open":
        command += ["open", "--title", label(doc.get("title"))]
    elif action == "attach":
        event = doc.get("event")
        if type(event) is not int or not 1 <= event <= 2**63 - 1:
            raise ValueError("Identificador de evento invalido.")
        command += ["attach", "--incident", str(uuid.UUID(doc.get("incident"))), "--event", str(event)]
    elif action == "close":
        command += ["close", "--incident", str(uuid.UUID(doc.get("incident")))]
    else:
        raise ValueError("Accion fuera del catalogo: open, attach o close.")
    done = subprocess.run(command, capture_output=True, text=True, timeout=20)
    if done.returncode:
        raise ValueError(done.stderr.strip() or "La accion fue rechazada por el almacen.")
    return json.loads(done.stdout)


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "DefenderConsole"
    protocol_version = "HTTP/1.1"

    def log_message(self, template, *args):
        print(f"{self.address_string()} {template % args}", file=sys.stderr)

    def reply(self, code, payload, content_type="application/json; charset=utf-8"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=True).encode("ascii")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def role(self):
        header = self.headers.get("Authorization", "")
        supplied = header[7:].encode("utf-8", errors="replace") if header.startswith("Bearer ") else b""
        operator = self.server.tokens.get("operator")
        if operator is not None and hmac.compare_digest(supplied, operator):
            return "operator"
        if hmac.compare_digest(supplied, self.server.tokens["viewer"]):
            return "viewer"
        time.sleep(0.3)
        return None

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/":
            self.reply(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return
        if self.role() is None:
            self.reply(401, {"error": "Token de acceso invalido."})
            return
        config = self.server.config
        query = parse_qs(parts.query)
        try:
            if parts.path == "/api/overview":
                result = api_overview(config)
            elif parts.path == "/api/events":
                with database(config["events_db"], EVENTS_APP_ID, readonly=True) as db:
                    result = event_rows(db.execute(
                        "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit_value(query),),
                    ))
            elif parts.path == "/api/incidents":
                with database(config["events_db"], EVENTS_APP_ID, readonly=True) as db:
                    result = rows(db.execute(
                        "SELECT * FROM incidents ORDER BY opened DESC LIMIT ?", (limit_value(query),),
                    ))
            elif parts.path == "/api/incident":
                result = api_incident(config, query.get("id", [""])[0])
            elif parts.path == "/api/endpoints":
                with database(config["events_db"], EVENTS_APP_ID, readonly=True) as db:
                    result = event_rows(db.execute(ENDPOINT_COVERAGE_SQL))
            elif parts.path == "/api/notices":
                result = api_notices(config, limit_value(query))
            elif parts.path == "/api/actions":
                result = api_actions(config, limit_value(query))
            else:
                self.reply(404, {"error": "Ruta inexistente."})
                return
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
            self.reply(503, {"error": str(error)})
            return
        self.reply(200, result)

    def do_POST(self):
        role = self.role()
        if role is None:
            self.reply(401, {"error": "Token de acceso invalido."})
            return
        if role != "operator":
            self.reply(403, {"error": "La gestion de incidentes requiere el token de operador."})
            return
        if urlsplit(self.path).path != "/api/action":
            self.reply(404, {"error": "Ruta inexistente."})
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        if not 1 <= length <= MAX_BODY:
            self.reply(400, {"error": "Cuerpo de solicitud vacio o fuera de limite."})
            return
        try:
            result = store_action(self.server.config, json.loads(self.rfile.read(length)))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            self.reply(400, {"error": str(error)})
            return
        self.reply(200, result)


PAGE = """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Consola Defender</title>
<style>
:root { color-scheme: light dark; }
body { font-family: system-ui, sans-serif; margin: 0; background: Canvas; color: CanvasText; }
header { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; padding: .8rem 1rem;
         border-bottom: 1px solid color-mix(in srgb, CanvasText 25%, Canvas); }
h1 { font-size: 1.1rem; margin: 0 1rem 0 0; }
nav { display: flex; flex-wrap: wrap; gap: .4rem; padding: .6rem 1rem; }
button, input { font: inherit; padding: .35rem .7rem; }
main { padding: 0 1rem 2rem; overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: .85rem; margin-top: .6rem; }
th, td { border: 1px solid color-mix(in srgb, CanvasText 25%, Canvas); padding: .3rem .5rem;
         text-align: left; vertical-align: top; word-break: break-word; }
th { background: color-mix(in srgb, CanvasText 10%, Canvas); }
#estado { margin-left: auto; font-size: .85rem; }
#acciones { display: none; gap: .4rem; flex-wrap: wrap; padding: .6rem 1rem;
            border-top: 1px solid color-mix(in srgb, CanvasText 25%, Canvas); }
pre { white-space: pre-wrap; }
</style>
</head>
<body>
<header>
<h1>Consola Defender</h1>
<input id="token" type="password" placeholder="Token de acceso" autocomplete="off">
<button id="conectar">Conectar</button>
<span id="estado">Sin conexion.</span>
</header>
<nav id="vistas"></nav>
<section id="acciones">
<input id="titulo" placeholder="Titulo del incidente"><button data-accion="open">Abrir incidente</button>
<input id="incidente" placeholder="UUID de incidente"><input id="evento" placeholder="ID de evento" inputmode="numeric">
<button data-accion="attach">Asociar evento</button>
<button data-accion="close">Cerrar incidente</button>
</section>
<main id="panel"></main>
<script>
"use strict";
const vistas = {
  Resumen: "/api/overview", Eventos: "/api/events?limit=100", Incidentes: "/api/incidents?limit=100",
  Endpoints: "/api/endpoints", Avisos: "/api/notices?limit=50", Acciones: "/api/actions?limit=50",
};
let vistaActual = "Resumen";
let token = "";
const estado = (texto) => { document.getElementById("estado").textContent = texto; };
async function api(ruta, opciones) {
  const respuesta = await fetch(ruta, Object.assign({
    headers: { "Authorization": "Bearer " + token, "Content-Type": "application/json" },
  }, opciones || {}));
  const datos = await respuesta.json();
  if (!respuesta.ok) { throw new Error(datos.error || respuesta.status); }
  return datos;
}
function tabla(filas) {
  const contenedor = document.createElement("table");
  if (!filas.length) { return document.createTextNode("Sin registros."); }
  const columnas = Object.keys(filas[0]);
  const encabezado = contenedor.createTHead().insertRow();
  for (const columna of columnas) {
    const celda = document.createElement("th");
    celda.textContent = columna;
    encabezado.appendChild(celda);
  }
  const cuerpo = contenedor.createTBody();
  for (const fila of filas) {
    const linea = cuerpo.insertRow();
    for (const columna of columnas) {
      const valor = fila[columna];
      linea.insertCell().textContent =
        (valor !== null && typeof valor === "object") ? JSON.stringify(valor) : String(valor);
    }
  }
  return contenedor;
}
function objeto(datos) {
  const bloque = document.createElement("div");
  for (const [clave, valor] of Object.entries(datos)) {
    const titulo = document.createElement("h3");
    titulo.textContent = clave;
    bloque.appendChild(titulo);
    if (Array.isArray(valor)) { bloque.appendChild(tabla(valor)); }
    else if (valor !== null && typeof valor === "object") { bloque.appendChild(tabla([valor])); }
    else {
      const parrafo = document.createElement("p");
      parrafo.textContent = String(valor);
      bloque.appendChild(parrafo);
    }
  }
  return bloque;
}
async function mostrar(nombre) {
  vistaActual = nombre;
  const panel = document.getElementById("panel");
  try {
    const datos = await api(vistas[nombre]);
    panel.replaceChildren(Array.isArray(datos) ? tabla(datos) : objeto(datos));
    estado("Vista " + nombre + " actualizada " + new Date().toLocaleTimeString() + ".");
  } catch (error) {
    estado("Error: " + error.message);
  }
}
async function accion(nombre) {
  const cuerpo = { action: nombre };
  if (nombre === "open") { cuerpo.title = document.getElementById("titulo").value; }
  if (nombre === "attach" || nombre === "close") {
    cuerpo.incident = document.getElementById("incidente").value.trim();
  }
  if (nombre === "attach") { cuerpo.event = Number(document.getElementById("evento").value); }
  try {
    const resultado = await api("/api/action", { method: "POST", body: JSON.stringify(cuerpo) });
    estado("Accion " + resultado.action + " sobre " + resultado.incident + ".");
    mostrar("Incidentes");
  } catch (error) {
    estado("Error: " + error.message);
  }
}
const barra = document.getElementById("vistas");
for (const nombre of Object.keys(vistas)) {
  const boton = document.createElement("button");
  boton.textContent = nombre;
  boton.addEventListener("click", () => mostrar(nombre));
  barra.appendChild(boton);
}
for (const boton of document.querySelectorAll("#acciones button")) {
  boton.addEventListener("click", () => accion(boton.dataset.accion));
}
document.getElementById("conectar").addEventListener("click", async () => {
  token = document.getElementById("token").value.trim();
  try {
    await api("/api/overview");
    document.getElementById("acciones").style.display = "flex";
    mostrar(vistaActual);
  } catch (error) {
    estado("Error: " + error.message);
  }
});
setInterval(() => { if (token) { mostrar(vistaActual); } }, 60000);
</script>
</body>
</html>
"""


def serve(config):
    tokens = {"viewer": read_token(config["viewer_token_file"]).encode("ascii"), "operator": None}
    if config["operator_token_file"] is not None:
        tokens["operator"] = read_token(config["operator_token_file"]).encode("ascii")
        if tokens["operator"] == tokens["viewer"]:
            raise ValueError("Los tokens de consulta y de operador deben ser distintos.")
    with database(config["events_db"], EVENTS_APP_ID, readonly=True):
        pass
    server = ThreadingHTTPServer((config["bind"], config["port"]), ConsoleHandler)
    server.daemon_threads = True
    server.config = config
    server.tokens = tokens
    if config["tls_cert"] is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(config["tls_cert"], config["tls_key"])
        server.socket = context.wrap_socket(server.socket, server_side=True)
    scheme = "https" if config["tls_cert"] is not None else "http"
    print(json.dumps({"console": f"{scheme}://{config['bind']}:{config['port']}/",
                      "operator_actions": tokens["operator"] is not None}), flush=True)
    server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/defender-console/site.json"))
    parser.add_argument("--validate", action="store_true", help="Validar la configuracion sin publicar.")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        config = load_config(args.config)
        if args.validate:
            print(json.dumps({"valid": True, "bind": config["bind"], "port": config["port"]}))
            return 0
        serve(config)
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error) as error:
        print(f"Defender consola: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
