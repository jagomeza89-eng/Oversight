
"""Shared validated configuration helpers and outbound WhatsApp channel for Defender services."""
import http.client
import json
import re
import ssl

from defender_endpoint import read_token

GRAPH_VERSION = "v23.0"
GRAPH_HOST = "graph.facebook.com"
MAX_TEXT = 960
WHATSAPP_KEYS = {"token_file", "phone_number_id", "to", "template", "language", "api_host", "api_port", "ca_file"}


def text_field(value, pattern, error):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(error)
    return value


def bounded(doc, key, low, high, default):
    value = doc.get(key, default)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"El campo {key} debe ser un entero entre {low} y {high}.")
    return value


def absolute_path_text(value, key):
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9_./-]+", value):
        raise ValueError(f"El campo {key} requiere una ruta absoluta sin espacios.")
    return value


def single_line(text):
    return re.sub(r"\s+", " ", text).strip()[:MAX_TEXT]


def whatsapp_config(doc):
    if not isinstance(doc, dict) or not set(doc) <= WHATSAPP_KEYS:
        raise ValueError("Campos de WhatsApp fuera del catalogo de configuracion.")
    config = {
        "token_file": absolute_path_text(doc.get("token_file"), "token_file"),
        "phone_number_id": text_field(doc.get("phone_number_id"), r"[0-9]{5,20}",
                                      "Identificador del numero de WhatsApp invalido."),
        "to": text_field(doc.get("to"), r"[0-9]{7,15}", "El destino de WhatsApp usa solo digitos E.164."),
        "language": text_field(doc.get("language", "es_MX"), r"[a-z]{2,3}(?:_[A-Z]{2})?", "Codigo de idioma invalido."),
        "api_host": text_field(doc.get("api_host", GRAPH_HOST), r"[a-z0-9][a-z0-9.-]{0,253}", "Host de API invalido."),
        "api_port": bounded(doc, "api_port", 1, 65535, 443),
        "template": None,
        "ca_file": None,
    }
    if "template" in doc:
        config["template"] = text_field(doc["template"], r"[a-z0-9_]{1,128}", "Nombre de plantilla invalido.")
    if "ca_file" in doc:
        config["ca_file"] = absolute_path_text(doc["ca_file"], "ca_file")
    if (config["api_host"], config["api_port"]) != (GRAPH_HOST, 443) and config["ca_file"] is None:
        raise ValueError("Un endpoint de API alternativo es solo para laboratorio y exige ca_file explicito.")
    return config


def send_whatsapp(config, message):
    token = read_token(config["token_file"])
    context = ssl.create_default_context(cafile=config["ca_file"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if config["template"]:
        content = {"type": "template", "template": {
            "name": config["template"], "language": {"code": config["language"]},
            "components": [{"type": "body", "parameters": [{"type": "text", "text": message}]}],
        }}
    else:
        content = {"type": "text", "text": {"preview_url": False, "body": message}}
    body = json.dumps(
        {"messaging_product": "whatsapp", "recipient_type": "individual", "to": config["to"], **content},
        ensure_ascii=True,
    ).encode("ascii")
    connection = http.client.HTTPSConnection(config["api_host"], config["api_port"], timeout=20, context=context)
    try:
        connection.request("POST", f"/{GRAPH_VERSION}/{config['phone_number_id']}/messages", body, {
            "Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Bearer {token}",
        })
        with connection.getresponse() as response:
            raw = response.read(65537)
            if response.status != 200 or len(raw) > 65536:
                raise ValueError(f"WhatsApp devolvio HTTP {response.status}.")
    finally:
        connection.close()
    identity = json.loads(raw)["messages"][0]["id"]
    if not isinstance(identity, str) or not identity:
        raise ValueError("WhatsApp no confirmo el identificador del mensaje.")
    return identity


def deliver(channel, whatsapp, message):
    if channel == "whatsapp":
        return send_whatsapp(whatsapp, message)
    return "stdout"
