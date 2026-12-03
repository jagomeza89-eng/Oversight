
"""Collect and normalize supported Apple MDM and Android Enterprise security evidence."""
import argparse
from datetime import date, datetime, timedelta, timezone
import http.client
import json
import os
import plistlib
import re
import stat
import sys
from urllib.parse import urlencode
import uuid
from xml.parsers.expat import ExpatError

MAX_INPUT = 4 * 1024 * 1024
MAX_EVENTS = 1000
UNKNOWN = "unknown"
BINARY = {"enabled", "disabled", UNKNOWN}
ANDROID_RISKS = {"UNKNOWN_OS", "COMPROMISED_OS", "HARDWARE_BACKED_EVALUATION_FAILED"}
ANDROID_POSTURE = {"SECURE", "AT_RISK", "POTENTIALLY_COMPROMISED", UNKNOWN}
PROFILE_CHECKS = {
    ("apple_mdm", "ios"): {
        "passcode": {"present", "missing", UNKNOWN},
        "passcode_policy": {"compliant", "noncompliant", UNKNOWN},
    },
    ("apple_mdm", "macos"): {"filevault": BINARY, "sip": BINARY, "firewall": BINARY},
    ("macos_native", "macos"): {
        "filevault": BINARY, "sip": BINARY, "firewall": BINARY,
        "auth_log": {"readable", "truncated", UNKNOWN},
    },
    ("android_enterprise", "android"): {
        "screen_lock": BINARY, "play_protect": BINARY, "storage_encryption": BINARY,
        "adb": BINARY, "unknown_app_sources": BINARY, "developer_options": BINARY,
        "android_posture": ANDROID_POSTURE, "android_risks": ANDROID_RISKS,
        "patch_date": None, "policy": {"compliant", "noncompliant", UNKNOWN},
    },
}
CHECK_SIGNALS = {
    ("passcode", "missing"): "apple_passcode_missing",
    ("passcode_policy", "noncompliant"): "apple_passcode_policy_noncompliant",
    ("filevault", "disabled"): "macos_filevault_disabled",
    ("sip", "disabled"): "macos_sip_disabled",
    ("firewall", "disabled"): "macos_application_firewall_disabled",
    ("auth_log", "truncated"): "macos_auth_log_truncated",
    ("screen_lock", "disabled"): "android_screen_lock_disabled",
    ("play_protect", "disabled"): "android_play_protect_disabled",
    ("storage_encryption", "disabled"): "android_storage_encryption_disabled",
    ("adb", "enabled"): "android_adb_enabled",
    ("unknown_app_sources", "enabled"): "android_unknown_app_sources_enabled",
    ("developer_options", "enabled"): "android_developer_options_enabled",
    ("android_posture", "AT_RISK"): "android_posture_at_risk",
    ("android_posture", "POTENTIALLY_COMPROMISED"): "android_posture_potentially_compromised",
    ("policy", "noncompliant"): "android_policy_noncompliant",
}
RISK_SIGNALS = {
    "UNKNOWN_OS": "android_integrity_unknown_os",
    "COMPROMISED_OS": "android_integrity_compromised_os",
    "HARDWARE_BACKED_EVALUATION_FAILED": "android_integrity_hardware_evaluation_failed",
}
AUTH_EVENTS = {"macos_ssh_auth_failed", "macos_sudo_auth_failed", "macos_sudo_permission_denied"}
WINDOWS_SIGNALS = {
    104: {"event_log_cleared"},
    1102: {"security_log_cleared"},
    1116: {"antivirus_detection"},
    1117: {"antivirus_action"},
    1118: {"antivirus_action_failed"},
    1119: {"antivirus_action_critical_failure"},
    1123: {"protected_folder_write_blocked"},
    1124: {"protected_folder_write_audited"},
    1127: {"protected_sector_write_blocked"},
    1128: {"protected_sector_write_audited"},
    4625: {"logon_failed"},
    4697: {"service_installed"},
    4719: {"audit_policy_changed"},
    5001: {"antivirus_realtime_protection_disabled"},
    5007: {"antivirus_configuration_changed"},
    5013: {"antivirus_tampering_blocked"},
    6416: {"external_device_connected"},
    7045: {"service_installed"},
}
ANDROID_FIELDS = (
    "lastStatusReportTime,lastPolicyComplianceReportTime,policyCompliant,"
    "deviceSettings(isDeviceSecure,unknownSourcesEnabled,developmentSettingsEnabled,adbEnabled,isEncrypted,verifyAppsEnabled),"
    "securityPosture(devicePosture,postureDetails(securityRisk)),softwareInfo(securityPatchLevel)"
)


def utc(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 48:
        raise ValueError("Fecha de observacion invalida.")
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError("Indicar el desfase horario de la observacion.")
    return timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")


def clock():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def identifier(value):
    parsed = uuid.UUID(value)
    if parsed.int == 0:
        raise ValueError("El identificador de estacion o equipo no puede estar vacio.")
    return str(parsed)


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Se esperaba un objeto en el informe de seguridad.")
    return value


def bool_state(raw, key, enabled="enabled", disabled="disabled"):
    if key not in raw:
        return UNKNOWN
    value = raw[key]
    if type(value) is not bool:
        raise ValueError(f"Tipo invalido para el control {key}.")
    return enabled if value else disabled


def combined_policy(raw, keys):
    values = [bool_state(raw, key, "compliant", "noncompliant") for key in keys if key in raw]
    if "noncompliant" in values:
        return "noncompliant"
    return "compliant" if values else UNKNOWN


def validated_checks(collector, platform, supplied):
    allowed = PROFILE_CHECKS.get((collector, platform))
    if allowed is None or set(mapping(supplied)) != set(allowed):
        raise ValueError("Origen, plataforma o controles del informe incompatibles.")
    checks = {}
    for name, states in allowed.items():
        value = supplied[name]
        if name == "android_risks":
            if not isinstance(value, list) or any(not isinstance(risk, str) or risk not in states for risk in value):
                raise ValueError("Riesgos Android fuera del catalogo.")
            checks[name] = sorted(set(value))
        elif not isinstance(value, str):
            raise ValueError("Los controles de postura requieren valores escalares.")
        elif name == "patch_date" and value != UNKNOWN:
            checks[name] = date.fromisoformat(value).isoformat()
        elif (states is not None and value not in states):
            raise ValueError(f"Estado desconocido para el control {name}.")
        else:
            checks[name] = value
    return checks


def validate_report(doc):
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise ValueError("Version de informe de endpoint incompatible.")
    collector, platform = doc["collector"], doc["platform"]
    checks = validated_checks(collector, platform, doc["checks"])
    stamp = utc(doc["observed_utc"])
    if datetime.fromisoformat(stamp) > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("La observacion del endpoint esta en el futuro.")
    events = doc.get("events", [])
    if not isinstance(events, list) or len(events) > MAX_EVENTS or (collector != "macos_native" and events):
        raise ValueError("Lista de eventos incompatible con el origen.")
    window = None
    if collector == "macos_native":
        window = utc(doc["window_start_utc"])
        if not stamp > window or datetime.fromisoformat(stamp) - datetime.fromisoformat(window) > timedelta(hours=24):
            raise ValueError("Ventana macOS fuera de intervalo.")
    clean_events = []
    for event in events:
        kind = event["kind"]
        observed = utc(event["observed_utc"])
        if kind not in AUTH_EVENTS or not window <= observed <= stamp:
            raise ValueError("Evento macOS fuera del catalogo o de su periodo.")
        clean_events.append({"kind": kind, "observed_utc": observed})
    result = {
        "schema_version": 1, "collector": collector, "platform": platform,
        "station_id": identifier(doc["station_id"]), "endpoint_id": identifier(doc["endpoint_id"]),
        "observed_utc": stamp, "checks": checks, "events": clean_events,
    }
    if window is not None:
        result["window_start_utc"] = window
    return result


def findings(report):
    for event in report["events"]:
        yield event["observed_utc"], event["kind"]
    for name, value in report["checks"].items():
        if isinstance(value, str):
            kind = CHECK_SIGNALS.get((name, value))
            if kind:
                yield report["observed_utc"], kind
        elif name == "android_risks":
            for risk in value:
                yield report["observed_utc"], RISK_SIGNALS[risk]


def coverage(checks):
    relevant = [value for key, value in checks.items() if key != "android_risks"]
    if all(value == UNKNOWN for value in relevant):
        return "unavailable"
    return "degraded" if any(value in {UNKNOWN, "truncated"} for value in relevant) else "observed"


def apple_checks(payload, platform):
    if payload["Status"] != "Acknowledged":
        raise ValueError("La respuesta Apple SecurityInfo no fue reconocida por el equipo.")
    info = mapping(payload["SecurityInfo"])
    if platform == "ios":
        return {
            "passcode": bool_state(info, "PasscodePresent", "present", "missing"),
            "passcode_policy": combined_policy(info, ("PasscodeCompliant", "PasscodeCompliantWithProfiles")),
        }
    firewall = mapping(info.get("FirewallSettings", {}))
    return {
        "filevault": bool_state(info, "FDE_Enabled"),
        "sip": bool_state(info, "SystemIntegrityProtectionEnabled"),
        "firewall": bool_state(firewall, "FirewallEnabled"),
    }


def android_checks(payload):
    settings = mapping(payload.get("deviceSettings", {}))
    posture = mapping(payload.get("securityPosture", {}))
    details = posture.get("postureDetails", [])
    if not isinstance(details, list) or any(not isinstance(entry, dict) for entry in details):
        raise ValueError("Detalles de postura de Android invalidos.")
    risks = sorted({entry["securityRisk"] for entry in details
                    if entry.get("securityRisk") in ANDROID_RISKS})
    device_posture = posture.get("devicePosture", "POSTURE_UNSPECIFIED")
    software = mapping(payload.get("softwareInfo", {}))
    return {
        "screen_lock": bool_state(settings, "isDeviceSecure"),
        "play_protect": bool_state(settings, "verifyAppsEnabled"),
        "storage_encryption": bool_state(settings, "isEncrypted"),
        "adb": bool_state(settings, "adbEnabled"),
        "unknown_app_sources": bool_state(settings, "unknownSourcesEnabled"),
        "developer_options": bool_state(settings, "developmentSettingsEnabled"),
        "android_posture": device_posture if device_posture in ANDROID_POSTURE else UNKNOWN,
        "android_risks": risks,
        "patch_date": software.get("securityPatchLevel") or UNKNOWN,
        "policy": bool_state(payload, "policyCompliant", "compliant", "noncompliant")
                  if payload.get("lastPolicyComplianceReportTime") else UNKNOWN,
    }


def limited_read(stream, limit=MAX_INPUT):
    raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("Entrada vacia o fuera del limite permitido.")
    return raw


def read_token(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("El token debe estar en un archivo privado del usuario de Defender.")
        token = limited_read(stream, 16384).decode("ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{16,16384}", token):
        raise ValueError("Formato de token OAuth invalido.")
    return token


def get_android(device, token):
    if not re.fullmatch(r"enterprises/[A-Za-z0-9_-]{1,100}/devices/[A-Za-z0-9_-]{1,100}", device):
        raise ValueError("Ruta de dispositivo Android Enterprise invalida.")
    query = urlencode({"fields": ANDROID_FIELDS})
    connection = http.client.HTTPSConnection("androidmanagement.googleapis.com", timeout=15)
    try:
        connection.request("GET", f"/v1/{device}?{query}", headers={
            "Authorization": f"Bearer {token}", "Accept": "application/json",
        })
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"Android Management API devolvio HTTP {response.status}.")
            return json.loads(limited_read(response))
    finally:
        connection.close()


def collect(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--station", required=True)
    parser.add_argument("--endpoint", required=True)
    sources = parser.add_subparsers(dest="kind", required=True)
    apple = sources.add_parser("apple-mdm")
    apple.add_argument("--platform", choices=("ios", "macos"), required=True)
    apple.add_argument("--observed-at", required=True)
    sources.add_parser("android-file")
    api = sources.add_parser("android-api")
    api.add_argument("--device", required=True)
    api.add_argument("--token-file", required=True)
    args = parser.parse_args(argv)
    try:
        if args.kind == "apple-mdm":
            raw = limited_read(sys.stdin.buffer)
            source = mapping(json.loads(raw) if raw.lstrip().startswith(b"{") else plistlib.loads(raw))
            platform, collector, observed = args.platform, "apple_mdm", args.observed_at
            checks = apple_checks(source, platform)
        else:
            source = mapping(json.loads(limited_read(sys.stdin.buffer)) if args.kind == "android-file"
                             else get_android(args.device, read_token(args.token_file)))
            platform, collector = "android", "android_enterprise"
            observed = source["lastStatusReportTime"]
            checks = android_checks(source)
        report = validate_report({
            "schema_version": 1, "collector": collector, "platform": platform,
            "station_id": args.station, "endpoint_id": args.endpoint, "observed_utc": observed,
            "checks": checks,
        })
        print(json.dumps(report, separators=(",", ":"), ensure_ascii=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, plistlib.InvalidFileException, ExpatError,
            http.client.HTTPException) as error:
        print(f"Defender endpoint: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(collect())
