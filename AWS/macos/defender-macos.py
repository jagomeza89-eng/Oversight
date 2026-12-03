
"""Read native macOS security settings and selected authentication events."""
import argparse
from collections import deque
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import plistlib
import re
import selectors
import subprocess
import sys
import syslog
import tempfile
import time

# Keep macos/ and linux/ alongside each other in the approved Defender distribution.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux"))
from defender_endpoint import MAX_EVENTS, UNKNOWN, identifier, utc, validate_report

MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_SPOOL_REPORTS = 2048
DELIVERY_BATCH = 6
LOG_PREDICATE = (
    '(process == "sshd") OR (process == "sshd-session") OR (process == "sudo")'
)


def run_readonly(args, max_bytes=8192, timeout=5):
    """Bound command output and running time before it enters the reporter."""
    environment = os.environ | {"LC_ALL": "C", "LANG": "C"}
    with subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd="/", env=environment,
    ) as process, selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        output = bytearray()
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise TimeoutError("La consulta local excedio su tiempo asignado.")
                block = os.read(process.stdout.fileno(), min(32768, max_bytes + 1 - len(output)))
                if not block:
                    break
                output.extend(block)
                if len(output) > max_bytes:
                    raise ValueError("La consulta local excedio su limite de datos.")
            if process.wait(timeout=max(0.01, deadline - time.monotonic())):
                raise ValueError("La consulta local no estuvo disponible.")
        finally:
            if process.poll() is None:
                process.kill()
        return bytes(output)


def scalar(runner, command, pattern, states):
    try:
        output = runner(command).decode("utf-8", errors="replace")
    except (OSError, ValueError, subprocess.SubprocessError):
        return UNKNOWN
    found = re.search(pattern, output, flags=re.IGNORECASE | re.MULTILINE)
    return states.get(found[1].lower(), UNKNOWN) if found else UNKNOWN


def mac_checks(runner):
    return {
        "filevault": scalar(
            runner, ("/usr/bin/fdesetup", "status"), r"^FileVault is (On|Off)\.\s*$",
            {"on": "enabled", "off": "disabled"},
        ),
        "sip": scalar(
            runner, ("/usr/bin/csrutil", "status"), r"^System Integrity Protection status: (enabled|disabled)\.\s*$",
            {"enabled": "enabled", "disabled": "disabled"},
        ),
        "firewall": scalar(
            runner, ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"),
            r"\(State\s*=\s*([012])\)", {"0": "disabled", "1": "enabled", "2": "enabled"},
        ),
    }


def event_signal(row):
    if not isinstance(row, dict):
        return None
    image = row.get("processImagePath")
    message = row.get("eventMessage")
    if not isinstance(image, str) or not isinstance(message, str):
        return None
    process = image.rsplit("/", 1)[-1]
    lowered = message.lower()
    if process in {"sshd", "sshd-session"} and lowered.startswith((
        "failed password for ", "failed publickey for ", "invalid user ", "pam: authentication failure",
    )):
        return "macos_ssh_auth_failed"
    if process == "sudo":
        if "user not in sudoers" in lowered or "command not allowed" in lowered:
            return "macos_sudo_permission_denied"
        if "incorrect password attempt" in lowered or "pam authentication error" in lowered or "pam authentication failed" in lowered:
            return "macos_sudo_auth_failed"
    return None


def auth_events(runner, minutes, start, end_clock):
    try:
        raw = runner(
            ("/usr/bin/log", "show", "--style", "json", "--info", "--last", f"{minutes}m", "--predicate", LOG_PREDICATE),
            max_bytes=MAX_LOG_BYTES, timeout=18,
        )
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("Formato del registro macOS inesperado.")
    except (OSError, ValueError, subprocess.SubprocessError):
        return UNKNOWN, [], end_clock()

    end = end_clock()
    seen = set()
    recent = deque(maxlen=MAX_EVENTS)
    truncated = False
    for row in data:
        kind = event_signal(row)
        if kind is None:
            continue
        try:
            stamp = utc(row["timestamp"])
        except (KeyError, ValueError, TypeError):
            truncated = True
            continue
        if not start <= stamp <= end or (kind, stamp) in seen:
            continue
        seen.add((kind, stamp))
        truncated |= len(recent) == MAX_EVENTS
        recent.append({"kind": kind, "observed_utc": stamp})
    return ("truncated" if truncated else "readable"), list(recent), end


def collect(station, endpoint, minutes, runner=run_readonly, now=lambda: datetime.now(timezone.utc)):
    checks = mac_checks(runner)
    start = (now() - timedelta(minutes=minutes)).isoformat(timespec="microseconds")
    state, evidence, end = auth_events(runner, minutes, start, lambda: now().isoformat(timespec="microseconds"))
    checks["auth_log"] = state
    return validate_report({
        "schema_version": 1, "collector": "macos_native", "platform": "macos",
        "station_id": station, "endpoint_id": endpoint, "observed_utc": end,
        "window_start_utc": start, "checks": checks, "events": evidence,
    })


def ssh_command(args):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.:-]{0,253}", args.receiver):
        raise ValueError("Direccion SSH invalida.")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", args.receiver_user) or not 1 <= args.port <= 65535:
        raise ValueError("Usuario o puerto SSH invalido.")
    return [
        "/usr/bin/ssh", "-F", "/dev/null", "-T", "-l", args.receiver_user, "-p", str(args.port),
        "-i", str(args.identity), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no", "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={args.known_hosts}",
        "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2",
        "--", args.receiver,
    ]


def send_report(command, path):
    with path.open("rb") as stream:
        endpoint = json.load(stream)["endpoint_id"]
        stream.seek(0)
        sent = subprocess.run(command, stdin=stream, capture_output=True, timeout=25, check=False)
    if sent.returncode != 0:
        raise ValueError("El receptor SSH no acepto el informe. Se conserva en la cola local.")
    reply = json.loads(sent.stdout)
    if (reply.get("collector"), reply.get("platform"), reply.get("endpoint")) != ("macos_native", "macos", endpoint):
        raise ValueError("Confirmacion de recepcion invalida. Se conserva el informe.")


def spool_report(spool, report, send):
    state = spool.stat(follow_symlinks=False)
    if not spool.is_dir() or spool.is_symlink() or state.st_uid != os.geteuid() or state.st_mode & 0o077:
        raise ValueError("La cola debe ser un directorio privado del usuario del recolector.")
    with os.fdopen(os.open(spool / ".lock", os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR, 0o600), "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for abandoned in spool.glob(".report-*"):
            abandoned.unlink()
        waiting = sorted(spool.glob("report-*.json"))
        sent = 0
        if len(waiting) >= MAX_SPOOL_REPORTS:
            send(waiting[0])
            waiting.pop(0).unlink()
            sent = 1
        descriptor, filename = tempfile.mkstemp(prefix=".report-", dir=spool)
        pending = Path(filename)
        published = spool / f"report-{report['observed_utc']}.json"
        try:
            with os.fdopen(descriptor, "w", encoding="ascii") as stream:
                json.dump(report, stream, separators=(",", ":"), ensure_ascii=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(pending, published)
        finally:
            pending.unlink(missing_ok=True)
        waiting = sorted(set(waiting) | {published})
        batch = waiting[:DELIVERY_BATCH - sent]
        for path in batch:
            send(path)
            path.unlink()
    return {"sent": sent + len(batch), "waiting": len(waiting) - len(batch)}


def launchd_job(args):
    command = [
        str(Path(sys.executable).resolve()), "-E", "-s", "-B", str(Path(__file__).resolve()),
        "--station", identifier(args.station), "--endpoint", identifier(args.endpoint),
        "--minutes", str(args.minutes), "--receiver", args.receiver, "--receiver-user", args.receiver_user,
        "--port", str(args.port), "--identity", str(args.identity), "--known-hosts", str(args.known_hosts),
        "--spool", str(args.spool),
    ]
    return {"Label": "mx.defender.endpoint", "ProgramArguments": command, "StartInterval": 300,
            "RunAtLoad": True, "Umask": 0o077}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--station", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--minutes", type=int, default=10)
    parser.add_argument("--receiver")
    parser.add_argument("--receiver-user")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--known-hosts", type=Path)
    parser.add_argument("--spool", type=Path)
    parser.add_argument("--launchd-plist", action="store_true")
    args = parser.parse_args(argv)
    try:
        if sys.platform != "darwin":
            raise ValueError("Este recolector se ejecuta en el equipo macOS.")
        if not 1 <= args.minutes <= 60:
            raise ValueError("Seleccionar de 1 a 60 minutos de registro local.")
        delivery = (args.receiver, args.receiver_user, args.identity, args.known_hosts, args.spool)
        if any(delivery) or args.launchd_plist:
            if not all(delivery) or not all(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(path)) for path in delivery[2:]):
                raise ValueError("Enviar informes requiere receptor, usuario y rutas absolutas sin espacios.")
            command = ssh_command(args)
            if args.launchd_plist:
                if args.minutes < 10:
                    raise ValueError("El trabajo programado requiere al menos 10 minutos de registro solapado.")
                sys.stdout.buffer.write(plistlib.dumps(launchd_job(args)))
                return 0
        else:
            command = None
        report = collect(args.station, args.endpoint, args.minutes)
        result = spool_report(args.spool, report, lambda path: send_report(command, path)) if command else report
        print(json.dumps(result, separators=(",", ":"), ensure_ascii=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        print(f"Defender macOS: {error}", file=sys.stderr)
        if args.spool and sys.platform == "darwin":
            syslog.openlog("mx.defender.endpoint")
            syslog.syslog(syslog.LOG_ERR, str(error))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
