"""Exercise endpoint normalization, SQLite and optionally a confined OpenSSH receiver."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
LINUX = ROOT / "linux"
sys.path.insert(0, str(LINUX))
from defender_endpoint import ANDROID_FIELDS, get_android, read_token

MACOS = importlib.util.spec_from_file_location("defender_macos", ROOT / "macos/defender-macos.py")
mac = importlib.util.module_from_spec(MACOS)
MACOS.loader.exec_module(mac)
PYTHON = ("python3", "-B")
STATION, SENSOR, MAC, IPHONE, ANDROID, WINDOWS = (str(uuid.uuid4()) for _ in range(6))
NOW = datetime.now(timezone.utc)
PRIVATE = "MARKER_PRIVATE"


def run(*args, data=None, success=True):
    result = subprocess.run(args, input=data, capture_output=True, timeout=25, check=False)
    if (result.returncode == 0) != success:
        raise AssertionError(f"{args}: {result.stdout!r} {result.stderr!r}")
    return result.stdout if success else result.stderr


def encode(data):
    return json.dumps(data, separators=(",", ":")).encode()


def normalizer(endpoint, *source, data, success=True):
    result = run(*PYTHON, str(LINUX / "defender_endpoint.py"), "--station", STATION, "--endpoint", endpoint,
                 *source, data=data, success=success)
    return json.loads(result) if success else result


def mac_report():
    stamp = (NOW - timedelta(minutes=2)).isoformat(" ")
    row = {"processImagePath": "/usr/libexec/sshd-session", "eventMessage": f"Failed password for {PRIVATE}",
           "timestamp": stamp}
    logs = [row, row, dict(row, processImagePath="/usr/bin/other")]
    results = {
        "/usr/bin/fdesetup": b"FileVault is Off.\n",
        "/usr/bin/csrutil": b"System Integrity Protection status: enabled.\n",
        "/usr/libexec/ApplicationFirewall/socketfilterfw": b"Firewall is enabled. (State = 2)\n",
        "/usr/bin/log": encode(logs),
    }

    def fixture(args, **limits):
        return results[args[0]]

    report = mac.collect(STATION, MAC, 10, runner=fixture, now=lambda: NOW)
    assert report["checks"] == {"filevault": "disabled", "sip": "enabled", "firewall": "enabled",
                                "auth_log": "readable"}
    assert [event["kind"] for event in report["events"]] == ["macos_ssh_auth_failed"]
    results["/usr/bin/log"] = b"malformed output"
    assert mac.collect(STATION, MAC, 10, runner=fixture, now=lambda: NOW)["checks"]["auth_log"] == "unknown"
    assert os.fsencode(PRIVATE) not in encode(report)
    return report


def managed_reports():
    apple = {"Status": "Acknowledged", "UDID": PRIVATE,
             "SecurityInfo": {"PasscodePresent": False, "PasscodeCompliant": False}}
    source = ("apple-mdm", "--platform", "ios", "--observed-at", NOW.isoformat())
    ios = normalizer(IPHONE, *source, data=plistlib.dumps(apple, fmt=plistlib.FMT_BINARY))
    assert ios["checks"] == {"passcode": "missing", "passcode_policy": "noncompliant"}
    assert normalizer(IPHONE, *source, data=encode(apple)) == ios
    assert normalizer(IPHONE, *source, data=b"<plist><dict>", success=False)
    assert normalizer(IPHONE, *source, data=encode(dict(apple, Status="NotNow")), success=False)
    assert normalizer(IPHONE, *source, data=encode(dict(apple, SecurityInfo={})))["checks"]["passcode"] == "unknown"
    macos = normalizer(MAC, "apple-mdm", "--platform", "macos", "--observed-at", NOW.isoformat(),
                       data=plistlib.dumps(dict(apple, SecurityInfo={"FDE_Enabled": True,
                       "SystemIntegrityProtectionEnabled": False, "FirewallSettings": {"FirewallEnabled": False}})))
    assert macos["checks"] == {"filevault": "enabled", "sip": "disabled", "firewall": "disabled"}

    raw = {
        "lastStatusReportTime": NOW.isoformat(), "lastPolicyComplianceReportTime": NOW.isoformat(),
        "policyCompliant": False, "deviceSettings": {"isDeviceSecure": True, "verifyAppsEnabled": True,
        "isEncrypted": True, "adbEnabled": False, "developmentSettingsEnabled": False, "unknownSourcesEnabled": False},
        "securityPosture": {"devicePosture": "POTENTIALLY_COMPROMISED", "postureDetails": [
            {"securityRisk": "COMPROMISED_OS"}, {"securityRisk": "COMPROMISED_OS"}]},
        "softwareInfo": {"securityPatchLevel": "2026-10-01"}, "userName": PRIVATE,
    }
    android = normalizer(ANDROID, "android-file", data=encode(raw))
    assert android["checks"]["android_risks"] == ["COMPROMISED_OS"]
    assert android["checks"]["patch_date"] == "2026-10-01"
    assert android["checks"]["policy"] == "noncompliant"
    assert normalizer(ANDROID, "android-file",
                      data=encode(dict(raw, lastPolicyComplianceReportTime=None)))["checks"]["policy"] == "unknown"
    assert all(PRIVATE not in json.dumps(report) for report in (ios, macos, android))
    android_http(raw)
    return ios, macos, android


def android_http(raw):
    device = "enterprises/LC123/devices/123_abc"
    secret = "fixture-test-credential"

    class Connection:
        def __init__(self, host, timeout):
            assert host == "androidmanagement.googleapis.com" and timeout == 15

        def request(self, method, path, headers):
            assert method == "GET"
            parsed = urlsplit(path)
            assert parsed.path == f"/v1/{device}"
            assert parse_qs(parsed.query) == {"fields": [ANDROID_FIELDS]}
            assert headers["Authorization"] == f"Bearer {secret}"

        def getresponse(self):
            response = io.BytesIO(encode(raw))
            response.status = 200
            return response

        def close(self):
            pass

    with patch("defender_endpoint.http.client.HTTPSConnection", Connection):
        assert get_android(device, secret) == raw
        try:
            get_android(device + "?fields=*", secret)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted an Android API route with an injected query.")

    with tempfile.TemporaryDirectory() as path:
        token = Path(path) / "oauth"
        token.write_text(secret, encoding="ascii")
        token.chmod(0o400)
        assert read_token(token) == secret
        token.chmod(0o640)
        try:
            read_token(token)
        except ValueError:
            pass
        else:
            raise AssertionError("Accepted a group-readable credential.")


def sqlite_lab(reports):
    with tempfile.TemporaryDirectory() as path:
        store = (*PYTHON, str(LINUX / "defender-store.py"), "--db", str(Path(path) / "events.sqlite3"))
        run(*store, "init", "--station", STATION, "--sensor", SENSOR)
        importer = (*store, "import", "--source", "endpoint")
        for report in reports:
            binding = ("--expect-endpoint", report["endpoint_id"], "--expect-collector", report["collector"])
            created = json.loads(run(*importer, *binding, data=encode(report)))
            assert created["duplicates"] == 0 and created["inserted"] == created["findings"] + 1
            replay = json.loads(run(*importer, *binding, data=encode(report)))
            assert replay["inserted"] == 0 and replay["duplicates"] == created["inserted"]
        ios = reports[1]
        for invalid in (dict(ios, station_id=SENSOR), dict(ios, endpoint_id=MAC),
                        dict(ios, collector="macos_native", platform="ios"),
                        dict(ios, observed_utc=(NOW + timedelta(days=1)).isoformat())):
            assert run(*importer, "--expect-endpoint", IPHONE, "--expect-collector", "apple_mdm",
                       data=encode(invalid), success=False)
        assert run(*importer, "--expect-endpoint", IPHONE, "--expect-collector", "macos_native",
                   data=encode(ios), success=False)
        assert run(*importer, "--expect-endpoint", IPHONE, "--expect-collector", "apple_mdm",
                   data=b"x" * (256 * 1024 + 1), success=False)
        old = dict(ios, observed_utc=(NOW - timedelta(days=2)).isoformat(),
                   checks={"passcode": "unknown", "passcode_policy": "unknown"})
        assert json.loads(run(*importer, data=encode(old)))["coverage"] == "unavailable"
        coverage = json.loads(run(*store, "endpoints"))
        assert len(coverage) == 4
        assert all(row["details"]["coverage"] == "observed" and row["age_seconds"] < 120 for row in coverage)
        events = run(*store, "events")
        assert os.fsencode(PRIVATE) not in events
        observed = {row["kind"] for row in json.loads(events)}
        assert {"macos_ssh_auth_failed", "macos_filevault_disabled", "macos_sip_disabled",
                "apple_passcode_missing", "android_integrity_compromised_os", "endpoint_coverage"} <= observed


def mac_delivery_lab(report):
    with tempfile.TemporaryDirectory() as path:
        spool = Path(path)
        sent = []

        def unavailable(filename):
            raise OSError("connection refused")

        try:
            mac.spool_report(spool, report, unavailable)
        except OSError:
            pass
        else:
            raise AssertionError("The unavailable transport was silently ignored.")

        assert len(list(spool.glob("report-*.json"))) == 1
        newer = dict(report, observed_utc=(NOW + timedelta(seconds=1)).isoformat())
        delivered = mac.spool_report(spool, newer, lambda file: sent.append(json.loads(file.read_bytes())))
        assert sent == [report, newer] and delivered == {"sent": 2, "waiting": 0}
        assert not list(spool.glob("report-*.json"))
        job = mac.launchd_job(SimpleNamespace(station=STATION, endpoint=MAC, minutes=10, receiver="localhost",
                               receiver_user="defender", port=22, spool=spool, identity=spool / "identity",
                               known_hosts=spool / "known_hosts"))
        assert plistlib.loads(plistlib.dumps(job))["StartInterval"] == 300


@contextmanager
def scoped_login_shell(directory):
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise RuntimeError("Use the private mount namespace to prepare the test SSH account.")
    run("mount", "--make-rprivate", "/")
    original = Path("/etc/passwd")
    source = directory / "passwd"
    accounts = original.read_text(encoding="ascii").splitlines()
    source.write_text("".join(
        (f"nobody:x:65534:65534::/nonexistent:/bin/sh" if line.startswith("nobody:") else line) + "\n"
        for line in accounts
    ), encoding="ascii")
    run("mount", "--bind", str(source), str(original))
    try:
        yield
    finally:
        run("umount", str(original))


def windows_fixture():
    return {
        "schema_version": 1, "station_id": STATION, "endpoint_id": WINDOWS,
        "window_start_utc": (NOW - timedelta(minutes=10)).isoformat(),
        "window_end_utc": (NOW + timedelta(minutes=1)).isoformat(),
        "coverage_status": "readable", "channels": [{"status": "readable"}],
        "events": [{
            "timestamp_utc": NOW.isoformat(), "signal": "antivirus_detection", "event_id": 1116,
            "record_id": 5, "channel": "Microsoft-Windows-Windows Defender/Operational",
            "provider": "Microsoft-Windows-Windows Defender",
        }],
    }


def ssh_lab(report):
    links = json.loads(run("ip", "-json", "link", "show"))
    if os.geteuid() != 0 or {link["ifname"] for link in links} != {"lo"}:
        raise RuntimeError("Use unshare --mount --propagation private --net for the SSH lab.")
    run("ip", "link", "set", "lo", "up")
    with tempfile.TemporaryDirectory(prefix="defender-endpoints-", dir="/run") as name:
        directory = Path(name)
        directory.chmod(0o755)
        state, host, identity = (directory / part for part in ("state", "host", "sender"))
        state.mkdir(mode=0o700)
        os.chown(state, 65534, 65534)
        store = (*PYTHON, str(LINUX / "defender-store.py"), "--db", str(state / "events.sqlite3"))
        receiver = ("setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups", *store)
        run(*receiver, "init", "--station", STATION, "--sensor", SENSOR)
        windows_identity = directory / "windows-sender"
        for key in (host, identity, windows_identity):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
        key = run(*receiver, "ssh-key", "--expect-endpoint", MAC, "--expect-collector", "macos_native",
                  data=identity.with_suffix(".pub").read_bytes())
        windows_key = run(*receiver, "ssh-key", "--expect-endpoint", WINDOWS, "--expect-collector", "windows",
                          data=windows_identity.with_suffix(".pub").read_bytes())
        authorized, hosts, config = (directory / part for part in ("authorized", "hosts", "sshd_config"))
        authorized.write_text(json.loads(key)["authorized_keys"] + "\n"
                              + json.loads(windows_key)["authorized_keys"] + "\n", encoding="ascii")
        authorized.chmod(0o644)
        port = 22023
        hosts.write_text(f"[127.0.0.1]:{port} " + host.with_suffix(".pub").read_text(encoding="ascii"), encoding="ascii")
        config.write_text(
            f"Port {port}\nListenAddress 127.0.0.1\nHostKey {host}\nPidFile {directory}/sshd.pid\n"
            f"AuthorizedKeysFile {authorized}\nUsePAM yes\nAllowUsers nobody\nPermitRootLogin no\n"
            "AuthenticationMethods publickey\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            "DisableForwarding yes\nPermitTTY no\n", encoding="ascii",
        )
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
        run("/usr/sbin/sshd", "-t", "-f", str(config))
        with scoped_login_shell(directory), (directory / "server.log").open("w+") as log:
            process = subprocess.Popen(("/usr/sbin/sshd", "-D", "-e", "-f", str(config)), stderr=log)
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    log.seek(0)
                    raise RuntimeError(log.read())
                ssh = ("ssh", "-F", "/dev/null", "-T", "-p", str(port), "-i", str(identity),
                       "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                       "-o", f"UserKnownHostsFile={hosts}", "nobody@127.0.0.1")
                assert json.loads(run(*ssh, data=encode(report)))["inserted"] == 3
                assert json.loads(run(*ssh, "id", data=encode(report)))["duplicates"] == 3
                assert b"identidad" in run(*ssh, data=encode(dict(report, endpoint_id=IPHONE)), success=False)
                spool = directory / "spool"
                spool.mkdir(mode=0o700)
                client = mac.ssh_command(SimpleNamespace(receiver="127.0.0.1", receiver_user="nobody",
                                         port=port, identity=identity, known_hosts=hosts))
                assert mac.spool_report(spool, report, lambda file: mac.send_report(client, file)) == {
                    "sent": 1, "waiting": 0,
                }
                windows_ssh = ("ssh", "-F", "/dev/null", "-T", "-p", str(port), "-i", str(windows_identity),
                               "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                               "-o", f"UserKnownHostsFile={hosts}", "nobody@127.0.0.1")
                windows_report = windows_fixture()
                ack = json.loads(run(*windows_ssh, data=encode(windows_report)))
                assert (ack["source"], ack["endpoint"], ack["inserted"]) == ("windows", WINDOWS, 1)
                assert json.loads(run(*windows_ssh, data=encode(windows_report)))["duplicates"] == 1
                assert b"identidad" in run(*windows_ssh, data=encode(dict(windows_report, endpoint_id=MAC)),
                                           success=False)
            finally:
                process.terminate()
                process.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", action="store_true")
    args = parser.parse_args()
    reports = (mac_report(), *managed_reports())
    sqlite_lab(reports)
    mac_delivery_lab(reports[0])
    print("OK: macOS, Apple MDM, Android Enterprise, limites, minimizacion, SQLite, identidades y reenvios.")
    if args.ssh:
        ssh_lab(reports[0])
        print("OK: OpenSSH real con host fijado, claves limitadas por equipo y ordenes forzadas de endpoint y Windows.")
