"""Offline Bedrock contract, minimization and safety regression tests."""
import argparse
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

import boto3
from botocore.stub import Stubber, ANY

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "cloud"), str(ROOT / "linux")]
import defender_analysis as analysis


def options(**changes):
    return argparse.Namespace(**({"source": "stored", "region": "us-east-1", "model": "synthetic-model",
        "timeout": 10, "knowledge_db": None, "research_query": None,
        "guardrail_id": None, "guardrail_version": None} | changes))


def verdict(**changes):
    return {"risk": "medium", "classification": "reconnaissance", "summary": "Synthetic evidence needs review.",
            "actions": ["correlate_alerts"]} | changes


def envelope(result=None, **changes):
    return {"output": {"message": {"role": "assistant", "content": [{"text": json.dumps(result or verdict())}]}},
            "stopReason": "end_turn", "usage": {"inputTokens": 80, "outputTokens": 30, "totalTokens": 110},
            "metrics": {"latencyMs": 20}} | changes


def client():
    # Deliberately non-secret SDK test values; Stubber prevents HTTP requests.
    return boto3.client("bedrock-runtime", region_name="us-east-1",
                        aws_access_key_id="synthetic", aws_secret_access_key="synthetic")


class ContractTests(unittest.TestCase):
    def test_valid_response(self):
        self.assertEqual(analysis.validated_output(envelope()), verdict())

    def test_reject_nonterminal_responses(self):
        for reason in ("tool_use", "max_tokens", "guardrail_intervened", "content_filtered", "stop_sequence"):
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                analysis.validated_output(envelope(stopReason=reason))

    def test_tool_block_rejected(self):
        response = envelope()
        response["output"]["message"]["content"].append({"toolUse": {"name": "execute"}})
        with self.assertRaises(ValueError):
            analysis.validated_output(response)

    def test_schema_rejects_unsafe_or_invalid_content(self):
        for value in (verdict(risk="safe"), verdict(classification="exploit"), verdict(summary=""),
                      verdict(summary="x" * 601), verdict(actions=["run_shell"]),
                      verdict(actions=["correlate_alerts"] * 5), verdict(command="nft flush ruleset"),
                      verdict(actions="correlate_alerts"), verdict(risk=True)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                analysis.validated_output(envelope(value))

    def test_duplicate_json_rejected(self):
        response = envelope()
        response["output"]["message"]["content"][0]["text"] = '{"risk":"low","risk":"critical"}'
        with self.assertRaises(ValueError):
            analysis.validated_output(response)

    def test_output_limit(self):
        response = envelope()
        response["output"]["message"]["content"][0]["text"] = "x" * (analysis.LIMIT + 1)
        with self.assertRaises(ValueError):
            analysis.validated_output(response)

    def test_minimization(self):
        incident = json.loads((ROOT / "examples/synthetic-incident.json").read_bytes())
        incident["events"][0]["details"].update(payload="PRIVATE_MARKER", username="PRIVATE_MARKER")
        clean = analysis.evidence("stored", io.BytesIO(json.dumps(incident).encode()))
        serialized = json.dumps(clean)
        self.assertNotIn("192.0.2", serialized)
        self.assertNotIn("PRIVATE_MARKER", serialized)
        self.assertEqual(clean["signals"][0]["destination_port"], 443)

    def test_arp_windows_and_suricata_minimization(self):
        fixtures = {
            "arp": {"event_type": "arp_identity_conflict", "reason": "unexpected_sender_mac", "claimed_ip": "192.0.2.1"},
            "windows": {"schema_version": 1, "events": [{"event_id": 4625, "signal": "logon_failed"}]},
            "suricata": {"event_type": "alert", "alert": {"signature_id": 1999101, "severity": 2},
                         "proto": "TCP", "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "dest_port": 443},
        }
        for source, fixture in fixtures.items():
            fixture["payload"] = "PRIVATE_MARKER"
            with self.subTest(source=source):
                result = json.dumps(analysis.evidence(source, io.BytesIO(json.dumps(fixture).encode())))
                self.assertNotIn("PRIVATE_MARKER", result)
                self.assertNotIn("192.0.2", result)

    def test_input_and_event_limits(self):
        with self.assertRaises(ValueError):
            analysis.evidence("stored", io.BytesIO(b"x" * (analysis.LIMIT + 1)))
        event = {"kind": "logon_failed"}
        for events in ([], [event] * 51, [{"kind": "execute_shell"}]):
            with self.subTest(events=len(events)), self.assertRaises(ValueError):
                analysis.evidence("stored", io.BytesIO(json.dumps({"events": events}).encode()))
        self.assertEqual(len(analysis.evidence("stored", io.BytesIO(json.dumps({"events": [event]*50}).encode()))["signals"]), 50)

    def test_invalid_settings(self):
        for changes in ({"timeout": 1}, {"timeout": 121}, {"timeout": True}, {"region": ""},
                        {"model": ""}, {"guardrail_id": "abc"},
                        {"guardrail_id": "abc", "guardrail_version": "DRAFT"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                analysis.aws_config(options(**changes))

    def test_sdk_contract_and_default_credential_chain(self):
        sdk = client()
        session = Mock()
        session.client.return_value = sdk
        args = options(guardrail_id="abc123", guardrail_version="1")
        expected = {"modelId": args.model, "system": ANY, "messages": ANY,
                    "inferenceConfig": {"maxTokens": 512, "temperature": 0},
                    "guardrailConfig": {"guardrailIdentifier": "abc123", "guardrailVersion": "1", "trace": "disabled"}}
        with Stubber(sdk) as stub, patch("boto3.Session", return_value=session) as factory:
            stub.add_response("converse", envelope(), expected)
            self.assertEqual(analysis.request_analysis(args, {"signals": []}), verdict())
            stub.assert_no_pending_responses()
            factory.assert_called_once_with(region_name="us-east-1")
            config = session.client.call_args.kwargs["config"]
            self.assertEqual(config.retries["total_max_attempts"], 1)
            self.assertEqual(config.signature_version, "v4")
            self.assertTrue(config.ignore_configured_endpoint_urls)

    def test_sdk_errors_are_not_treated_as_analysis(self):
        for code in ("AccessDeniedException", "ThrottlingException", "ModelTimeoutException"):
            sdk = client()
            with self.subTest(code=code), Stubber(sdk) as stub, patch("boto3.Session") as factory:
                factory.return_value.client.return_value = sdk
                stub.add_client_error("converse", service_error_code=code, service_message="PRIVATE_MARKER")
                with self.assertRaises(Exception):
                    analysis.request_analysis(options(), {"signals": []})
                stub.assert_no_pending_responses()

    def test_rag_citation_gate_including_no_context(self):
        raw = (ROOT / "examples/synthetic-incident.json").read_bytes()
        reference = {"source": "nvd", "record": "CVE-2024-12345", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-12345",
                     "updated": "2024-01-01", "description": "Synthetic public source.", "attributes": {}}
        with patch.object(analysis, "request_analysis", return_value=verdict(summary="CVE-2024-12345 requires confirmation.")):
            with self.assertRaises(ValueError):
                analysis.analyze(options(), io.BytesIO(raw))
            with patch.object(analysis, "retrieve_context", return_value=[reference]):
                report = analysis.analyze(options(knowledge_db=Path("unused"), research_query="test"), io.BytesIO(raw))
                self.assertEqual(report["references"][0]["record"], "CVE-2024-12345")
            with patch.object(analysis, "retrieve_context", return_value=[reference | {"record": "CVE-2024-99999"}]):
                with self.assertRaises(ValueError):
                    analysis.analyze(options(knowledge_db=Path("unused"), research_query="test"), io.BytesIO(raw))

    @unittest.skipUnless(os.name == "posix", "Private SQLite ownership is verified on Linux.")
    def test_seed_rag_read_only(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "knowledge.sqlite3"
            path.write_bytes((ROOT / "biblioteca/cves.sqlite3").read_bytes())
            path.chmod(0o600)
            before = hashlib.sha256(path.read_bytes()).hexdigest()
            rows = analysis.retrieve_context(path, "vulnerability")
            self.assertGreater(len(rows), 0)
            self.assertLessEqual(len(rows), 6)
            self.assertTrue(all(row["url"].startswith("https://") for row in rows))
            self.assertEqual(before, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_cli_rejects_missing_settings_without_secret_output(self):
        env = {key: value for key, value in os.environ.items() if not key.startswith(("AWS_", "DEFENDER_"))}
        result = subprocess.run([sys.executable, "-B", str(ROOT / "cloud/defender_analysis.py"), "--source", "stored"],
                                input=b"PRIVATE_MARKER", capture_output=True, timeout=10, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"PRIVATE_MARKER", result.stderr)

    def test_hard_deadline_covers_credential_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            slow = path / "slow.py"
            slow.write_text("import time; time.sleep(10)\n")
            config = path / "config"
            config.write_text('[default]\ncredential_process = "' + sys.executable + '" "' + str(slow) + '"\n')
            env = {key: value for key, value in os.environ.items() if not key.startswith(("AWS_", "DEFENDER_"))}
            env.update(AWS_CONFIG_FILE=str(config), AWS_SHARED_CREDENTIALS_FILE=str(path / "empty"), AWS_EC2_METADATA_DISABLED="true")
            started = time.monotonic()
            result = subprocess.run([sys.executable, "-B", str(ROOT / "cloud/defender_analysis.py"), "--source", "stored",
                                     "--region", "us-east-1", "--model", "synthetic", "--timeout", "2"],
                                    input=(ROOT / "examples/synthetic-incident.json").read_bytes(),
                                    capture_output=True, timeout=7, env=env)
            self.assertLess(time.monotonic() - started, 7)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"deadline", result.stderr)


class ResponderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("responder", ROOT / "linux/defender-respond.py")
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def test_default_is_review_only_and_command_uses_bedrock(self):
        module = self.module
        config = module.analysis_config({"region": "us-east-1", "model": "synthetic"})
        self.assertEqual(config["contain_on_risk"], [])
        with patch.object(module.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps({"analysis": verdict()}), "")) as run:
            report, error = module.triage(config, [(1, "logon_failed", {})])
            self.assertIsNone(error)
            self.assertEqual(report, verdict())
            self.assertIn("--region", run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["timeout"], 70)

    def test_unavailable_analysis_has_no_verdict(self):
        module = self.module
        config = module.analysis_config({"region": "us-east-1", "model": "synthetic"})
        with patch.object(module.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "unavailable")):
            self.assertEqual(module.triage(config, []), (None, "unavailable"))

    def test_unknown_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            self.module.analysis_config({"region": "us-east-1", "model": "synthetic", "unapproved_transport": "anything"})


if __name__ == "__main__":
    unittest.main()
