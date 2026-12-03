"""Test-only adapter harness. No network requests; never install as a production analyzer."""
import argparse
import json
from pathlib import Path
import sys
from unittest.mock import patch, Mock

import boto3
from botocore.stub import Stubber, ANY

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cloud"))
import defender_analysis as analysis

parser = argparse.ArgumentParser()
parser.add_argument("--source", required=True)
parser.add_argument("--region", required=True)
parser.add_argument("--model", required=True)
parser.add_argument("--timeout", type=int, required=True)
parser.add_argument("--knowledge-db", type=Path)
parser.add_argument("--research-query")
args = parser.parse_args()
args.guardrail_id = args.guardrail_version = None
sdk = boto3.client("bedrock-runtime", region_name=args.region,
                   aws_access_key_id="synthetic", aws_secret_access_key="synthetic")
session = Mock()
session.client.return_value = sdk
response = {
    "output": {"message": {"role": "assistant", "content": [{"text": json.dumps({
        "risk": "critical", "classification": "reconnaissance", "summary": "Synthetic review only.",
        "actions": ["correlate_alerts"]})}]}},
    "stopReason": "end_turn", "usage": {"inputTokens": 30, "outputTokens": 25, "totalTokens": 55},
    "metrics": {"latencyMs": 10},
}


def verify_minimization(params, **kwargs):
    text = json.dumps(params["messages"])
    assert "192.0.2" not in text and "PRIVATE_MARKER" not in text


sdk.meta.events.register("before-parameter-build.bedrock-runtime.Converse", verify_minimization)
try:
    with Stubber(sdk) as stub, patch("boto3.Session", return_value=session):
        if args.model == "synthetic-denied":
            stub.add_client_error("converse", service_error_code="AccessDeniedException")
        else:
            stub.add_response("converse", response, {"modelId": args.model, "system": ANY, "messages": ANY,
                                                     "inferenceConfig": {"maxTokens": 512, "temperature": 0}})
        print(json.dumps(analysis.analyze(args, sys.stdin.buffer)))
        stub.assert_no_pending_responses()
except Exception:
    print("Synthetic provider unavailable", file=sys.stderr)
    sys.exit(1)
