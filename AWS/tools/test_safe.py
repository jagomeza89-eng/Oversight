"""Run offline tests in temporary storage. Never call firewall/containment executors."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    commands = [[sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"]]
    if os.name == "posix":
        commands += [[sys.executable, "-B", "tests/lab-" + name + ".py"]
                     for name in ("database", "endpoints", "respond", "notify", "console", "package", "bedrock-e2e")]
    results = []
    for command in commands:
        start = time.monotonic()
        try:
            completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            completed = subprocess.CompletedProcess(command, 124, "", "Test group exceeded 240 seconds.")
        result = {"command": command[2:], "returncode": completed.returncode,
                  "duration_seconds": round(time.monotonic() - start, 2),
                  "stdout": completed.stdout, "stderr": completed.stderr}
        results.append(result)
        print(json.dumps(result), flush=True)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({"synthetic": True, "real_containment_executed": False,
                                         "results": results}, indent=2), encoding="utf-8")
    return int(any(item["returncode"] for item in results))


if __name__ == "__main__":
    sys.exit(main())
