"""Fail release checks on obsolete provider text, private artifacts and common secret signatures."""
import json
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_SEED_SHA256 = "1dba4e2018b4c9873e63b2a10ed72bc86186d6b97b90ac55a925e539eca392d3"
OBSOLETE = [value.encode() for value in ("run" + "pod", "v" + "llm")]
SECRET_PATTERNS = [
    re.compile(rb"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(rb"github_pat_[A-Za-z0-9_]{60,}"),
]


def check(root=ROOT):
    findings = []
    count = 0
    catalog_exception = False
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if "__pycache__" in relative.parts or path.suffix == ".pyc":
            continue
        if any(part in {".git", ".aws", ".env", ".venv"} for part in relative.parts):
            findings.append({"path": relative.as_posix(), "reason": "private artifact"})
            continue
        if path.is_symlink():
            findings.append({"path": relative.as_posix(), "reason": "symlink"})
            continue
        if not path.is_file():
            continue
        count += 1
        raw = path.read_bytes()
        known_catalog = (relative.as_posix() == "biblioteca/cves.sqlite3"
                         and hashlib.sha256(raw).hexdigest() == PUBLIC_SEED_SHA256)
        # The unchanged public seed contains seven NVD records about the former
        # inference library. They are knowledge, not deployment configuration.
        catalog_exception |= known_catalog
        forbidden = OBSOLETE[:1] if known_catalog else OBSOLETE
        if any(value in raw.lower() or value in relative.as_posix().lower().encode() for value in forbidden):
            findings.append({"path": relative.as_posix(), "reason": "obsolete provider reference"})
        if any(pattern.search(raw) for pattern in SECRET_PATTERNS):
            findings.append({"path": relative.as_posix(), "reason": "possible secret"})
    return {"files_checked": count, "findings": findings,
            "unchanged_public_catalog_exception": catalog_exception,
            "public_catalog_legacy_library_records": 7 if catalog_exception else 0}


if __name__ == "__main__":
    result = check()
    print(json.dumps(result, indent=2))
    sys.exit(bool(result["findings"]))
