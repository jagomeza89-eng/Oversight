
"""Exercise Defender's reproducible packaging, signing and verification."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PY = ["python3", "-B"]
PACKAGE = str(ROOT / "tools/defender-package.py")
VERSION = "1.0.0"


def run(args, stdin=None, expect=0):
    result = subprocess.run(args, input=stdin, capture_output=True, timeout=300)
    if result.returncode != expect:
        raise AssertionError(f"{args}\nrc={result.returncode} esperado={expect}\n{result.stdout}\n{result.stderr}")
    return result


def lab():
    with tempfile.TemporaryDirectory(prefix="defender-package-lab-") as name:
        directory = Path(name)
        key = directory / "firma"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
        signers = directory / "allowed_signers"
        signers.write_text(
            'distribuidor namespaces="defender-release" ' + key.with_suffix(".pub").read_text(encoding="ascii"),
            encoding="ascii",
        )
        first, second = directory / "salida1", directory / "salida2"
        for out in (first, second):
            out.mkdir()
        packer = PY + [PACKAGE, "pack", "--version", VERSION, "--date", "2026-11-15",
                       "--sign-key", str(key)]
        built = json.loads(run(packer + ["--output", str(first)]).stdout)
        assert built["files"] > 30 and built["signature"] == f"defender-{VERSION}.sha256.sig"
        again = json.loads(run(packer + ["--output", str(second)]).stdout)
        assert built["sha256"] == again["sha256"], "El paquete debe ser reproducible byte a byte."
        run(packer + ["--output", str(first)], expect=1)

        tarball = first / f"defender-{VERSION}.tar.gz"
        checker = PY + [PACKAGE, "verify", "--package", str(tarball), "--signers", str(signers)]
        verified = json.loads(run(checker + ["--signer", "distribuidor"]).stdout)
        assert verified["sha256"] == built["sha256"] and verified["members"] > 30

        assert b"firmante" in run(checker + ["--signer", "impostor"], expect=1).stderr

        tampered = directory / "alterado" / tarball.name
        tampered.parent.mkdir()
        data = bytearray(tarball.read_bytes())
        data[len(data) // 2] ^= 0xFF
        tampered.write_bytes(data)
        corrupted = run(PY + [PACKAGE, "verify", "--package", str(tampered),
                              "--digest", str(first / f"defender-{VERSION}.sha256"),
                              "--signature", str(first / f"defender-{VERSION}.sha256.sig"),
                              "--signers", str(signers), "--signer", "distribuidor"], expect=1)
        assert b"no coincide" in corrupted.stderr


if __name__ == "__main__":
    if os.name != "posix":
        raise RuntimeError("Ejecutar esta prueba en el Ubuntu de laboratorio.")
    lab()
    print("OK: paquete reproducible, firma verificada, rechazo de firmante ajeno y de contenido alterado.")
