
"""Build and verify Defender's signed, reproducible distribution package."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

SSH_KEYGEN = "ssh-keygen"
NAMESPACE = "defender-release"
CONTENT = ("README.md", "OPERACION.md", "CONECTIVIDAD.md", "DATOS_Y_RAG.md", "ENDPOINTS.md", "RESILIENCIA.md",
           "linux", "cloud", "macos", "windows", "tests", "tools", "biblioteca",
           "infra", "docs", "examples", ".github", ".gitignore",
           "requirements.in", "requirements.lock", "requirements-dev.in", "requirements-dev.lock")
EXCLUDED_DIRS = {"__pycache__", ".git"}


def version_value(value):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("La version usa el formato MAYOR.MENOR.PARCHE.")
    return value


def signer_value(value):
    if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", value):
        raise ValueError("Identidad de firmante invalida.")
    return value


def selected_files(source):
    files = []
    for name in CONTENT:
        path = source / name
        if not path.exists():
            raise ValueError(f"Falta {name} en la distribucion de origen.")
        if path.is_file():
            files.append(path)
            continue
        for item in sorted(path.rglob("*")):
            relative = item.relative_to(source)
            if any(part in EXCLUDED_DIRS or (part.startswith(".") and part != ".github") for part in relative.parts):
                continue
            if item.is_symlink():
                raise ValueError(f"La distribucion no admite enlaces simbolicos: {relative}")
            if item.is_file():
                if item.suffix == ".pyc":
                    continue
                files.append(item)
    return files


def deterministic_tarball(source, version, stamp):
    prefix = f"defender-{version}"
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for path in selected_files(source):
                relative = path.relative_to(source).as_posix()
                info = tarfile.TarInfo(f"{prefix}/{relative}")
                data = path.read_bytes()
                info.size = len(data)
                info.mtime = stamp
                info.mode = 0o755 if path.suffix in {".sh"} else 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def write_new(path, data):
    if path.exists():
        raise FileExistsError(f"Ya existe {path}. Conservar cada version publicada sin sobrescribir.")
    path.write_bytes(data)


def pack(args):
    version = version_value(args.version)
    source = args.source.resolve(strict=True)
    output = args.output.resolve(strict=True)
    stamp = int(datetime.strptime(args.date, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())
    tarball = deterministic_tarball(source, version, stamp)
    name = f"defender-{version}.tar.gz"
    digest = hashlib.sha256(tarball).hexdigest()
    write_new(output / name, tarball)
    digest_path = output / f"defender-{version}.sha256"
    write_new(digest_path, f"{digest}  {name}\n".encode("ascii"))
    result = {"package": name, "sha256": digest, "files": len(selected_files(source))}
    if args.sign_key is not None:
        subprocess.run(
            [SSH_KEYGEN, "-Y", "sign", "-f", str(args.sign_key), "-n", NAMESPACE, str(digest_path)],
            check=True, capture_output=True, timeout=30,
        )
        result["signature"] = f"{digest_path.name}.sig"
    return result


def safe_members(tarball, version):
    prefix = f"defender-{version}/"
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            name = member.name
            if not name.startswith(prefix) or ".." in Path(name).parts or Path(name).is_absolute():
                raise ValueError(f"El paquete contiene una ruta fuera de su directorio: {name}")
            if not (member.isfile() or member.isdir()):
                raise ValueError(f"El paquete contiene una entrada que no es archivo regular: {name}")
    return len(members)


def verify(args):
    package = args.package.resolve(strict=True)
    version = version_value(package.name.removeprefix("defender-").removesuffix(".tar.gz"))
    digest_path = args.digest if args.digest else package.with_name(f"defender-{version}.sha256")
    signature = args.signature if args.signature else digest_path.with_name(digest_path.name + ".sig")
    digest_data = digest_path.read_bytes()
    if len(digest_data) > 4096:
        raise ValueError("El archivo de huella supera el formato esperado.")
    verified = subprocess.run(
        [SSH_KEYGEN, "-Y", "verify", "-f", str(args.signers), "-I", signer_value(args.signer),
         "-n", NAMESPACE, "-s", str(signature)],
        input=digest_data, capture_output=True, timeout=30,
    )
    if verified.returncode:
        raise ValueError("La firma del paquete no corresponde al firmante autorizado: "
                         + verified.stderr.decode(errors="replace").strip())
    match = re.fullmatch(r"([0-9a-f]{64})  (\S+)\n?", digest_data.decode("ascii"))
    if match is None or match[2] != package.name:
        raise ValueError("La huella firmada no corresponde a este paquete.")
    tarball = package.read_bytes()
    if hashlib.sha256(tarball).hexdigest() != match[1]:
        raise ValueError("El contenido del paquete no coincide con la huella firmada.")
    return {"package": package.name, "version": version, "sha256": match[1],
            "members": safe_members(tarball, version), "signer": args.signer}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    build = actions.add_parser("pack")
    build.add_argument("--version", required=True)
    build.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--date", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    build.add_argument("--sign-key", type=Path)
    check = actions.add_parser("verify")
    check.add_argument("--package", type=Path, required=True)
    check.add_argument("--digest", type=Path)
    check.add_argument("--signature", type=Path)
    check.add_argument("--signers", type=Path, required=True)
    check.add_argument("--signer", required=True)
    args = parser.parse_args()
    try:
        result = pack(args) if args.action == "pack" else verify(args)
        print(json.dumps(result, ensure_ascii=True))
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        detail = error.stderr.decode(errors="replace").strip() if isinstance(
            error, subprocess.CalledProcessError) and error.stderr else str(error)
        print(f"Defender paquete: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
