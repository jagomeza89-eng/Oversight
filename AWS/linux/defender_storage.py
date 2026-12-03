
"""Local SQLite file ownership, transactions and verified backup."""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile

SCHEMA_VERSION = 1


def utc_date(value):
    if not isinstance(value, str) or len(value) > 48:
        raise ValueError("Fecha invalida.")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("La fecha necesita una zona horaria explicita.")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def safe_parent(path):
    path = Path(path).absolute()
    info = path.parent.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("El directorio de datos debe pertenecer al usuario del proceso y estar protegido.")
    return path


def protected_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("La base de datos debe ser un archivo privado del usuario del proceso.")


@contextmanager
def transaction(connection):
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
    except BaseException:
        connection.rollback()
        raise
    else:
        connection.commit()


@contextmanager
def database(path, application_id, schema=None, initialize=None, readonly=False):
    path = safe_parent(path)
    if schema is not None:
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
    protected_file(path)
    mode = "ro" if readonly else "rw"
    with closing(sqlite3.connect(path.as_uri() + f"?mode={mode}", uri=True, timeout=15, isolation_level=None)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        if not readonly:
            connection.execute("PRAGMA synchronous=FULL")
        if schema is not None:
            before = (
                connection.execute("PRAGMA user_version").fetchone()[0],
                connection.execute("PRAGMA application_id").fetchone()[0],
            )
            if before not in {(0, 0), (SCHEMA_VERSION, application_id)}:
                raise ValueError("El destino pertenece a otra version o aplicacion.")
            if before == (0, 0) and connection.execute("SELECT name FROM sqlite_schema LIMIT 1").fetchone():
                raise ValueError("El destino es una base de datos ajena.")
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise ValueError("Se requiere almacenamiento local con SQLite WAL.")
            with transaction(connection):
                version = connection.execute("PRAGMA user_version").fetchone()[0]
                identity = connection.execute("PRAGMA application_id").fetchone()[0]
                if (version, identity) == (0, 0):
                    if connection.execute("SELECT name FROM sqlite_schema LIMIT 1").fetchone():
                        raise ValueError("El destino es una base de datos ajena.")
                    for statement in schema:
                        connection.execute(statement)
                    if initialize is not None:
                        initialize(connection)
                    connection.execute(f"PRAGMA application_id={application_id}")
                    connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        identity = connection.execute("PRAGMA application_id").fetchone()[0]
        if (version, identity) != (SCHEMA_VERSION, application_id):
            raise ValueError("Tipo o version de base de datos incompatible.")
        yield connection


def backup(source, output):
    output = safe_parent(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError("La ruta de respaldo ya existe.")
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".backup-", delete=False) as temporary:
        stage = Path(temporary.name)
    try:
        with closing(sqlite3.connect(stage)) as destination:
            source.backup(destination)
            destination.execute("PRAGMA journal_mode=DELETE")
            if destination.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("El respaldo no paso la verificacion de integridad.")
            if destination.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("El respaldo contiene referencias invalidas.")
        with stage.open("rb") as file:
            os.fsync(file.fileno())
        os.link(stage, output)
        descriptor = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        stage.unlink(missing_ok=True)


def rows(cursor):
    return [dict(row) for row in cursor]
