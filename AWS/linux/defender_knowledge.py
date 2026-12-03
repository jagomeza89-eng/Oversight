
"""Retrieve official vulnerability evidence in a local SQLite full-text index."""
import argparse
from datetime import date, datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener

from defender_storage import backup, compact, database, rows, transaction, utc_date, utc_now

APP_ID = 0x44464B42
DEFAULT_DB = Path("/var/lib/defender-knowledge/vulnerabilities.sqlite3")
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
KEV_REFERENCE = "https://github.com/cisagov/kev-data"
NVD_FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_LIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
UBUNTU_NOTICES = "https://ubuntu.com/security/notices.json?limit=20"
ATTACK_ICS = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
TEXT_LIMIT = 24000
SCHEMA = (
    """CREATE TABLE evidence (id INTEGER PRIMARY KEY, source TEXT NOT NULL, record TEXT NOT NULL,
       updated TEXT NOT NULL, title TEXT NOT NULL, description TEXT NOT NULL, vendor TEXT NOT NULL,
       product TEXT NOT NULL, official_url TEXT NOT NULL, attributes TEXT NOT NULL, digest TEXT NOT NULL,
       UNIQUE(source,record)) STRICT""",
    "CREATE INDEX evidence_record ON evidence(record)",
    """CREATE TABLE evidence_cves (evidence INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
       cve TEXT NOT NULL, PRIMARY KEY(evidence,cve)) STRICT""",
    "CREATE INDEX evidence_cves_lookup ON evidence_cves(cve)",
    "CREATE VIRTUAL TABLE searchable USING fts5(record, title, description, vendor, product, tokenize='unicode61')",
    """CREATE TABLE revisions(feed TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, upstream TEXT NOT NULL,
       ingested TEXT NOT NULL, entries INTEGER NOT NULL, url TEXT NOT NULL) STRICT""",
)


class OfficialRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        destination = urlsplit(url)
        if destination.scheme != "https" or destination.hostname != urlsplit(request.full_url).hostname:
            raise ValueError("La fuente intento redirigir a otro origen.")
        return super().redirect_request(request, fp, code, message, headers, url)


def fetch(url, maximum):
    request = Request(url, headers={"User-Agent": "Defender/1.0 (public vulnerability catalog)"})
    with build_opener(OfficialRedirects()).open(request, timeout=20) as response:
        size = response.headers.get("Content-Length")
        if size is not None and int(size) > maximum:
            raise ValueError("La descarga excede el limite local.")
        body = response.read(maximum + 1)
    if not body or len(body) > maximum:
        raise ValueError("La respuesta esta vacia o fuera de limite.")
    return body


def clean_text(value, maximum=TEXT_LIMIT):
    if not isinstance(value, str):
        raise ValueError("Un texto de vulnerabilidad tiene un formato invalido.")
    return " ".join(value.split())[:maximum]


def cve(value):
    value = value.upper()
    if len(value) > 32 or not CVE_PATTERN.fullmatch(value):
        raise ValueError("Identificador CVE invalido.")
    return value


def kev_records(payload):
    if payload.get("count") != len(payload["vulnerabilities"]) or not payload["vulnerabilities"]:
        raise ValueError("El recuento del catalogo CISA no coincide.")
    entries = []
    for item in payload["vulnerabilities"]:
        identifier = cve(item["cveID"])
        entries.append((
            "CISA-KEV", identifier, date.fromisoformat(item["dateAdded"]).isoformat(),
            clean_text(item["vulnerabilityName"], 500), clean_text(item["shortDescription"]),
            clean_text(item["vendorProject"], 250), clean_text(item["product"], 400), KEV_REFERENCE,
            {
                "known_exploited": True,
                "known_ransomware_use": clean_text(item["knownRansomwareCampaignUse"], 24),
                "cisa_required_action": clean_text(item["requiredAction"], 1000),
            },
        ))
    return entries


def descriptions(values):
    english = next((value["value"] for value in values if value["lang"] == "en"), None)
    return clean_text(english or (values[0]["value"] if values else ""))


def cvss(metrics):
    for metric in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(metric, [])
        if not items:
            continue
        chosen = next((item for item in items if item.get("source") == "nvd@nist.gov"),
                      next((item for item in items if item.get("type") == "Primary"), items[0]))
        score = chosen["cvssData"]["baseScore"]
        if type(score) not in {float, int} or not 0 <= score <= 10:
            raise ValueError("Puntuacion CVSS invalida.")
        return {
            "cvss": score, "cvss_version": clean_text(chosen["cvssData"]["version"], 12),
            "cvss_source": clean_text(chosen["source"], 160),
        }
    return {}


def nvd_records(payload):
    records = payload["vulnerabilities"]
    if not isinstance(records, list) or payload.get("version") != "2.0" or payload.get("totalResults") != len(records):
        raise ValueError("La respuesta NVD no contiene un conjunto completo en formato 2.0.")
    entries = []
    for entry in records:
        item = entry["cve"]
        identifier = cve(item["id"])
        status = clean_text(item["vulnStatus"], 40)
        updated = source_time(item["lastModified"])
        entries.append((
            "NVD", identifier, updated, identifier, descriptions(item.get("descriptions", [])), "", "",
            f"https://nvd.nist.gov/vuln/detail/{identifier}",
            {"nvd_status": status} | cvss(item.get("metrics", {})),
        ))
    return entries


def source_time(source):
    stamp = datetime.fromisoformat(source)
    if stamp.tzinfo is None:
        return utc_date(stamp.isoformat() + "Z")
    return utc_date(source)


def ubuntu_records(payload):
    notices = payload["notices"]
    if not isinstance(notices, list) or not notices or len(notices) > 20:
        raise ValueError("El indice Canonical no devolvio una pagina valida.")
    entries = []
    for item in notices:
        name = item["id"]
        if item["is_hidden"] or not re.fullmatch(r"(?:USN|LSN)-[0-9]+-[0-9]+", name):
            continue
        linked = sorted(set(cve(identifier) for identifier in item["cves_ids"]))
        entries.append((
            "Ubuntu-USN", name, source_time(item["published"]), clean_text(item["title"], 500),
            clean_text(item["description"] or item["summary"]), "Canonical", "Ubuntu",
            f"https://ubuntu.com/security/notices/{name}", {"cves": linked},
        ))
    if not entries:
        raise ValueError("El indice Canonical no contiene avisos publicos.")
    return entries


def mitre_records(payload):
    if payload["type"] != "bundle":
        raise ValueError("MITRE ATT&CK no devolvio un bundle STIX.")
    entries = []
    for item in payload["objects"]:
        if item["type"] != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        code = next((reference["external_id"] for reference in item.get("external_references", [])
                     if reference.get("source_name") in {"mitre-ics-attack", "mitre-attack"}
                     and re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", reference.get("external_id", ""))), None)
        if code is None:
            continue
        entries.append((
            "MITRE-ATT&CK-ICS", code, source_time(item["modified"]), clean_text(item["name"], 500),
            clean_text(item.get("description", "")), "MITRE", "ATT&CK ICS",
            f"https://attack.mitre.org/techniques/{code.replace('.', '/')}/",
            {"tactics": [clean_text(entry["phase_name"], 60) for entry in item.get("kill_chain_phases", [])]},
        ))
    if not entries:
        raise ValueError("El bundle MITRE no contiene tecnicas publicas.")
    return entries


def cve_list_record(connection, identifier):
    _, year, number = identifier.split("-")
    url = f"{CVE_LIST}/{year}/{int(number)//1000}xxx/{identifier}.json"
    raw = fetch(url, 6 * 1024 * 1024)
    record = json.loads(raw)
    metadata = record["cveMetadata"]
    if record["dataType"] != "CVE_RECORD" or cve(metadata["cveId"]) != identifier:
        raise ValueError("El programa CVE devolvio un registro distinto.")
    status = metadata["state"]
    if status not in {"PUBLISHED", "REJECTED"}:
        raise ValueError("El registro CVE aun no es publico.")
    cna = record["containers"]["cna"]
    published = source_time(metadata["dateUpdated"])
    details = descriptions(cna.get("descriptions", cna.get("rejectedReasons", [])))
    vendors = ", ".join(dict.fromkeys(item.get("vendor", "") for item in cna.get("affected", [])))
    products = ", ".join(dict.fromkeys(item.get("product", "") for item in cna.get("affected", [])))
    entry = (
        "CVE-List", identifier, published, clean_text(cna.get("title") or identifier, 500),
        details, clean_text(vendors, 300), clean_text(products, 400),
        f"https://www.cve.org/CVERecord?id={identifier}", {"cve_state": status},
    )
    return refreshed(connection, "CVE-List:" + identifier, hashlib.sha256(raw).hexdigest(), published, url, [entry])


def revision(connection, name):
    return connection.execute("SELECT * FROM revisions WHERE feed=?", (name,)).fetchone()


def refreshed(connection, name, fingerprint, upstream, url, entries, snapshot_source=None):
    identities = {(item[0], item[1]) for item in entries}
    if len(identities) != len(entries):
        raise ValueError("La fuente contiene identificadores duplicados.")
    with transaction(connection):
        previous = revision(connection, name)
        if previous and previous["fingerprint"] == fingerprint:
            return {"feed": name, "changed": False, "entries": previous["entries"]}
        if previous and previous["upstream"] > upstream:
            raise ValueError("La version recibida es anterior a la ya instalada.")
        for item in entries:
            metadata = compact(item[-1])
            checksum = hashlib.sha256(compact(item).encode()).hexdigest()
            record = connection.execute(
                """INSERT INTO evidence(source,record,updated,title,description,vendor,product,official_url,attributes,digest)
                   VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source,record) DO UPDATE SET updated=excluded.updated,
                   title=excluded.title, description=excluded.description, vendor=excluded.vendor,
                   product=excluded.product, official_url=excluded.official_url, attributes=excluded.attributes,
                   digest=excluded.digest WHERE evidence.digest != excluded.digest
                   AND (evidence.source!='NVD' OR excluded.updated>=evidence.updated) RETURNING id""",
                (*item[:-1], metadata, checksum),
            ).fetchone()
            if record:
                connection.execute("DELETE FROM searchable WHERE rowid=?", (record[0],))
                connection.execute(
                    "INSERT INTO searchable(rowid,record,title,description,vendor,product) VALUES(?,?,?,?,?,?)",
                    (record[0], item[1], *item[3:7]),
                )
                connection.execute("DELETE FROM evidence_cves WHERE evidence=?", (record[0],))
                linked = [item[1]] if CVE_PATTERN.fullmatch(item[1]) else item[-1].get("cves", [])
                connection.executemany("INSERT INTO evidence_cves VALUES(?,?)", ((record[0], key) for key in linked))
        if snapshot_source:
            current = connection.execute("SELECT id,source,record FROM evidence WHERE source=?", (snapshot_source,)).fetchall()
            for row in current:
                if (row["source"], row["record"]) not in identities:
                    connection.execute("DELETE FROM searchable WHERE rowid=?", (row["id"],))
                    connection.execute("DELETE FROM evidence WHERE id=?", (row["id"],))
        connection.execute(
            """INSERT INTO revisions VALUES(?,?,?,?,?,?) ON CONFLICT(feed) DO UPDATE SET
               fingerprint=excluded.fingerprint, upstream=excluded.upstream, ingested=excluded.ingested,
               entries=excluded.entries, url=excluded.url""",
            (name, fingerprint, upstream, utc_now(), len(entries), url),
        )
    return {"feed": name, "changed": True, "entries": len(entries)}


def nvd_revision(metadata):
    fields = dict(line.split(":", 1) for line in metadata.decode("ascii").splitlines() if ":" in line)
    stamp = utc_date(fields["lastModifiedDate"].strip())
    size = int(fields["size"])
    checksum = fields["sha256"].strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", checksum) or not 1 <= size <= 64 * 1024 * 1024:
        raise ValueError("El manifiesto NVD supera el presupuesto o carece de una huella valida.")
    return stamp, size, checksum


def refresh(connection, feed, identifier):
    if feed == "kev":
        raw = fetch(KEV_URL, 12 * 1024 * 1024)
        payload = json.loads(raw)
        return refreshed(connection, "CISA-KEV", hashlib.sha256(raw).hexdigest(),
                         utc_date(payload["dateReleased"]), KEV_URL, kev_records(payload), snapshot_source="CISA-KEV")
    if feed == "recent":
        upstream, size, checksum = nvd_revision(fetch(NVD_FEED + ".meta", 8192))
        previous = revision(connection, "NVD-Recent")
        if previous and previous["fingerprint"] == checksum:
            return {"feed": "NVD-Recent", "changed": False, "entries": previous["entries"]}
        raw = fetch(NVD_FEED + ".json.gz", 20 * 1024 * 1024)
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as archive:
            payload = archive.read(size + 1)
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != checksum:
            raise ValueError("La descarga NVD no coincide con su tamano y SHA-256 oficiales.")
        return refreshed(connection, "NVD-Recent", checksum, upstream, NVD_FEED + ".json.gz",
                         nvd_records(json.loads(payload)))
    if feed == "ubuntu":
        raw = fetch(UBUNTU_NOTICES, 24 * 1024 * 1024)
        entries = ubuntu_records(json.loads(raw))
        return refreshed(connection, "Ubuntu-USN", hashlib.sha256(raw).hexdigest(),
                         max(item[2] for item in entries), UBUNTU_NOTICES, entries)
    if feed == "mitre":
        raw = fetch(ATTACK_ICS, 24 * 1024 * 1024)
        entries = mitre_records(json.loads(raw))
        return refreshed(connection, "MITRE-ATT&CK-ICS", hashlib.sha256(raw).hexdigest(),
                         max(item[2] for item in entries), ATTACK_ICS, entries, snapshot_source="MITRE-ATT&CK-ICS")
    identifier = cve(identifier)
    if feed == "cve":
        return cve_list_record(connection, identifier)
    url = NVD_API + "?" + urlencode({"cveId": identifier})
    raw = fetch(url, 4 * 1024 * 1024)
    results = nvd_records(json.loads(raw))
    if len(results) != 1 or results[0][1] != identifier:
        raise ValueError("NVD no devolvio el CVE exacto solicitado.")
    return refreshed(connection, "NVD:" + identifier, hashlib.sha256(raw).hexdigest(), results[0][2], url, results)


def retrieve(path, query, limit=8):
    if not isinstance(query, str) or not 1 <= len(query) <= 400 or not 1 <= limit <= 25:
        raise ValueError("Consulta fuera del limite.")
    exact = [cve(item) for item in dict.fromkeys(CVE_PATTERN.findall(query.upper()))][:8]
    with database(path, APP_ID, readonly=True) as connection:
        if exact:
            slots = ",".join("?" for _ in exact)
            records = rows(connection.execute(
                f"""SELECT * FROM evidence WHERE id IN (SELECT evidence FROM evidence_cves WHERE cve IN ({slots}))
                    ORDER BY record,CASE source WHEN 'CISA-KEV' THEN 0 ELSE 1 END LIMIT ?""", (*exact, limit),
            ))
        else:
            words = list(dict.fromkeys(re.findall(r"[^\W_]+", query.casefold(), re.UNICODE)))[:14]
            if not words:
                raise ValueError("Se necesita un CVE o texto de consulta.")
            match = " OR ".join(f'"{word}"' for word in words)
            records = rows(connection.execute(
                """SELECT e.* FROM searchable JOIN evidence AS e ON e.id=searchable.rowid
                   WHERE searchable MATCH ? ORDER BY bm25(searchable, 4, 3, 1, 2, 2), e.record LIMIT ?""",
                (match, limit),
            ))
    for record in records:
        del record["id"]
        record["attributes"] = json.loads(record["attributes"])
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("init")
    sub.add_parser("status")
    sync = sub.add_parser("refresh")
    sync.add_argument("--feed", choices=["kev", "recent", "ubuntu", "mitre", "cve", "nvd-cve"], required=True)
    sync.add_argument("--id")
    lookup = sub.add_parser("search")
    lookup.add_argument("--query", required=True)
    lookup.add_argument("--limit", type=int, default=8)
    sub.add_parser("backup").add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "search":
            result = retrieve(args.db, args.query, args.limit)
        else:
            with database(args.db, APP_ID, SCHEMA if args.action == "init" else None) as connection:
                if args.action == "refresh":
                    if (args.feed in {"cve", "nvd-cve"}) != (args.id is not None):
                        raise ValueError("Indicar --id solo para recuperar un CVE exacto.")
                    result = refresh(connection, args.feed, args.id)
                elif args.action == "backup":
                    backup(connection, args.output)
                    result = {"backup": str(args.output)}
                else:
                    result = {
                        "sources": rows(connection.execute("SELECT source,count(*) AS entries FROM evidence GROUP BY source")),
                        "revisions": rows(connection.execute(
                            "SELECT * FROM revisions WHERE instr(feed, ':')=0 ORDER BY feed"
                        )),
                    }
        print(compact(result))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error, URLError) as error:
        print(f"Defender conocimiento: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
