# Data, persistence and retrieval

The local store retains normalized security events, endpoint coverage, incidents and their
history. It uses SQLite WAL, explicit application/schema identity, foreign keys, transactions
and ownership/mode checks. Operational databases must be local to the Linux host, owned by
their service account, in a directory not writable by others; database files must be private
(0600). Do not place live WAL databases in OneDrive, S3 or a network share.

## Store commands

`linux/defender-store.py --help` and its subcommand help describe the exact schema and
options. Initialize a private database with `--db PATH init --station UUID --sensor UUID`.
Import selected reports with `import --source suricata|arp|windows|endpoint` on standard input.
Inspect `status`, `events`, `incidents`, or `incident --incident UUID`. The responder opens
cases and attaches selected event IDs; ingestion deduplicates supported reports.
Use `backup --output NEW_PATH` for a consistent, integrity-checked backup. Test restoration
from the backup, never by copying a busy WAL database alone. Keep a site-specific retention
and encrypted backup policy outside the source distribution.

## Public knowledge seed

`biblioteca/cves.sqlite3` is the supplied archive's public vulnerability catalog and is
preserved byte-for-byte. It is a historical snapshot, not a current vulnerability feed or an
asset inventory. Its records must not be described as newly collected by this adaptation.
The MITRE notice in the same directory is preserved. Upstream content retains its own terms.
Seven NVD records describe vulnerabilities in the former inference library. These are
retained as public knowledge, not old deployment configuration. The release scanner allows
that exception only for the exact original database SHA-256, and reports it explicitly.

Create an owned private working copy before use:

```sh
install -d -m 0700 "$HOME/defender-knowledge"
install -m 0600 biblioteca/cves.sqlite3 "$HOME/defender-knowledge/catalog.sqlite3"
python3 linux/defender_knowledge.py --db "$HOME/defender-knowledge/catalog.sqlite3" status
python3 linux/defender_knowledge.py --db "$HOME/defender-knowledge/catalog.sqlite3" search --query vulnerability
```

`refresh --feed` supports `kev`, `recent`, `ubuntu`, `mitre`, `cve` and `nvd-cve`;
the last two require `--id CVE-YYYY-NNNN`. Refreshing contacts public upstream sources and is
not part of offline verification. Operators must check refresh status, upstream dates and
applicable source terms. No feed was refreshed for this snapshot.

## RAG contract

The analyzer retrieves at most six records using SQLite FTS5 or exact CVE matching. This is
lexical retrieval, not embeddings or vector search. It sends source identifiers, official
URLs, timestamps, bounded descriptions (1,200 characters per record) and selected attributes
alongside minimized signals. The operator's search query is not added to the model prompt.
The library is read-only during analysis. Both RAG options must be supplied together; no
retrieved records means analysis fails instead of pretending to have evidence.

The output includes retrieved references. Every CVE in the summary must occur in those
records or their indexed CVE attributes; this is checked even when RAG is not enabled.
The check establishes citation membership, not vulnerability applicability or analytical
truth. Product version, asset context, exploitation evidence and analyst review remain
necessary. Treat retrieved descriptions as untrusted data.

## Output handling

The analyzer writes validated JSON to standard output. The responder stores analysis with
the local case/action history. There is no automatic cloud upload or operational database
transfer. Repository tests only use synthetic data and temporary local storage.
