# Defender — AWS security analysis

Defender collects selected security signals at an edge server, stores incidents in SQLite,
retrieves public vulnerability evidence and uses Amazon Bedrock for a constrained assessment.
The model's analysis remains separate from the local response policy and authorization executor.

This repository is a source-code adaptation for review and sharing on GitHub. It includes
the Bedrock integration, offline tests, an English technical guide and reference IAM policy
as code. It is not evidence of an AWS deployment or live model evaluation. See
[validation](docs/VALIDATION.md) for the results actually obtained and remaining limits.

## Architecture

```mermaid
flowchart LR
  S[Suricata / ARP / endpoint reports] --> D[Local SQLite events and cases]
  D --> R[Deterministic responder]
  R --> M[Minimized evidence and local RAG]
  M --> B[Amazon Bedrock Converse / IAM]
  B --> V[Strict JSON and citation validation]
  V --> R
  R --> C[Cases and notifications]
  R -. explicitly authorized orders .-> A[Local signed policy and bounded executor]
```

## Implemented behavior

| Area | Behavior |
| --- | --- |
| Inference | Bedrock Converse, SigV4, boto3 default credential chain, explicit model and region |
| Limits | 1 MiB input, 50 events, 512 output tokens, 2–120 second CLI deadline, one SDK attempt |
| Validation | Required fields, allowed risks/classifications/actions, no tools, 600-character summary |
| RAG | Existing SQLite FTS5 retrieval, at most six sources, CVE citation validation |
| Local state | Existing incident storage, deduplication, backup and responder state |
| Response | Existing deterministic playbooks, cooldowns, signed authorization and time/quota limits |
| AWS configuration | Model-scoped IAM policy in a CloudFormation template; no compute resources |
| Verification | Offline SDK contract and integration tests; CI runs Python tests and infrastructure lint |

Optional published Bedrock Guardrails supplement local validation. Provider intervention,
invalid JSON and unsupported citations fail closed. JSON is requested in the prompt and
strictly validated locally; model compliance or correctness is never assumed.

## Review and test without an AWS account

Use Python 3.11+; the complete edge suite requires Linux, SQLite FTS5, OpenSSL and `ssh-keygen`.
From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python tools/test_safe.py --report /tmp/defender-tests.json
cfn-lint infra/template.yaml
```

The safe runner uses temporary databases, synthetic incidents and SDK stubs. It does not
call AWS, run firewall executors or activate containment. The inherited response laboratory
writes synthetic order files only. Temporary test signing keys are removed after use.

The GitHub Actions workflow needs no AWS secrets. It runs tests and checks source; it has
read-only repository permission and contains no deployment job. The source snapshot has
no `.git`, commits, account credentials, operational databases or private configuration.
The bundled knowledge seed contains public vulnerability information from the supplied archive.

## Optional live invocation

A real Bedrock request is separate from reviewing or sharing this code. It requires an
approved AWS identity, model, region and model access, and incurs the provider's charges.
After those prerequisites are configured, the analyzer can process a synthetic incident:

```sh
export AWS_REGION=us-east-1
export DEFENDER_BEDROCK_MODEL_ID='YOUR_APPROVED_CONVERSE_MODEL_OR_PROFILE'
python cloud/defender_analysis.py --source stored < examples/synthetic-incident.json
```

Credentials come from the standard AWS SDK chain. No keys belong in this command, repository
or responder configuration. Live invocation was not part of this code-sharing delivery.

## Documentation and provenance

- [AWS configuration reference](docs/AWS_CONFIGURATION.md)
- [Connectivity and IAM](CONECTIVIDAD.md)
- [Edge operation](OPERACION.md)
- [Data, backup and RAG](DATOS_Y_RAG.md)
- [Endpoint coverage](ENDPOINTS.md)
- [Failure behavior and execution limits](RESILIENCIA.md)
- [Contribution record](docs/CONTRIBUTIONS.md)

The sole application source is the attached `Defender.zip`, SHA-256
`93269ea78336fab04015cc78e041d8ba702083fe732c788bf2a4b7c3e93a793a`.
The original project and its history remain intact. This adaptation creates no commits and
does not assign human authorship to assistant-generated changes.

The inherited documentation filenames remain for compatibility; their contents are English.
Some inherited operator messages and the requested model summary language remain Spanish.
Sales, dispensing, payment reconciliation and pump monitoring are outside scope. Existing
third-party notices are preserved; no new license is asserted for the user's code.
