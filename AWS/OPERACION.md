# Edge operation

The edge runtime remains Linux-oriented and retains its existing service hardening and
authorization boundaries. Copying this snapshot to Windows does not install or start it.
Use a supported Ubuntu host with Python 3.11+, SQLite FTS5, Suricata and the site's approved
collection tools. The installer additionally requires Python venv support and access to
the pinned Python packages, or a preapproved package mirror/cache.

## Installation and commissioning

`linux/install.sh` requires root, refuses to update active relevant services, validates the
Suricata engine, installs code/service definitions and prepares a dedicated analyzer venv
from the hashed lockfile. It does not enable/start collection or containment. Perform the
installation in a maintenance window after reviewing the site's existing setup.

The analyzer's installer now includes `defender_storage.py`, required by the RAG helper,
as well as boto3 dependencies. Configure service-owned private data directories separately.
Keep code and configuration protected from modification by the service user.

1. Assign real station/sensor/endpoint UUIDs and approved security CIDRs.
2. Select an existing passive capture source and dedicated sensor interface. An interface
   cannot observe segments that are not mirrored/routed to it; no extra network hardware
   is assumed by this adaptation.
3. Validate Suricata alert-only rules and the ARP identity baseline. Do not use test traffic
   against a customer network. Packet payload capture is not an acceptance requirement.
4. Initialize the local store and validate permission/coverage reporting with authorized
   collectors. Configure the authenticated incident console and least-privileged roles.
5. Configure the responder from `examples/respond.json`, replacing the model and region with
   approved values. This example opens cases only, has `contain_on_risk: []`, and has no order
   directory. Never substitute a test harness for the production analysis script.
6. Configure the service's IAM credential provider as described in [connectivity](CONECTIVIDAD.md).
7. Review status and synthetic acceptance evidence before explicitly enabling any service.

## Responder configuration

The `analysis` block accepts `script`, `python`, `region`, `model`, `timeout`, paired optional
`guardrail_id`/`guardrail_version`, paired optional `knowledge_db`/`research_query`, and
`contain_on_risk`. The default interpreter is the installed analyzer venv. A nondefault
interpreter or script must be an absolute, administrator-controlled path. Unknown fields
are rejected. The region and model are explicit, deployment-specific inputs.

Playbooks retain signal selection, threshold, window, cooldown, action and duration fields.
There are at most 16 playbooks, 20 event attachments per case and 50 events per triage call.
The response engine's systemd unit has a 180-second service limit; configuring many slow
analyses can exhaust it, so size a cycle and its timeout for the site's workload. There is
no added unbounded retry loop. Notification channels remain stdout or the existing WhatsApp
connector, whose credentials must be configured separately outside the source tree.

## Controlled containment

The two existing containment implementations are included unchanged. They are not enabled
by the AWS template or test runner. Enabling a containment playbook or `contain_on_risk`
requires an order directory plus a separately provisioned local executor and authorization.
The AI cannot change the permitted target, protected networks, expiry or quota.

The dedicated WireGuard peer policy binds the station, interface identity, peer identity and
address, protects designated networks, and checks the live route/session. Manual requests
require a matching signature, policy hash and current session, with a 180-second approval
window. Blocking is bounded to 7,200 seconds. Standing authorizations are bounded to 90 days
and 48 blocks/day and have their own signature namespace. The local ledger enforces quota.
Commissioning must validate these constraints with the actual authorized peer and recovery
procedures; offline tests do not certify the live network.

Use command `--help` to inspect policy/authorization operations without executing them.
Do not enable `defender-contain.path` for a demonstration. Do not run privileged containment
laboratories on a production host. Preserve a local recovery path and an administrator
review process for any future operational activation.

## Monitoring and recovery

Inspect event coverage, ingestion gaps, recent responder actions, pending orders, notification
failures and database health. A model result is advisory evidence, not proof of compromise.
If Bedrock is unavailable, local collection and case creation continue; explicitly configured
deterministic playbooks remain subject to their independent local authorizations.
Restore operational databases with the tested backup procedure in [data](DATOS_Y_RAG.md).
This source delivery does not install sensors, a console or local services.
