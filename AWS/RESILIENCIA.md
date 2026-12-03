# Resilience, safety and known limits

The model receives minimized security signals and bounded public context. Strict output
validation accepts only risk, classification, a summary and enumerated advisory actions.
Tools, additional fields, nonterminal output, malformed JSON, duplicate fields and unsupported
CVE references are rejected. This reduces execution risk; it does not prove a model's
conclusions or eliminate prompt injection. Model prose is untrusted advisory text.

Input is limited to 1 MiB and 50 events. The model request is capped at 512 output tokens,
with one SDK attempt, a connection timeout and a read timeout. The CLI also runs analysis
in a bounded worker process so credential discovery and network delays count toward its
2–120 second deadline. Input should be supplied from a bounded file or completed report;
waiting for an operator to finish standard input occurs before the analysis deadline.

The responder limits playbooks, attachments, triage volume, notifications and cooldowns.
On provider failure it records unavailable analysis and does not invent a risk verdict.
The analyzer has no authority to mutate network state. Local response authority comes from
administrator configuration and separately validated signed authorization, not model prose.

The edge capture should remain passive. A sensor or AWS outage must not alter the existing
traffic path. Only an explicitly commissioned local executor can act on its approved scope.
Expiry, quota, policy identity, target isolation and recovery are operational controls that
must be validated again at installation. No real containment was activated for this work.

## Deployment limits

- Offline SDK stubs verify the API contract and handling, not a real model's accuracy.
- CloudFormation validation cannot establish account entitlement, quotas, organizational
  policies or successful live model invocation.
- The analyzer uses regional AWS endpoints over TLS; this repository provisions no network.
- The local RAG seed is historical; current applicability requires fresh approved evidence.
- Endpoint laboratory fixtures do not establish coverage on actual Windows, Mac or MDM devices.
- Pattern-based secret scanning cannot certify that every possible sensitive datum is absent.
- Source redistribution rights and production regulatory acceptance are not established here.

See [validation](docs/VALIDATION.md) for the results actually obtained in this session.
