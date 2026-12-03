# AWS connectivity and identity

The analyzer now calls the regional Amazon Bedrock Runtime HTTPS endpoint with boto3 and
SigV4. No inference relay, reverse SSH tunnel, bearer token or self-hosted model service is
required. The generic `cloud/defender_link.py` helper remains solely for separately
commissioned WireGuard connectivity; the local containment policy still binds approved peers.

## Credentials

The application constructs `boto3.Session(region_name=...)` without credentials.
Use workload roles on AWS. An on-premises Ubuntu service needs a credential provider that can
refresh temporary credentials, such as IAM Roles Anywhere through `credential_process`, or
an appropriately managed role profile. Interactive demonstrations can use AWS IAM Identity
Center. The AWS CLI is a deployment/operator tool, not an analyzer dependency.

The systemd responder uses `ProtectHome=yes`. A profile stored only under a user's home
directory is therefore unavailable to that service. Supply an administrator-controlled
`AWS_CONFIG_FILE` in a readable, protected path outside home, using a dedicated service
override. Configure the credential process and its protected certificates separately; do not
disable the existing service protections or place secrets in the repository. AWS-hosted workloads can use their assigned role through the same SDK chain.

Restrict `bedrock:InvokeModel` to the selected model/profile resources and the account's
default Bedrock project where required. Cross-region inference profiles also require the
underlying destination model ARNs; the operator must approve those regions and their data
residency implications. Optional guardrails require `bedrock:ApplyGuardrail` on the selected
guardrail. The reference policy grants no firewall, network administration or containment permission.

TLS verification stays enabled. Configured custom endpoint URLs are ignored by the analyzer.
An organization-managed CA configuration is an operator responsibility. Never disable TLS
verification to work around a proxy problem. Allow DNS and outbound HTTPS to the approved
AWS services from the edge host. No inbound port is needed for Bedrock.

## Network boundary change

The analyzer uses regional AWS endpoints over TLS. No network topology is deployed by this
repository. A private-only installation would require VPC endpoints plus approved connectivity,
DNS and IAM policies; that topology is outside this source-code adaptation. A future production
invocation requires approval of its network and data handling policy.

## CLI and failure behavior

The CLI accepts `--source`, `--region`, `--model`, `--timeout`, optional paired
`--guardrail-id` / `--guardrail-version`, and optional paired `--knowledge-db` /
`--research-query`. Environment defaults are `AWS_REGION` or `AWS_DEFAULT_REGION`,
`DEFENDER_BEDROCK_MODEL_ID`, `DEFENDER_GUARDRAIL_ID`, and `DEFENDER_GUARDRAIL_VERSION`.
Only published numbered guardrail versions are accepted.

Credential failure, denied access, throttling, model failure, malformed output, provider
guardrail intervention and deadline expiry return a nonzero exit status. Error output
contains a category, not SDK exception contents, credentials or raw evidence. The responder
records unavailable analysis and can still open a case. It does not infer a high-risk verdict
from an unavailable model. Independently authorized deterministic playbooks retain their
original behavior; unavailable AI does not revoke an existing local authorization.

Official references checked during this adaptation:

- [Boto3 Converse API](https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-runtime/client/converse.html)
- [Boto3 credential chain](https://docs.aws.amazon.com/boto3/latest/guide/credentials.html)
- [Bedrock inference profiles](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-use.html)
