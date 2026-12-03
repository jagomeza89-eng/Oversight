# Endpoint coverage and identity

The inherited collectors and validators are preserved. Each endpoint uses a Defender UUID
and each operational database belongs to a station. Normalization removes vendor identifiers,
accounts, full log messages and unrelated report fields.

| Platform | Source | Scope |
| --- | --- | --- |
| Windows | PowerShell collector and approved event IDs | Selected security signals and explicit channel coverage |
| macOS | Local collector | FileVault, SIP, firewall posture and selected SSH/sudo authentication failures |
| Apple devices | Supplied MDM security snapshot | Available passcode and device posture fields |
| Android Enterprise | Supplied snapshot or authorized Management API | Selected security settings, integrity posture and policy compliance |

These sources are not comprehensive EDR. An MDM snapshot is posture evidence, not proof of
compromise. Missing permission or enrollment must be represented as degraded coverage.
Cloud analysis does not grant permissions to collect endpoint data.

## Delivery

Use `linux/defender_endpoint.py --help`, `macos/defender-macos.py --help`, and the Windows
collector's parameter documentation for exact options. Normalize an authorized source and
submit the resulting document to `linux/defender-store.py import --source endpoint`.
Windows reports use `--source windows`.

For a dedicated SSH sender, generate the forced-command entry with the store's `ssh-key`
subcommand, `--expect-endpoint UUID` and `--expect-collector` (`windows`, `macos_native`,
`apple_mdm` or `android_enterprise`). Supply one `ssh-ed25519` public key on standard input.
Use a separate key per endpoint association, disable forwarding and terminals, protect the
authorized-keys file from the receiving account, and restrict the management network.
Pin the server's verified host key. Never relax host-key checks for convenience.

An endpoint UUID alone is not physical-device attestation. Verify its binding during
commissioning, protect sender keys, and validate revocation. Live Apple/Android integration
also depends on enrollment, organization permissions and provider eligibility. Those
conditions were not validated by the offline synthetic tests.

The Android API's OAuth token file remains part of that endpoint connector; it is unrelated
to Bedrock. Keep such tokens and MDM exports out of this distribution. The migration does
not replace these endpoint credentials with AWS credentials.
