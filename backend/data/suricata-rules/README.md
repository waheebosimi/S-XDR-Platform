# Suricata Rules

Downloaded third-party rule bundles are intentionally not committed to this
repository. Obtain a compatible rules bundle directly from an appropriately
licensed provider and review its license and deployment terms before use.

Place the resulting bundle at `backend/data/suricata-rules/suricata.rules` for
the current Docker Compose configuration. The repository keeps
`classification.config` because it defines the classifications referenced by
the Suricata configuration.

Do not commit downloaded rule bundles, packet captures, `eve.json`, Suricata
logs, or other local telemetry. Keep provider attribution and license material
with the local deployment when required by the provider.
