# Security Policy

S-XDR is published as a functional portfolio and authorized lab deployment
baseline. It is not production-certified and should not be exposed to untrusted
networks without deployment-specific hardening and review.

## Supported version

Security reports are accepted for the current public baseline:

| Version | Status |
| --- | --- |
| 0.1.x | Supported |
| Earlier snapshots | Not supported |

## Reporting a vulnerability

Do not disclose a suspected vulnerability, exploit path, credential, private
address, or captured telemetry in a public issue. Use the repository host's
private security reporting channel when it is available. Otherwise, contact the
maintainer through the private contact method published on the maintainer's
profile and include only the minimum information needed to establish a secure
follow-up channel.

A useful report includes the affected component and version, prerequisites,
reproduction steps, observed impact, and a proposed mitigation if known. Remove
real credentials, tokens, hostnames, addresses, and production or lab telemetry
from all attachments.

## Deployment safety

- Deploy only in an owned or explicitly authorized environment.
- Copy the committed environment examples to ignored local files and replace
  every placeholder. Never commit credentials or runtime user data.
- Restrict access to the dashboard, Core API, Redis, Wazuh services, and
  Suricata telemetry using host and network controls appropriate to the lab.
- Use trusted certificates and verification settings for Wazuh and indexer
  connections where the deployment supports them.
- Keep Active Response and external executors disabled or in dry-run mode until
  permissions, target guards, approval paths, and rollback procedures have been
  validated in the lab.
- Obtain Suricata rules from an appropriately licensed provider. Do not commit
  downloaded bundles or local telemetry.
- Review logs and evidence exports before sharing them; they can contain local
  identifiers and security-sensitive observations.

The [roadmap](ROADMAP.md) tracks public hardening themes without exposing
detailed vulnerability information.
