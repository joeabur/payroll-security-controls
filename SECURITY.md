# Security Policy

## Scope

This repository contains defensive security controls for a Kenyan multi-tenant payroll platform (Cloudflare, GCP, GitLab CI, Loki). It is maintained as security-critical infrastructure-as-code.

## Reporting a vulnerability

Do **not** open a public issue for suspected vulnerabilities or secret exposures.

Report privately to the security engineering owner (see `CODEOWNERS`) with:
- affected finding/control (`VULN-01`/`VULN-02`/`ALT-01` or new issue)
- impacted file(s) and environment
- reproduction/evidence (redacted)
- suggested fix and urgency

For suspected secret leakage (JWT signing key, DB creds, API tokens): rotate/revoke first, then report.

## Handling rules

- Never commit real secrets, tokens, private keys, or production identifiers beyond non-sensitive placeholders.
- Use Secret Manager / CI protected variables / workload identity.
- Treat alert-rule and WAF-rule changes as security changes requiring review.
- Keep controls mapped to findings in `docs/control-matrix.md`.
