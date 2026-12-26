# payroll-security-controls

Detective and preventive security controls for a Kenyan multi-tenant payroll platform (Google Cloud + Cloudflare, deployed via GitLab CI/CD, logs to Loki).

This repo contains concrete, runnable artifacts derived from three confirmed pentest findings (no re-testing/re-discovery):

- **VULN-01 (Critical):** SSRF via image-import/webhook URL field reaching internal endpoints (e.g. `/internal/secret`), leaking JWT signing key + DB creds.
- **VULN-02 (Critical):** `POST /transfer` accepts negative `amount`, crediting sender (fictitious balance creation).
- **ALT-01 (Critical):** Account-read/transfer endpoints do not verify caller owns `accountId`/`fromAccount` (IDOR / broken object-level authz on money-moving endpoint).

## Structure

- `cloudflare/` — Layer A: Cloudflare WAF / API Shield controls (Terraform, `cloudflare` provider)
- `gcp/` — Layer B: GCP Secret Manager / IAM / Cloud Armor / log-based metrics & alerts (Terraform)
- `gitlab/` — Layer C: GitLab CI SAST/secret-detection/test gates (Semgrep rules, gitleaks config)
- `loki/` — Layer D: Grafana Loki / LogQL alerting rules

Artifacts are named/prefixed by finding ID (`vuln-01`, `vuln-02`, `alt-01`) so they can be reviewed and merged independently.

## Status

- [x] Layer A / VULN-01 — Cloudflare SSRF WAF backstop (`cloudflare/vuln-01-ssrf.tf`)
- [ ] Layer B / VULN-01
- [ ] Layer C / VULN-01
- [ ] Layer D / VULN-01
- [ ] VULN-02 (all layers)
- [ ] ALT-01 (all layers)

## Notes

- Controls are defense-in-depth backstops; authoritative fixes belong in application code (URL allowlisting + egress controls, server-side amount validation, object-level authorization).
- No secrets/tokens are hard-coded. Cloudflare auth uses `CLOUDFLARE_API_TOKEN` env var; GCP uses workload identity / least-privilege service accounts.
