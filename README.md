# payroll-security-controls

Detective and preventive security controls for a Kenyan multi-tenant payroll platform (Google Cloud + Cloudflare, deployed via GitLab CI/CD, logs to Loki).

This repo contains concrete, runnable artifacts derived from three confirmed pentest findings (no re-testing/re-discovery):

- **VULN-01 (Critical):** SSRF via image-import/webhook URL field reaching internal endpoints (e.g. `/internal/secret`), leaking JWT signing key + DB creds.
- **VULN-02 (Critical):** `POST /transfer` accepts negative `amount`, crediting sender (fictitious balance creation).
- **ALT-01 (Critical):** Account-read/transfer endpoints do not verify caller owns `accountId`/`fromAccount` (IDOR / broken object-level authz on money-moving endpoint).

## Architecture (control flow)

```mermaid
flowchart LR
    U[User / Tenant Client] --> CF[Cloudflare Edge]
    CF -->|WAF + API Shield + Rate Limit\nLayer A| CA[Cloud Armor / HTTPS LB]
    CA -->|L7 policy backstops\nLayer B| APP[Payroll API\nCloud Run / GKE]
    APP --> SQL[(Cloud SQL)]
    APP --> SM[Secret Manager\nJWT key / DB creds]
    APP --> LOG[Cloud Logging]
    LOG --> MET[Log-based Metrics]
    MET --> ALERT[Cloud Monitoring Alerts]
    LOG --> LOKI[Loki / Grafana]
    LOKI --> LALERT[Loki LogQL Alerts\nLayer D]

    CI[GitLab CI\nLayer C: Semgrep + gitleaks + required tests] -->|blocks merge/deploy| APP
```

### Per-finding control placement

```mermaid
flowchart TD
    subgraph VULN01[VULN-01 SSRF image_url/webhook -> /internal/secret]
      A1[Layer A Cloudflare\nBlock localhost/metadata/RFC1918/file/gopher\nBlock /internal/* at edge]
      B1[Layer B GCP\nJWT/DB creds in Secret Manager + IAM\nLog metric+alert on metadata/internal SSRF indicators]
      C1[Layer C GitLab CI\nSemgrep: outbound HTTP from unvalidated input\nSecret detection + required SSRF tests]
      D1[Layer D Loki\nAlert: metadata/internal SSRF indicators\nAlert: forged-admin token claim mismatch]
      A1 --> B1 --> C1 --> D1
    end

    subgraph VULN02[VULN-02 Negative amount transfer]
      A2[Layer A Cloudflare\nAPI Shield schema minimum 0.01\nWAF backstop amount <= 0 on /transfer]
      B2[Layer B GCP\nCloud Armor mirror amount<=0\nLog metric+alert on amount<=0 / balance anomaly]
      C2[Layer C GitLab CI\nSemgrep: amount missing >0 bound before DB write\nRequired negative-amount tests]
      D2[Layer D Loki\nAlert: amount<=0 transfer events\nAlert: sender new_balance > prior_balance]
      A2 --> B2 --> C2 --> D2
    end

    subgraph ALT01[ALT-01 IDOR / broken object authz]
      A3[Layer A Cloudflare\nRate limit account-read/transfer\nNOTE: cannot enforce object ownership]
      B3[Layer B GCP\nAlert: one principal reads >N distinct account IDs\nor sequential/high-volume access]
      C3[Layer C GitLab CI\nSemgrep: request-supplied ID used without ownership check\nRequired cross-tenant authz tests]
      D3[Layer D Loki\nAlert: one token/principal accesses >N distinct account IDs]
      A3 --> B3 --> C3 --> D3
    end
```

> Full details: [`docs/architecture.md`](docs/architecture.md)

## Structure

- `cloudflare/` — Layer A: Cloudflare WAF / API Shield / rate-limit controls (Terraform, `cloudflare` provider)
- `gcp/` — Layer B: GCP Secret Manager / IAM / Cloud Armor / log-based metrics & alerts (Terraform)
- `gitlab/` — Layer C: GitLab CI SAST/secret-detection/test gates (Semgrep rules, gitleaks config)
- `loki/` — Layer D: Grafana Loki / LogQL alerting rules
- `docs/architecture.md` — control-flow architecture and per-finding placement
- `docs/deployment-runbook.md` — deploy/verify/rollback runbook
- `docs/control-matrix.md` — finding-to-control mapping, evidence, owners, verification
- `docs/ci-test-path-mapping.md` — CI variable mapping for exact service-repo test paths
- `templates/tests/security/` — reference pytest regression-test templates (adapt to service repo layout)
- `cloudflare/terraform.tfvars.example`, `gcp/terraform.tfvars.example` — variable templates (no secrets)

Artifacts are named/prefixed by finding ID (`vuln-01`, `vuln-02`, `alt-01`) so they can be reviewed and merged independently.

## Status

- [x] Layer A / VULN-01 — Cloudflare SSRF WAF backstop (`cloudflare/vuln-01-ssrf.tf`)
- [x] Layer B / VULN-01 — Secret Manager + IAM + SSRF detection metric/alert (`gcp/vuln-01-*`)
- [x] Layer C / VULN-01 — Semgrep SSRF rule + CI gate (`gitlab/semgrep/vuln-01-*`, `.gitlab-ci.security.yml`)
- [x] Layer D / VULN-01 — Loki SSRF/forged-admin alerts (`loki/vuln-01-ssrf-alerts.yml`)
- [x] Layer A / VULN-02 — API Shield schema min 0.01 + WAF amount<=0 backstop (`cloudflare/vuln-02-*`)
- [x] Layer B / VULN-02 — Cloud Armor + log metrics/alerts (`gcp/vuln-02-amount-controls.tf`)
- [x] Layer C / VULN-02 — Semgrep negative-amount rule + required test gate
- [x] Layer D / VULN-02 — Loki amount<=0 / balance-integrity alerts (`loki/vuln-02-*`)
- [x] Layer A / ALT-01 — Rate limits (enumeration slowdown only) (`cloudflare/alt-01-idor-ratelimit.tf`)
- [x] Layer B / ALT-01 — Enumeration/IDOR suspicion metrics & alerts (`gcp/alt-01-idor-detection.tf`)
- [x] Layer C / ALT-01 — Semgrep missing object-authz rule + required test gate
- [x] Layer D / ALT-01 — Loki distinct-account enumeration alerts (`loki/alt-01-idor-alerts.yml`)

## Apply / rollout notes

1. **GCP (Layer B):** apply Terraform in `gcp/` (Secret Manager, metrics, alert policies, Cloud Armor policy). Inject secrets into runtime via `--set-secrets` / workload identity; rotate leaked VULN-01 secrets.
2. **Cloudflare (Layer A):** apply Terraform in `cloudflare/` (WAF rulesets, API Shield schema validation, rate limits). Enable Request Body Inspection.
3. **GitLab (Layer C):** include `gitlab/.gitlab-ci.security.yml` from the service repo CI; keep jobs blocking (`allow_failure: false`).
4. **Loki (Layer D):** load `loki/*.yml` into Grafana Loki ruler / Grafana alerting provisioning.
5. **App (authoritative fixes):** enforce URL allowlist + egress deny for SSRF, `amount > 0` invariant + DB constraint, and object-level ownership checks on account-read/transfer.

## Notes

- Controls are defense-in-depth backstops; authoritative fixes belong in application code.
- No secrets/tokens are hard-coded. Cloudflare auth uses `CLOUDFLARE_API_TOKEN` env var; GCP uses workload identity / least-privilege service accounts.
- Cloudflare cannot enforce object-level authorization (ALT-01); it only rate-limits enumeration.
