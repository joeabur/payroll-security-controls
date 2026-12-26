# Deployment Runbook — Payroll Security Controls (VULN-01/02, ALT-01)

This runbook deploys the detective/preventive controls for the confirmed findings. It is written for least-privilege operation and auditable change management.

## 0) Scope and safety

- Scope: VULN-01 (SSRF), VULN-02 (negative transfer amount), ALT-01 (IDOR/broken object authz) only.
- Do not deploy to production without staging verification and change approval.
- Authoritative fixes remain in application code; these controls are defense-in-depth.

## 1) Prerequisites

### Access (least privilege)
- Cloudflare: API token scoped to `Zone.WAF:Edit` (and Schema Validation/API Shield permissions if used). No Global API Key.
- GCP: deployer identity with only required roles on the target project (e.g. `roles/secretmanager.admin` for secret resources *or* narrower custom role, `roles/monitoring.alertPolicyEditor`, `roles/logging.configWriter`, `roles/compute.securityAdmin` for Cloud Armor). Prefer workload identity in CI.
- GitLab: Maintainer role to configure protected CI variables / merge settings.
- Grafana/Loki: ruler/admin role limited to the target tenant/folder.

### Tooling
- Terraform >= 1.5
- `gcloud` (authenticated via ADC/workload identity)
- `gitlab-ci` / GitLab runner context for CI validation
- `grafana`/`loki` ruler API access (`curl` + token) or Grafana provisioning

### Required inputs
- Cloudflare zone ID and API hostname.
- GCP project ID, region, runtime service account, monitoring notification channels.
- Exact service-repo test paths (see §5).

## 2) Prepare variables (no secrets in git)

```bash
cd security-controls/cloudflare
cp terraform.tfvars.example terraform.tfvars
# edit terraform.tfvars

cd ../gcp
cp terraform.tfvars.example terraform.tfvars
# edit terraform.tfvars
```

Export auth via environment / workload identity (never in tfvars):
```bash
export CLOUDFLARE_API_TOKEN="..."   # CI secret / vault-injected
# GCP: use ADC / workload identity; do not use service account JSON keys.
```

## 3) Deploy Layer B (GCP) — first for VULN-01 secret containment

VULN-01 requires moving leaked secrets out of app code.

```bash
cd security-controls/gcp
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

### Secret migration (VULN-01, mandatory)
1. Create new secret versions out-of-band (do NOT put secret values in Terraform):
   ```bash
   printf '%s' "$NEW_JWT_SIGNING_KEY" | gcloud secrets versions add vuln01-payroll-jwt-signing-key --data-file=- --project "$PROJECT_ID"
   printf '%s' "$NEW_DB_CREDENTIALS"  | gcloud secrets versions add vuln01-payroll-db-credentials  --data-file=- --project "$PROJECT_ID"
   ```
2. Update Cloud Run/GKE to inject secrets (example Cloud Run):
   ```bash
   gcloud run services update payroll-api \
     --project "$PROJECT_ID" --region "$REGION" \
     --set-secrets JWT_SIGNING_KEY=vuln01-payroll-jwt-signing-key:latest,DB_CREDENTIALS=vuln01-payroll-db-credentials:latest
   ```
3. Remove hard-coded secrets from code/config/images.
4. **Rotate** the previously leaked JWT signing key and DB creds (assume compromised by VULN-01).
5. Invalidate active sessions/tokens signed with the leaked key after rotation window.

Evidence to capture: Terraform apply output, secret resource IDs (not values), IAM bindings, rotation ticket, deployment change ID.

## 4) Deploy Layer A (Cloudflare)

```bash
cd security-controls/cloudflare
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

### Post-apply Cloudflare checks
- Confirm Request Body Inspection is enabled for the zone (required for VULN-01/VULN-02 body rules).
- Confirm API Shield schema validation is active for `/transfer` operations (VULN-02).
- Confirm ruleset rules are enabled: `vuln01_ssrf_*`, `vuln02_*`, `alt01_*`.
- Test in staging with safe payloads (see §7).

## 5) Deploy Layer C (GitLab CI) — blocking gates

Copy/include the CI config in the service repo (or reference this repo as a submodule/pinned mirror).

In the service repo `.gitlab-ci.yml`:
```yaml
include:
  - local: security-controls/gitlab/.gitlab-ci.security.yml
```

### Adapt test paths to the exact service repo layout
Set CI/CD variables to the real paths if they differ from defaults:

| Variable | Default (vAPI PR layout) | Set to |
|---|---|---|
| `SECURITY_TEST_DIR` | `tests/security` | service test directory |
| `VULN01_SSRF_TEST_PATH` | `tests/security/test_vuln01_ssrf_image_import.py` | exact SSRF regression test path |
| `VULN02_AMOUNT_TEST_PATH` | `tests/security/test_vuln02_transfer_amount.py` | exact negative-amount test path |
| `ALT01_AUTHZ_TEST_PATH` | `tests/security/test_alt01_object_authz.py` | exact cross-tenant authz test path |

Required test cases (must exist and pass):
- VULN-01: `test_image_import_rejects_localhost`, `test_image_import_rejects_metadata_ip`, `test_image_import_rejects_internal_path`
- VULN-02: `test_transfer_rejects_negative_amount`, `test_transfer_rejects_zero_amount`
- ALT-01: `test_account_read_denies_other_tenant_user`, `test_transfer_denies_from_account_not_owned`

Branch protection: require `security:required-regression-tests`, `security:sast-semgrep`, and `security:secret-detection` to pass before merge.

## 6) Deploy Layer D (Loki / Grafana alerts)

Load rules into Loki ruler (example):
```bash
# For each rule file
curl -sS -X POST "$LOKI_RULER_URL/loki/api/v1/rules/payroll-security" \
  -H "Authorization: Bearer $LOKI_TOKEN" \
  -H "Content-Type: application/yaml" \
  --data-binary @security-controls/loki/vuln-01-ssrf-alerts.yml

curl -sS -X POST "$LOKI_RULER_URL/loki/api/v1/rules/payroll-security" \
  -H "Authorization: Bearer $LOKI_TOKEN" \
  -H "Content-Type: application/yaml" \
  --data-binary @security-controls/loki/vuln-02-negative-amount-alerts.yml

curl -sS -X POST "$LOKI_RULER_URL/loki/api/v1/rules/payroll-security" \
  -H "Authorization: Bearer $LOKI_TOKEN" \
  -H "Content-Type: application/yaml" \
  --data-binary @security-controls/loki/alt-01-idor-alerts.yml
```

If using Grafana-managed alerting, import the equivalent LogQL expressions into Grafana alert rules with the same labels/annotations.

## 7) Verification (staging first)

| Finding | Test | Expected |
|---|---|---|
| VULN-01 | POST image import with `image_url=http://169.254.169.254/` | 403 at Cloudflare; log/alert fired; no origin hit |
| VULN-01 | POST image import with `image_url=http://127.0.0.1/internal/secret` | 403 at Cloudflare |
| VULN-01 | Direct GET `/internal/secret` | 403 at Cloudflare |
| VULN-01 | Simulated log with metadata destination | GCP/Loki alert fires |
| VULN-02 | POST `/transfer` amount `-100` | Blocked by Cloudflare (schema/WAF); app rejects if reached |
| VULN-02 | POST `/transfer` amount `0` | Blocked |
| VULN-02 | POST `/transfer` amount `0.01` | Accepted (valid) |
| VULN-02 | Simulated `transfer.amount<=0` log | GCP/Loki alert fires |
| ALT-01 | >30 account reads/min with same token | 429/blocked by Cloudflare rate limit |
| ALT-01 | User A reads User B account | App returns 403/404; Loki/GCP alert on enumeration pattern |
| CI | MR removing a required security test | `security:required-regression-tests` fails |
| CI | Commit containing fake JWT/DB secret | `security:secret-detection` fails |

Capture evidence (screenshots/log IDs/alert IDs) in the change ticket.

## 8) Rollback

- Cloudflare: `terraform apply` previous known-good revision, or disable specific rule `ref` via Terraform variable/flag; do not leave both old and new conflicting rulesets.
- GCP: revert alert/metric/policy Terraform; **do not roll back secret rotation** if compromise is suspected.
- GitLab: do not disable blocking security jobs without security approval + compensating control.
- Loki: delete/disable rule group version via ruler API.

## 9) Monitoring & ownership

- Pager/Slack channel: `security_alert_notification_channels` (GCP) + Grafana contact points (Loki).
- Triage SLA: Critical (VULN-01/02/ALT-01 alerts) — acknowledge within 15 min, contain within 1 hour.
- Monthly: review rule hit counts, false positives, and test coverage; re-run verification in staging.
- On app endpoint/schema changes: update Cloudflare schema, WAF path lists, Semgrep rules, and test paths.

## 10) Required app-side fixes (authoritative)

These controls do not replace code fixes:
- VULN-01: allowlist outbound URL schemes/hosts; resolve DNS and block private/link-local/metadata IPs; disable redirects to internal targets; no internal secret endpoints exposed.
- VULN-02: enforce `amount > 0` (and currency precision/max) server-side before DB write; add DB CHECK constraint.
- ALT-01: enforce object ownership/tenant check on every read/write (`WHERE id = ? AND owner_id = ? AND tenant_id = ?`); never trust request-supplied account IDs.
