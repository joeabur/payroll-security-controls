# Control Matrix (VULN-01 / VULN-02 / ALT-01)

| Finding | Control ID | Layer | Type | Control | Artifact | Evidence | Verification | Owner |
|---|---|---|---|---|---|---|---|---|
| VULN-01 SSRF | VULN01-A1 | Cloudflare | Preventive | Block SSRF destinations in image/webhook URL fields (body/query) | `cloudflare/vuln-01-ssrf.tf` | CF ruleset, WAF event logs | Send image_url=`http://169.254.169.254/` -> blocked | Platform/SecEng |
| VULN-01 SSRF | VULN01-A2 | Cloudflare | Preventive | Block public `/internal/*` paths | `cloudflare/vuln-01-ssrf.tf` | CF WAF events | GET `/internal/secret` -> blocked | Platform/SecEng |
| VULN-01 SSRF | VULN01-B1 | GCP | Preventive | JWT signing key in Secret Manager, least-privilege IAM | `gcp/vuln-01-secret-manager.tf` | Secret resource + IAM binding, no code secret | `gcloud secrets get-iam-policy` shows only runtime SA | AppSec/Platform |
| VULN-01 SSRF | VULN01-B2 | GCP | Preventive | DB creds in Secret Manager, least-privilege IAM | `gcp/vuln-01-secret-manager.tf` | Secret resource + IAM binding | IAM audit; runtime uses `--set-secrets` | AppSec/Platform |
| VULN-01 SSRF | VULN01-B3 | GCP | Detective | Log metric+alert on metadata/internal SSRF indicators | `gcp/vuln-01-ssrf-detection.tf` | Monitoring alert policy + incident | Inject test log -> alert fires | SecOps |
| VULN-01 SSRF | VULN01-C1 | GitLab CI | Preventive | Semgrep rule flags outbound HTTP from unvalidated input | `gitlab/semgrep/vuln-01-ssrf-unvalidated-url.yml` | CI job log/SARIF | MR with unsafe request-url fetch fails | AppSec |
| VULN-01 SSRF | VULN01-C2 | GitLab CI | Preventive | Secret detection blocks hard-coded JWT/DB secrets | `gitlab/gitleaks/.gitleaks.toml` | gitleaks SARIF | Commit fake JWT secret -> pipeline fails | AppSec |
| VULN-01 SSRF | VULN01-C3 | GitLab CI | Preventive | Required SSRF regression tests must exist/pass | `gitlab/.gitlab-ci.security.yml` | JUnit report | Remove SSRF test -> pipeline fails | App Team |
| VULN-01 SSRF | VULN01-D1 | Loki | Detective | Alert on metadata/internal SSRF indicators | `loki/vuln-01-ssrf-alerts.yml` | Grafana alert firing | Test log -> alert fires | SecOps |
| VULN-01 SSRF | VULN01-D2 | Loki | Detective | Alert on forged-admin claim mismatch (`is_admin:true` but login `isAdmin:false`) | `loki/vuln-01-ssrf-alerts.yml` | Grafana alert firing | Simulated mismatched token log -> alert fires | SecOps |
| VULN-02 Negative amount | VULN02-A1 | Cloudflare | Preventive | API Shield schema validation `amount minimum 0.01` | `cloudflare/vuln-02-negative-amount.tf`, `cloudflare/schemas/vuln-02-transfer-schema.json` | CF schema validation settings | amount=-1/0 rejected | Platform/SecEng |
| VULN-02 Negative amount | VULN02-A2 | Cloudflare | Preventive | WAF backstop blocks amount <= 0 on transfer paths | `cloudflare/vuln-02-negative-amount.tf` | CF WAF events | amount=-1/0 blocked | Platform/SecEng |
| VULN-02 Negative amount | VULN02-B1 | GCP | Preventive | Cloud Armor backstop on transfer path/query amount | `gcp/vuln-02-amount-controls.tf` | Security policy rules | negative amount query blocked | Platform |
| VULN-02 Negative amount | VULN02-B2 | GCP | Detective | Log metric+alert on amount <= 0 | `gcp/vuln-02-amount-controls.tf` | Monitoring alert | test log amount=-1 -> alert | SecOps |
| VULN-02 Negative amount | VULN02-B3 | GCP | Detective | Log metric+alert on sender balance increase / integrity violation | `gcp/vuln-02-amount-controls.tf` | Monitoring alert | integrity violation event -> alert | SecOps |
| VULN-02 Negative amount | VULN02-C1 | GitLab CI | Preventive | Semgrep flags amount missing >0 bound before DB write | `gitlab/semgrep/vuln-02-negative-amount.yml` | CI SARIF | unsafe transfer code -> fails | AppSec |
| VULN-02 Negative amount | VULN02-C2 | GitLab CI | Preventive | Required negative/zero amount tests must exist/pass | `gitlab/.gitlab-ci.security.yml` | JUnit report | remove test -> fails | App Team |
| VULN-02 Negative amount | VULN02-D1 | Loki | Detective | Alert on amount <= 0 transfer events | `loki/vuln-02-negative-amount-alerts.yml` | Grafana alert | test log -> alert | SecOps |
| VULN-02 Negative amount | VULN02-D2 | Loki | Detective | Alert on sender new_balance > prior_balance | `loki/vuln-02-negative-amount-alerts.yml` | Grafana alert | test log -> alert | SecOps |
| ALT-01 IDOR/BOLA | ALT01-A1 | Cloudflare | Detective (speed bump) | Rate limit account-read endpoints per token/IP | `cloudflare/alt-01-idor-ratelimit.tf` | CF rate-limit events | burst reads -> 429/block | Platform/SecEng |
| ALT-01 IDOR/BOLA | ALT01-A2 | Cloudflare | Detective (speed bump) | Rate limit transfer endpoint per token | `cloudflare/alt-01-idor-ratelimit.tf` | CF rate-limit events | burst transfers -> block | Platform/SecEng |
| ALT-01 IDOR/BOLA | ALT01-B1 | GCP | Detective | Alert on enumeration-suspected event | `gcp/alt-01-idor-detection.tf` | Monitoring alert | emit event -> alert | SecOps |
| ALT-01 IDOR/BOLA | ALT01-B2 | GCP | Detective | Alert on high-volume account reads by principal | `gcp/alt-01-idor-detection.tf` | Monitoring alert | >100 reads/10m -> alert | SecOps |
| ALT-01 IDOR/BOLA | ALT01-C1 | GitLab CI | Preventive | Semgrep flags request-supplied ID used without ownership check | `gitlab/semgrep/alt-01-missing-object-authz.yml` | CI SARIF | unsafe lookup -> fails | AppSec |
| ALT-01 IDOR/BOLA | ALT01-C2 | GitLab CI | Preventive | Required cross-tenant/two-user authz tests must exist/pass | `gitlab/.gitlab-ci.security.yml` | JUnit report | remove test -> fails | App Team |
| ALT-01 IDOR/BOLA | ALT01-D1 | Loki | Detective | Alert on one principal accessing >N distinct account IDs | `loki/alt-01-idor-alerts.yml` | Grafana alert | distinct-ID test logs -> alert | SecOps |
| ALT-01 IDOR/BOLA | ALT01-D2 | Loki | Detective | Alert on high-volume sequential account reads | `loki/alt-01-idor-alerts.yml` | Grafana alert | burst reads -> alert | SecOps |

## Known limitations (explicit)

- ALT-01 has **no edge-enforceable object-ownership fix**. Cloudflare rate limiting only slows abuse. App-side ownership checks are mandatory.
- Cloud Armor cannot inspect JSON bodies in standard custom rules; Cloudflare/API Shield + app validation enforce VULN-02 body amount checks.
- Cloud Logging cannot compare two fields in a filter; VULN-02 balance-integrity metric uses an app-emitted violation event. Loki compares fields directly.
