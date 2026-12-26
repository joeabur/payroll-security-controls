# Security Controls Architecture (VULN-01 / VULN-02 / ALT-01)

This document shows where detective and preventive controls sit in the request/deploy flow for the Kenyan multi-tenant payroll platform.

## Runtime control flow

```mermaid
flowchart LR
    U[User / Tenant Client] --> CF[Cloudflare Edge]
    CF -->|WAF + API Shield + Rate Limit\nLayer A| CA[Google Cloud Armor / HTTPS LB]
    CA -->|L7 policy backstops\nLayer B| APP[Payroll API\nCloud Run / GKE]
    APP --> SQL[(Cloud SQL)]
    APP --> SM[Secret Manager\nJWT key / DB creds]
    APP --> LOG[Cloud Logging]
    LOG --> LOKI[Loki / Grafana]
    LOG --> MET[Log-based Metrics]
    MET --> ALERT[Cloud Monitoring Alerts / SCC]
    LOKI --> LALERT[Loki Alerting Rules]

    subgraph preventive[Preventive controls]
      CF
      CA
      SM
      CI[GitLab CI\nSAST + Secret Detection + Required Tests]
    end

    subgraph detective[Detective controls]
      LOG
      MET
      ALERT
      LOKI
      LALERT
    end

    CI -->|blocks merge/deploy| APP
```

## Per-finding control placement

```mermaid
flowchart TD
    subgraph VULN01[VULN-01 SSRF image_url/webhook -> /internal/secret]
      A1[Layer A Cloudflare\nBlock localhost/metadata/RFC1918/file/gopher\nin image_url/webhook fields\nBlock /internal/* at edge]
      B1[Layer B GCP\nJWT/DB creds in Secret Manager + IAM\nLog metric+alert on metadata/internal SSRF indicators]
      C1[Layer C GitLab CI\nSemgrep: outbound HTTP from unvalidated input\nSecret detection: no hard-coded JWT/DB secrets\nRequired tests: SSRF-target test]
      D1[Layer D Loki\nAlert: requests to internal/metadata destinations\nAlert: forged-admin token pattern]
      A1 --> B1 --> C1 --> D1
    end

    subgraph VULN02[VULN-02 Negative amount transfer]
      A2[Layer A Cloudflare\nAPI Shield schema minimum 0.01\nWAF backstop amount <= 0 on /transfer]
      B2[Layer B GCP\nCloud Armor mirror amount<=0\nLog metric+alert on amount<=0 or sender balance increase]
      C2[Layer C GitLab CI\nSemgrep: amount missing >0 bound before DB write\nRequired tests: negative-amount test]
      D2[Layer D Loki\nAlert: amount<=0 transfer events\nAlert: sender new_balance > prior_balance]
      A2 --> B2 --> C2 --> D2
    end

    subgraph ALT01[ALT-01 IDOR / broken object authz]
      A3[Layer A Cloudflare\nRate limit account-read/transfer\nNOTE: cannot enforce object ownership]
      B3[Layer B GCP\nLog metric+alert: one principal reads >N distinct account IDs\nor sequential ID access]
      C3[Layer C GitLab CI\nSemgrep: request-supplied ID used without ownership check\nRequired tests: cross-tenant/two-user authz test]
      D3[Layer D Loki\nAlert: one token/principal accesses >N distinct account IDs]
      A3 --> B3 --> C3 --> D3
    end
```

## Flow summary

| Finding | Entry point | Primary preventive control | Primary detective control | Authoritative app fix |
|---|---|---|---|---|
| VULN-01 | image-import/webhook URL field | WAF blocks SSRF destinations + /internal/*; app egress allowlist | Log/Loki alert on metadata/internal targets; secret moved to Secret Manager | Validate/allowlist outbound URLs; deny link-local/internal egress; no secrets in app code |
| VULN-02 | `POST /transfer` `amount` | API Shield schema `minimum: 0.01` + WAF/Cloud Armor amount<=0 reject | Log/Loki alert on `amount<=0` or sender balance increase | Server-side `amount > 0` invariant before DB write; DB constraint |
| ALT-01 | account-read / transfer `accountId`/`fromAccount` | Rate limiting only (slows enumeration) | Alert on one principal reading many distinct account IDs/sequential IDs | Enforce object-level ownership check (`subject == owner`) on every read/write |

## Evidence/telemetry assumptions

Controls expect structured JSON logs from the payroll API (Cloud Logging / Loki). Minimum fields used by rules/alerts:

- `http_request.path`, `http_request.method`, `http_request.remote_ip`
- `auth.principal_id`, `auth.tenant_id`, `auth.is_admin`, `auth.token_iat` (or equivalent)
- `transfer.amount`, `transfer.from_account_id`, `transfer.to_account_id`, `transfer.prior_sender_balance`, `transfer.new_sender_balance`
- `account.target_account_id` (for account-read endpoints)
- `ssrf.destination_url`, `ssrf.destination_host`, `ssrf.destination_ip` (or request-body capture/redaction-safe field)
- `event.type` (e.g. `transfer.attempt`, `account.read`, `image.import`)

If field names differ, update the LogQL/Cloud Logging filters in the corresponding `vuln-*` files.
