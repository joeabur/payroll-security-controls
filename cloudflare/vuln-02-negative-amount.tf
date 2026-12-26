# security-controls/cloudflare/vuln-02-negative-amount.tf
# VULN-02 (Critical): POST /transfer accepts negative amount (fictitious balance creation).
# Layer A (Cloudflare) — preventive controls.
#
# Controls:
# 1) API Shield schema validation: amount must be >= 0.01 (minimum: 0.01, exclusiveMinimum: 0).
# 2) WAF custom rule backstop: block amount <= 0 on /transfer and other money-moving paths.
#
# Note: Edge validation is a backstop. Authoritative fix is server-side amount > 0 invariant
# before any DB write + DB constraint.

resource "cloudflare_api_shield_schema" "vuln02_transfer_schema" {
  zone_id            = var.cloudflare_zone_id
  name               = "vuln02-transfer-schema"
  kind               = "openapi_v3"
  validation_enabled = true
  source             = file("${path.module}/schemas/vuln-02-transfer-schema.json")
}

# Enable schema validation at zone level for matched operations (block invalid requests).
resource "cloudflare_api_shield_schema_validation_settings" "vuln02_zone_validation" {
  zone_id                               = var.cloudflare_zone_id
  validation_default_mitigation_action  = "block"
  validation_override_mitigation_action = "none"
}

resource "cloudflare_ruleset" "vuln02_negative_amount_waf" {
  zone_id     = var.cloudflare_zone_id
  name        = "VULN-02 negative amount backstop"
  description = "VULN-02: Block transfer/money-moving requests with amount <= 0 (WAF backstop behind API Shield schema)."
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # Rule 1: Block explicit negative amount values on money-moving endpoints.
  # Catches JSON/form bodies where amount is -N, -N.N, 0, 0.00.
  rules {
    ref         = "vuln02_negative_amount_block"
    enabled     = true
    description = "VULN-02: Block amount <= 0 on transfer/money-moving endpoints."
    expression  = <<-EOT
      (
        http.request.method eq "POST"
        and (
          lower(http.request.uri.path) eq "/transfer"
          or lower(http.request.uri.path) eq "/api/v1/transfer"
          or lower(http.request.uri.path) eq "/api/transfer"
          or ends_with(lower(http.request.uri.path), "/transfer")
          or ends_with(lower(http.request.uri.path), "/payments")
          or ends_with(lower(http.request.uri.path), "/payout")
          or ends_with(lower(http.request.uri.path), "/withdraw")
        )
        and http.request.body.size > 0
        and lower(http.request.body.raw) matches ".*\"amount\"\\s*:\\s*-?[0-9]+(\\.[0-9]+)?([eE][+-]?[0-9]+)?.*"
        and (
          lower(http.request.body.raw) matches ".*\"amount\"\\s*:\\s*0(\\.0+)?([,}\\s]).*"
          or lower(http.request.body.raw) matches ".*\"amount\"\\s*:\\s*-[0-9]+(\\.[0-9]+)?([eE][+-]?[0-9]+)?([,}\\s]).*"
        )
      )
    EOT
    action = "block"
  }

  # Rule 2: Block missing amount on /transfer (schema should catch; defense-in-depth).
  rules {
    ref         = "vuln02_missing_amount_block"
    enabled     = true
    description = "VULN-02: Block /transfer requests missing amount field (defense-in-depth)."
    expression  = <<-EOT
      (
        http.request.method eq "POST"
        and (
          lower(http.request.uri.path) eq "/transfer"
          or lower(http.request.uri.path) eq "/api/v1/transfer"
          or lower(http.request.uri.path) eq "/api/transfer"
        )
        and http.request.body.size > 0
        and not lower(http.request.body.raw) contains "\"amount\""
      )
    EOT
    action = "block"
  }
}
