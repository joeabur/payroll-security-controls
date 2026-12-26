# security-controls/cloudflare/alt-01-idor-ratelimit.tf
# ALT-01 (Critical): account-read and transfer endpoints do not verify caller owns account/fromAccount.
# Layer A (Cloudflare) — detective/speed-bump control ONLY.
#
# IMPORTANT: Cloudflare cannot fix object-level authorization (IDOR/BOLA).
# These rate limits only slow enumeration and abuse. The authoritative fix is server-side
# ownership enforcement on EVERY account-read/transfer request:
#   - verify authenticated subject owns `accountId` / `fromAccount`
#   - verify tenant boundary
#   - return 403/404 consistently; never act on unowned objects

resource "cloudflare_ruleset" "alt01_idor_ratelimit" {
  zone_id     = var.cloudflare_zone_id
  name        = "ALT-01 IDOR enumeration rate limit"
  description = "ALT-01: Rate-limit account-read/transfer endpoints to slow enumeration. NOT an authz fix."
  kind        = "zone"
  phase       = "http_ratelimit"

  # Rule 1: Rate-limit account read/lookup endpoints per auth token (or IP fallback).
  # Tight enough to slow sequential ID enumeration, loose enough for normal app usage.
  rules {
    ref         = "alt01_account_read_ratelimit"
    enabled     = true
    description = "ALT-01: Rate-limit account-read endpoints (enumeration slowdown only; no object-authz fix)."
    expression  = <<-EOT
      (
        http.request.method in {"GET" "HEAD"}
        and (
          starts_with(lower(http.request.uri.path), "/accounts/")
          or starts_with(lower(http.request.uri.path), "/api/accounts/")
          or starts_with(lower(http.request.uri.path), "/api/v1/accounts/")
          or lower(http.request.uri.path) eq "/accounts"
        )
      )
    EOT
    action = "block"
    ratelimit {
      characteristics     = ["cf.colo.id", "http.request.headers[\"authorization\"][0]"]
      period              = 60
      requests_per_period = 30
      mitigation_timeout  = 600
      counting_expression = "http.request.method in {\"GET\" \"HEAD\"}"
    }
  }

  # Rule 2: Rate-limit transfer/money-moving endpoints per auth token.
  # Prevents rapid abuse of broken object authz on transfer source accounts.
  rules {
    ref         = "alt01_transfer_ratelimit"
    enabled     = true
    description = "ALT-01: Rate-limit transfer endpoints (abuse slowdown only; no object-authz fix)."
    expression  = <<-EOT
      (
        http.request.method eq "POST"
        and (
          lower(http.request.uri.path) eq "/transfer"
          or lower(http.request.uri.path) eq "/api/v1/transfer"
          or lower(http.request.uri.path) eq "/api/transfer"
          or ends_with(lower(http.request.uri.path), "/transfer")
        )
      )
    EOT
    action = "block"
    ratelimit {
      characteristics     = ["cf.colo.id", "http.request.headers[\"authorization\"][0]"]
      period              = 60
      requests_per_period = 10
      mitigation_timeout  = 600
      counting_expression = "http.request.method eq \"POST\""
    }
  }

  # Rule 3: IP-based fallback for unauthenticated/missing-token scraping attempts.
  rules {
    ref         = "alt01_account_read_ip_fallback"
    enabled     = true
    description = "ALT-01: IP fallback rate limit for account reads without auth token (enumeration slowdown only)."
    expression  = <<-EOT
      (
        http.request.method in {"GET" "HEAD"}
        and starts_with(lower(http.request.uri.path), "/accounts/")
        and not any(http.request.headers["authorization"][*] ne "")
      )
    EOT
    action = "block"
    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 60
      requests_per_period = 10
      mitigation_timeout  = 600
      counting_expression = "http.request.method in {\"GET\" \"HEAD\"}"
    }
  }
}
