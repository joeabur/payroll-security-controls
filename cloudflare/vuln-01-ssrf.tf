# security-controls/cloudflare/vuln-01-ssrf.tf
# VULN-01 (Critical): SSRF via image-import/webhook URL fields reaching internal endpoints.
# Layer A (Cloudflare WAF) — preventive edge backstop. Does NOT replace app-side URL validation.
#
# Coverage (per finding spec):
# - Blocks request body/query param values matching: 127.0.0.1, localhost, ::1,
#   169.254.169.254, metadata.google.internal, RFC1918 ranges, file://, gopher://
# - Scoped to known SSRF-prone fields: image_url, imageUrl, webhook_url, webhookUrl,
#   callback_url, url (when carrying dangerous destinations).
#
# Notes:
# - http.request.body.raw matching requires Cloudflare request body inspection to be enabled
#   for the zone. Ensure "Request Body Inspection" is on for the relevant content types.
# - This is a backstop. The authoritative fix is application-side allowlisting of outbound
#   destinations + egress controls (see gcp/vuln-01-* and semgrep rules).
# - Cloudflare cannot see origin-to-origin traffic; this only protects the public edge.

resource "cloudflare_ruleset" "vuln01_ssrf_waf" {
  zone_id     = var.cloudflare_zone_id
  name        = "VULN-01 SSRF edge backstop"
  description = "VULN-01: Block SSRF payloads in image/webhook URL fields targeting internal/metadata endpoints."
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # Rule 1: Block dangerous destinations in request bodies that contain SSRF-prone field names.
  # Matches the dangerous destination in the URL-decoded raw body to catch encoded payloads.
  rules {
    ref         = "vuln01_ssrf_body_block"
    enabled     = true
    description = "VULN-01: Block SSRF destinations in body fields (image_url/webhook/callback_url)."
    expression  = <<-EOT
      (
        http.request.method in {"POST" "PUT" "PATCH"}
        and http.request.body.size > 0
        and lower(http.request.body.raw) matches ".*(image_url|imageurl|webhook_url|webhookurl|webhook|callback_url|callbackurl|avatar_url|icon_url|fetch_url|source_url|target_url).*"
        and lower(url_decode(http.request.body.raw)) matches ".*(127\.0\.0\.1|localhost|0\.0\.0\.0|\[?::1\]?|0:0:0:0:0:0:0:1|169\.254\.169\.254|169\.254\.[0-9]{1,3}\.[0-9]{1,3}|metadata\.google\.internal|metadata\.google|metadata\.goog|file://|gopher://|dict://|0x7f[0-9a-f]{1,8}|2130706433|017700000001|10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}).*"
      )
    EOT
    action = "block"
  }

  # Rule 2: Block dangerous destinations in query params for SSRF-prone field names.
  # Covers GET/any-method import endpoints that accept URL via query string.
  rules {
    ref         = "vuln01_ssrf_query_block"
    enabled     = true
    description = "VULN-01: Block SSRF destinations in query params (image_url/webhook/callback_url)."
    expression  = <<-EOT
      (
        lower(http.request.uri.query) matches ".*(image_url|imageurl|webhook_url|webhookurl|webhook|callback_url|callbackurl|avatar_url|icon_url|fetch_url|source_url|target_url).*"
        and lower(url_decode(http.request.uri.query)) matches ".*(127\.0\.0\.1|localhost|0\.0\.0\.0|%5b::1%5d|\[?::1\]?|0:0:0:0:0:0:0:1|169\.254\.169\.254|169\.254\.[0-9]{1,3}\.[0-9]{1,3}|metadata\.google\.internal|metadata\.google|metadata\.goog|file%3a//|file://|gopher%3a//|gopher://|dict%3a//|dict://|0x7f[0-9a-f]{1,8}|2130706433|017700000001|10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}).*"
      )
    EOT
    action = "block"
  }

  # Rule 3 (defense-in-depth): Block direct public access to internal-only paths.
  # VULN-01 exploitation reached /internal/secret via SSRF; this prevents direct external access.
  rules {
    ref         = "vuln01_internal_path_block"
    enabled     = true
    description = "VULN-01 defense-in-depth: Block public requests to /internal/* paths."
    expression  = <<-EOT
      (
        starts_with(lower(http.request.uri.path), "/internal/")
        or lower(http.request.uri.path) eq "/internal"
      )
    EOT
    action = "block"
  }
}

# Operational note (not a Terraform resource): enable Cloudflare "Request Body Inspection"
# for this zone so Rule 1 can inspect JSON/form bodies. Also consider enabling the
# Cloudflare Managed Ruleset and OWASP Core Ruleset as baseline coverage (managed separately
# to avoid ruleset ownership conflicts).
