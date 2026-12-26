# security-controls/gcp/vuln-01-ssrf-detection.tf
# VULN-01 (Critical): detective control for SSRF attempts reaching metadata/internal targets.
# Layer B (GCP) — Cloud Logging log-based metric + Cloud Monitoring alert.
#
# Fires on app logs indicating outbound/requested destination is:
# - GCP metadata IP 169.254.169.254 (or link-local metadata range)
# - metadata.google.internal / metadata.google
# - internal-only paths/endpoints (/internal/*)
#
# Assumes structured JSON app logs with fields like jsonPayload.ssrf.destination_host,
# jsonPayload.ssrf.destination_ip, jsonPayload.http_request.path, or equivalent.
# Adjust field names to match the payroll API log schema.

resource "google_logging_metric" "vuln01_ssrf_metadata_or_internal_target" {
  project     = var.project_id
  name        = "vuln01_ssrf_metadata_or_internal_target"
  description = "VULN-01: Count of requests indicating SSRF target is metadata service or internal-only endpoint."

  # Matches either explicit destination fields OR request path/body indicators logged by the app/proxy.
  filter = <<-EOT
    resource.type=("cloud_run_revision" OR "k8s_container" OR "gce_instance")
    (
      jsonPayload.ssrf.destination_ip="169.254.169.254"
      OR jsonPayload.ssrf.destination_host=("169.254.169.254" "metadata.google.internal" "metadata.google" "metadata.goog")
      OR jsonPayload.ssrf.destination_url=~"(169\.254\.169\.254|metadata\.google\.internal|metadata\.google|/internal/secret|/internal/)"
      OR jsonPayload.url=~"(169\.254\.169\.254|metadata\.google\.internal|metadata\.google|/internal/secret|/internal/)"
      OR jsonPayload.image_url=~"(169\.254\.169\.254|metadata\.google\.internal|metadata\.google|/internal/secret|/internal/)"
      OR jsonPayload.http_request.path=~"^/internal(/|$)"
      OR httpRequest.requestUrl=~"(169\.254\.169\.254|metadata\.google\.internal|/internal/secret|/internal/)"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
    labels {
      key         = "service"
      value_type  = "STRING"
      description = "Payroll service emitting the log."
    }
  }

  label_extractors = {
    "service" = "EXTRACT(resource.labels.service_name)"
  }
}

resource "google_monitoring_alert_policy" "vuln01_ssrf_metadata_or_internal_target" {
  project      = var.project_id
  display_name = "[VULN-01][CRITICAL] SSRF target is metadata/internal endpoint"
  combiner     = "OR"
  enabled      = true

  documentation {
    mime_type = "text/markdown"
    content   = <<-DOC
      ## VULN-01 SSRF detector
      A payroll service log indicates an outbound/requested URL targeted GCP metadata
      (`169.254.169.254` / `metadata.google.internal`) or an internal-only path (`/internal/*`).

      **Why critical:** this pattern matches the confirmed VULN-01 exploit path that leaked
      JWT signing key + DB credentials.

      **Immediate actions:**
      1. Identify source request, principal, tenant, and destination URL.
      2. Block source principal/IP if malicious; confirm WAF rule `vuln01_ssrf_*` fired.
      3. Check for successful metadata token access / secret reads after the event.
      4. Rotate `vuln01-payroll-jwt-signing-key` and `vuln01-payroll-db-credentials` if exfiltration is suspected.
      5. Preserve logs and open incident.
    DOC
  }

  conditions {
    display_name = "VULN-01 SSRF metadata/internal target log match"

    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.vuln01_ssrf_metadata_or_internal_target.name}\" AND resource.type=\"cloud_run_revision\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }

      trigger {
        count = 1
      }
    }
  }

  alert_strategy {
    auto_close = "1800s"
  }

  notification_channels = var.security_alert_notification_channels

  user_labels = {
    finding  = "vuln-01"
    severity = "critical"
    control  = "detect"
  }
}
