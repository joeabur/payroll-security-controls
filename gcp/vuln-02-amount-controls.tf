# security-controls/gcp/vuln-02-amount-controls.tf
# VULN-02 (Critical): negative amount transfer creates fictitious balance.
# Layer B (GCP) — Cloud Armor backstop + Cloud Logging metric/alert.
#
# Cloud Armor note: standard custom rules cannot inspect JSON request bodies.
# The WAF body-level backstop is enforced at Cloudflare (Layer A). Cloud Armor here
# (1) enforces path/method constraints for transfer endpoints, (2) blocks obvious
# negative-amount attempts in query parameters, and (3) provides defense-in-depth
# policy attachment point. The authoritative app fix is server-side amount > 0 validation.

resource "google_compute_security_policy" "vuln02_transfer_policy" {
  project     = var.project_id
  name        = "vuln02-transfer-amount-policy"
  description = "VULN-02: backstop controls for transfer endpoints (negative/invalid amount)."

  rule {
    action      = "deny(403)"
    priority    = 1000
    description = "VULN-02: Block transfer requests with negative amount in query string (defense-in-depth)."
    match {
      expr {
        expression = <<-EOT
          request.method == "POST" &&
          (request.path.endsWith("/transfer") || request.path.endsWith("/payments") || request.path.endsWith("/payout")) &&
          has(request.query) &&
          request.query.matches("(?i)(^|.*[&])amount=-(\\d+)(\\.\\d+)?($|[&].*)")
        EOT
      }
    }
  }

  rule {
    action      = "deny(403)"
    priority    = 1100
    description = "VULN-02: Block transfer requests with zero amount in query string (defense-in-depth)."
    match {
      expr {
        expression = <<-EOT
          request.method == "POST" &&
          (request.path.endsWith("/transfer") || request.path.endsWith("/payments") || request.path.endsWith("/payout")) &&
          has(request.query) &&
          request.query.matches("(?i)(^|.*[&])amount=0(\\.0+)?($|[&].*)")
        EOT
      }
    }
  }

  # Default rule (required). Allow other traffic; app + Cloudflare enforce primary controls.
  rule {
    action      = "allow"
    priority    = 2147483647
    description = "Default allow (VULN-02 policy is scoped to explicit deny rules above)."
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}

# Log-based metric: amount <= 0 transfer attempts (from app structured logs).
resource "google_logging_metric" "vuln02_non_positive_transfer_amount" {
  project     = var.project_id
  name        = "vuln02_non_positive_transfer_amount"
  description = "VULN-02: Count of transfer events with amount <= 0."

  filter = <<-EOT
    resource.type=("cloud_run_revision" OR "k8s_container" OR "gce_instance")
    jsonPayload.event_type=~"transfer\.(attempt|accepted|completed|failed)"
    (jsonPayload.transfer.amount<=0 OR jsonPayload.amount<=0)
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

# Log-based metric: sender balance increased after transfer (fictitious balance creation).
# NOTE: Cloud Logging filters cannot compare two fields. The application MUST emit
# event_type="transfer.balance_integrity_violation" when new_sender_balance > prior_sender_balance
# (or when amount <= 0 slips past validation). Loki rule compares fields directly (see loki/vuln-02-*).
resource "google_logging_metric" "vuln02_sender_balance_increased" {
  project     = var.project_id
  name        = "vuln02_sender_balance_increased"
  description = "VULN-02: Transfer completed where sender balance increased (app-emitted integrity violation event)."

  filter = <<-EOT
    resource.type=("cloud_run_revision" OR "k8s_container" OR "gce_instance")
    (
      jsonPayload.event_type="transfer.balance_integrity_violation"
      OR (
        jsonPayload.event_type="transfer.completed"
        jsonPayload.transfer.balance_integrity_violation=true
      )
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
  }
}

resource "google_monitoring_alert_policy" "vuln02_non_positive_amount" {
  project      = var.project_id
  display_name = "[VULN-02][CRITICAL] Transfer amount <= 0 observed"
  combiner     = "OR"
  enabled      = true

  documentation {
    mime_type = "text/markdown"
    content   = <<-DOC
      ## VULN-02 negative/zero amount detected
      A transfer event with `amount <= 0` was logged.

      **Immediate actions:**
      1. Identify principal, tenant, source account, destination account, and amount.
      2. Confirm whether the transfer mutated balances (check sender/receiver deltas).
      3. Freeze affected accounts if balance mutation occurred.
      4. Verify Cloudflare/API Shield/WAF rule `vuln02_negative_amount_block` and app validation.
      5. Preserve audit logs and open incident.
    DOC
  }

  conditions {
    display_name = "VULN-02 amount <= 0 log match"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.vuln02_non_positive_transfer_amount.name}\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
      trigger { count = 1 }
    }
  }

  notification_channels = var.security_alert_notification_channels
  alert_strategy { auto_close = "1800s" }
  user_labels = { finding = "vuln-02", severity = "critical", control = "detect" }
}

resource "google_monitoring_alert_policy" "vuln02_sender_balance_increased" {
  project      = var.project_id
  display_name = "[VULN-02][CRITICAL] Sender balance increased after transfer"
  combiner     = "OR"
  enabled      = true

  documentation {
    mime_type = "text/markdown"
    content   = <<-DOC
      ## VULN-02 sender balance integrity anomaly
      A completed transfer resulted in sender `new_balance > prior_balance`.
      This indicates possible negative-amount exploitation or balance logic defect.

      **Immediate actions:**
      1. Freeze affected accounts/tenant.
      2. Identify transfer ID, amount, accounts, and principal.
      3. Reconcile ledger entries and reverse fraudulent credits.
      4. Confirm fix deployment (amount > 0 invariant + DB constraint).
    DOC
  }

  conditions {
    display_name = "VULN-02 sender balance increased"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.vuln02_sender_balance_increased.name}\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
      trigger { count = 1 }
    }
  }

  notification_channels = var.security_alert_notification_channels
  alert_strategy { auto_close = "1800s" }
  user_labels = { finding = "vuln-02", severity = "critical", control = "detect" }
}
