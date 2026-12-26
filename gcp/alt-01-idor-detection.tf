# security-controls/gcp/alt-01-idor-detection.tf
# ALT-01 (Critical): IDOR / broken object-level authz on account-read and transfer endpoints.
# Layer B (GCP) — detective controls.
#
# IMPORTANT: These alerts do NOT fix authorization. The authoritative fix is server-side
# ownership enforcement (subject owns account/fromAccount; tenant boundary) on every request.

# Metric: account-read/lookup events (volume signal for enumeration).
resource "google_logging_metric" "alt01_account_read_volume" {
  project     = var.project_id
  name        = "alt01_account_read_volume"
  description = "ALT-01: Count of account read/lookup events by principal (enumeration volume signal)."

  filter = <<-EOT
    resource.type=("cloud_run_revision" OR "k8s_container" OR "gce_instance")
    jsonPayload.event_type=~"account\.(read|lookup|transfer\.source)"
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
    labels {
      key         = "principal_id"
      value_type  = "STRING"
      description = "Authenticated principal ID."
    }
    labels {
      key         = "tenant_id"
      value_type  = "STRING"
      description = "Tenant ID."
    }
  }

  label_extractors = {
    "principal_id" = "EXTRACT(jsonPayload.auth.principal_id)"
    "tenant_id"    = "EXTRACT(jsonPayload.auth.tenant_id)"
  }
}

# Metric: explicit enumeration/IDOR suspicion event emitted by app or log processor.
# App should emit when one principal accesses >N distinct account IDs in a window or sequential IDs.
resource "google_logging_metric" "alt01_enumeration_suspected" {
  project     = var.project_id
  name        = "alt01_enumeration_suspected"
  description = "ALT-01: Explicit enumeration/IDOR suspicion event (>N distinct account IDs or sequential access)."

  filter = <<-EOT
    resource.type=("cloud_run_revision" OR "k8s_container" OR "gce_instance")
    (
      jsonPayload.event_type="account.enumeration_suspected"
      OR jsonPayload.security_signal="idor_enumeration"
    )
  EOT

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
    unit        = "1"
    labels {
      key         = "principal_id"
      value_type  = "STRING"
      description = "Authenticated principal ID."
    }
  }

  label_extractors = {
    "principal_id" = "EXTRACT(jsonPayload.auth.principal_id)"
  }
}

resource "google_monitoring_alert_policy" "alt01_enumeration_suspected" {
  project      = var.project_id
  display_name = "[ALT-01][CRITICAL] Account ID enumeration / IDOR suspected"
  combiner     = "OR"
  enabled      = true

  documentation {
    mime_type = "text/markdown"
    content   = <<-DOC
      ## ALT-01 IDOR/enumeration suspected
      An `account.enumeration_suspected` (or `idor_enumeration`) event was logged.
      Expected trigger conditions (app/SIEM): one principal reading >N distinct account IDs
      in a time window, or sequential/numeric account ID access.

      **Immediate actions:**
      1. Identify principal, tenant, source IP, and accessed account IDs.
      2. Confirm whether accessed accounts belonged to the principal/tenant.
      3. If unauthorized access occurred: contain (revoke sessions/block principal), assess data exposure.
      4. Verify object-level authz fix is deployed on account-read and transfer endpoints.
      5. Preserve logs and open incident.
    DOC
  }

  conditions {
    display_name = "ALT-01 enumeration suspicion event"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.alt01_enumeration_suspected.name}\""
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
  user_labels = { finding = "alt-01", severity = "critical", control = "detect" }
}

resource "google_monitoring_alert_policy" "alt01_high_volume_account_reads" {
  project      = var.project_id
  display_name = "[ALT-01][HIGH] High-volume account reads by one principal"
  combiner     = "OR"
  enabled      = true

  documentation {
    mime_type = "text/markdown"
    content   = <<-DOC
      ## ALT-01 high-volume account reads
      A single principal generated a high volume of account read/lookup events.
      This is a proxy for sequential ID enumeration where distinct-count metrics are unavailable.

      **Immediate actions:**
      1. Review accessed account IDs for distinct-count and sequential patterns (see Loki rule).
      2. Confirm ownership checks on account-read/transfer endpoints.
      3. Rate-limit or block offending principal/IP.
    DOC
  }

  conditions {
    display_name = "ALT-01 >100 account reads per principal per 10m"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.alt01_account_read_volume.name}\""
      comparison      = "COMPARISON_GT"
      threshold_value = 100
      duration        = "0s"
      aggregations {
        alignment_period     = "600s"
        per_series_aligner   = "ALIGN_SUM"
        cross_series_reducer = "REDUCE_SUM"
        group_by_fields      = ["metric.label.principal_id"]
      }
      trigger { count = 1 }
    }
  }

  notification_channels = var.security_alert_notification_channels
  alert_strategy { auto_close = "1800s" }
  user_labels = { finding = "alt-01", severity = "high", control = "detect" }
}
