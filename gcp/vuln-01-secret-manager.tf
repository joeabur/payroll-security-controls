# security-controls/gcp/vuln-01-secret-manager.tf
# VULN-01 (Critical): migrate JWT signing key + DB creds out of app code into Secret Manager.
# Layer B (GCP) — preventive control (secret isolation + least-privilege access).
#
# Rationale: VULN-01 leaked JWT signing key + DB creds via SSRF to /internal/secret.
# Secrets must not be hard-coded in source, env files, or image layers. Runtime reads from
# Secret Manager using workload identity.

resource "google_project_service" "vuln01_secretmanager_api" {
  project            = var.project_id
  service            = "secretmanager.googleapis.com"
  disable_on_destroy = false
}

# JWT signing key used by payroll API to sign/verify session tokens.
# Secret payload is created/rotated out-of-band (CI/CD or break-glass procedure), NOT in Terraform state.
resource "google_secret_manager_secret" "vuln01_jwt_signing_key" {
  project   = var.project_id
  secret_id = "vuln01-payroll-jwt-signing-key"

  labels = {
    finding    = "vuln-01"
    system     = "payroll"
    data_class = "critical-auth"
    managed_by = "terraform"
  }

  replication {
    auto {}
  }

  depends_on = [google_project_service.vuln01_secretmanager_api]
}

# DB credentials (username/password or connection URI) for payroll DB.
# Prefer Cloud SQL IAM auth where possible; if password auth remains, store only password/DSN here.
resource "google_secret_manager_secret" "vuln01_db_credentials" {
  project   = var.project_id
  secret_id = "vuln01-payroll-db-credentials"

  labels = {
    finding    = "vuln-01"
    system     = "payroll"
    data_class = "critical-db"
    managed_by = "terraform"
  }

  replication {
    auto {}
  }

  depends_on = [google_project_service.vuln01_secretmanager_api]
}

# Least-privilege: runtime service account may READ only these specific secrets.
# No secretmanager.admin, no project-wide accessor, no secret listing beyond granted secrets.
resource "google_secret_manager_secret_iam_member" "vuln01_jwt_signing_key_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.vuln01_jwt_signing_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${var.payroll_runtime_service_account}"
}

resource "google_secret_manager_secret_iam_member" "vuln01_db_credentials_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.vuln01_db_credentials.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${var.payroll_runtime_service_account}"
}

# Optional but recommended: bind a rotation reminder / CMEK / versioning policy via ops process.
# Secret versions are intentionally not managed here to avoid placing secret material in TF state.

output "vuln01_jwt_secret_name" {
  description = "Secret Manager resource name for payroll JWT signing key (inject via Cloud Run --set-secrets)."
  value       = google_secret_manager_secret.vuln01_jwt_signing_key.name
}

output "vuln01_db_secret_name" {
  description = "Secret Manager resource name for payroll DB credentials."
  value       = google_secret_manager_secret.vuln01_db_credentials.name
}
