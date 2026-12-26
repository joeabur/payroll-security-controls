# security-controls/gcp/providers.tf
# Shared Google provider for payroll-platform security controls.
# Auth: workload identity / ADC (CI) or `gcloud auth application-default login` (local).
# Do not use long-lived service account keys.

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.30"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
