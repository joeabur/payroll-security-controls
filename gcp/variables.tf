# security-controls/gcp/variables.tf

variable "project_id" {
  description = "GCP project ID hosting the payroll platform."
  type        = string
}

variable "region" {
  description = "Primary GCP region."
  type        = string
  default     = "africa-south1"
}

variable "payroll_service_name" {
  description = "Cloud Run/GKE workload name for log filters."
  type        = string
  default     = "payroll-api"
}

variable "payroll_runtime_service_account" {
  description = "Email of the payroll runtime service account (Cloud Run/GKE workload identity). Least-privilege principal that may read runtime secrets."
  type        = string
}

variable "security_alert_notification_channels" {
  description = "Cloud Monitoring notification channel IDs for security alerts."
  type        = list(string)
  default     = []
}

variable "log_name" {
  description = "Cloud Logging log name / filter source for app logs."
  type        = string
  default     = "run.googleapis.com%2Fstdout"
}
