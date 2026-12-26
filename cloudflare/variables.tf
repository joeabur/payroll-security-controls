# security-controls/cloudflare/variables.tf
# Shared inputs for Cloudflare WAF controls.

variable "cloudflare_zone_id" {
  description = "Cloudflare Zone ID for the payroll platform public zone."
  type        = string

  validation {
    condition     = can(regex("^[a-f0-9]{32}$", var.cloudflare_zone_id))
    error_message = "cloudflare_zone_id must be a 32-char hex Cloudflare zone ID."
  }
}

variable "payroll_api_host" {
  description = "Public API hostname (e.g. api.payroll.example.co.ke). Used for host-scoped rule comments/filters where applicable."
  type        = string
}
