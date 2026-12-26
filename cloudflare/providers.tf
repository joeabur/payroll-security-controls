# security-controls/cloudflare/providers.tf
# Shared Cloudflare provider configuration for payroll-platform edge controls.
# Apply with least-privilege API token (Zone.WAF:Edit, Account.Rulesets:Edit as needed).

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

provider "cloudflare" {
  # Authenticate via CLOUDFLARE_API_TOKEN environment variable.
  # Token scope (least privilege): Zone > WAF > Edit, Zone > Config Rules > Edit.
  # Do NOT hard-code tokens or store them in Terraform state.
}
