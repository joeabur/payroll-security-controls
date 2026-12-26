SHELL := /bin/bash

.PHONY: fmt fmt-check validate validate-cloudflare validate-gcp semgrep-validate gitleaks-scan ci-paths

fmt:
	terraform fmt -recursive cloudflare gcp

fmt-check:
	terraform fmt -check -recursive cloudflare gcp

validate-cloudflare:
	cd cloudflare && terraform init -backend=false -input=false >/dev/null && terraform validate

validate-gcp:
	cd gcp && terraform init -backend=false -input=false >/dev/null && terraform validate

validate: fmt-check validate-cloudflare validate-gcp semgrep-validate

semgrep-validate:
	semgrep --validate --config gitlab/semgrep/vuln-01-ssrf-unvalidated-url.yml \
		--config gitlab/semgrep/vuln-02-negative-amount.yml \
		--config gitlab/semgrep/alt-01-missing-object-authz.yml

gitleaks-scan:
	gitleaks detect --source . --config gitlab/gitleaks/.gitleaks.toml --redact --no-git

ci-paths:
	@echo "Default CI test paths (override in service repo CI/CD variables):"
	@echo "  VULN01_SSRF_TEST_PATH=tests/security/test_vuln01_ssrf_image_import.py"
	@echo "  VULN02_AMOUNT_TEST_PATH=tests/security/test_vuln02_transfer_amount.py"
	@echo "  ALT01_AUTHZ_TEST_PATH=tests/security/test_alt01_object_authz.py"
