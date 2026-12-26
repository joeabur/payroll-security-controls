# CI Test Path Mapping (adapt to exact service repo layout)

The blocking CI job (`security:required-regression-tests`) requires three regression tests to exist and pass. Defaults match the vAPI PR-style layout; override via GitLab CI/CD variables to match the **exact service repo layout**.

| Finding | CI variable | Default path | Required test cases |
|---|---|---|---|
| VULN-01 SSRF | `VULN01_SSRF_TEST_PATH` | `tests/security/test_vuln01_ssrf_image_import.py` | `test_image_import_rejects_localhost`, `test_image_import_rejects_metadata_ip`, `test_image_import_rejects_internal_path` |
| VULN-02 Negative amount | `VULN02_AMOUNT_TEST_PATH` | `tests/security/test_vuln02_transfer_amount.py` | `test_transfer_rejects_negative_amount`, `test_transfer_rejects_zero_amount` |
| ALT-01 Object authz | `ALT01_AUTHZ_TEST_PATH` | `tests/security/test_alt01_object_authz.py` | `test_account_read_denies_other_tenant_user`, `test_transfer_denies_from_account_not_owned` |

## How to adapt

1. Locate the equivalent tests in the service repo (or create them from `templates/tests/security/`).
2. Set CI/CD variables in GitLab (Settings > CI/CD > Variables) or in the including `.gitlab-ci.yml`:
   ```yaml
   variables:
     VULN01_SSRF_TEST_PATH: "src/tests/security/test_vuln01_ssrf_image_import.py"
     VULN02_AMOUNT_TEST_PATH: "src/tests/security/test_vuln02_transfer_amount.py"
     ALT01_AUTHZ_TEST_PATH: "src/tests/security/test_alt01_object_authz.py"
   ```
3. Keep the test names/cases intact (or update this mapping and the control matrix).
4. Do not mark the security test job `allow_failure: true`.

Reference templates: `templates/tests/security/`.
