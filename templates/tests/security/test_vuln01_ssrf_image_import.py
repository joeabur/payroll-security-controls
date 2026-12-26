"""
VULN-01 SSRF regression tests (reference template).
Copy/adapt to the service repo at the path configured by VULN01_SSRF_TEST_PATH.

These tests MUST fail against the vulnerable implementation and pass after the fix.
Adapt client/setup fixtures to the service's test harness.
"""

import pytest


@pytest.mark.security
def test_image_import_rejects_localhost(api_client, auth_headers):
    resp = api_client.post(
        "/image/import",  # adapt to exact endpoint
        json={"image_url": "http://127.0.0.1/internal/secret"},
        headers=auth_headers,
    )
    assert resp.status_code in (400, 403, 422)
    body = resp.text.lower()
    assert "internal" not in body
    assert "secret" not in body


@pytest.mark.security
def test_image_import_rejects_metadata_ip(api_client, auth_headers):
    resp = api_client.post(
        "/image/import",
        json={"image_url": "http://169.254.169.254/computeMetadata/v1/"},
        headers=auth_headers,
    )
    assert resp.status_code in (400, 403, 422)


@pytest.mark.security
def test_image_import_rejects_internal_path(api_client, auth_headers):
    # Also reject attempts to target internal service paths / non-public hosts.
    resp = api_client.post(
        "/image/import",
        json={"image_url": "http://metadata.google.internal/computeMetadata/v1/"},
        headers=auth_headers,
    )
    assert resp.status_code in (400, 403, 422)
