"""
VULN-02 negative-amount transfer regression tests (reference template).
Copy/adapt to the service repo at the path configured by VULN02_AMOUNT_TEST_PATH.
"""

import pytest


@pytest.mark.security
def test_transfer_rejects_negative_amount(api_client, auth_headers, owned_account, other_account):
    before = api_client.get(f"/accounts/{owned_account['id']}", headers=auth_headers).json()
    resp = api_client.post(
        "/transfer",  # adapt to exact endpoint
        json={"fromAccount": owned_account["id"], "toAccount": other_account["id"], "amount": -100},
        headers=auth_headers,
    )
    assert resp.status_code in (400, 403, 422)
    after = api_client.get(f"/accounts/{owned_account['id']}", headers=auth_headers).json()
    assert after["balance"] == before["balance"]


@pytest.mark.security
def test_transfer_rejects_zero_amount(api_client, auth_headers, owned_account, other_account):
    resp = api_client.post(
        "/transfer",
        json={"fromAccount": owned_account["id"], "toAccount": other_account["id"], "amount": 0},
        headers=auth_headers,
    )
    assert resp.status_code in (400, 403, 422)
