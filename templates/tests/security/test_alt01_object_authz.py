"""
ALT-01 object-level authorization regression tests (reference template).
Copy/adapt to the service repo at the path configured by ALT01_AUTHZ_TEST_PATH.

Use two distinct authenticated users/tenants. User A must not read or move User B's funds.
"""

import pytest


@pytest.mark.security
def test_account_read_denies_other_tenant_user(api_client, user_a_headers, user_b_account):
    resp = api_client.get(f"/accounts/{user_b_account['id']}", headers=user_a_headers)
    # Prefer 404 to avoid account ID oracle; 403 is acceptable if policy requires.
    assert resp.status_code in (403, 404)


@pytest.mark.security
def test_transfer_denies_from_account_not_owned(api_client, user_a_headers, user_b_account, user_a_account):
    resp = api_client.post(
        "/transfer",
        json={"fromAccount": user_b_account["id"], "toAccount": user_a_account["id"], "amount": 10.00},
        headers=user_a_headers,
    )
    assert resp.status_code in (403, 404)
