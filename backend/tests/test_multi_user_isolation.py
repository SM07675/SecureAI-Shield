"""
SecureAI Shield - Multi-User Isolation & Canonical Risk Scoring Tests
Validates Section 49, 50:
1. Scans created by User A are inaccessible to User B via /api/me/scans and /api/me/scans/{id}.
2. Trusted and Blocked sites of User A are not shared with User B.
3. Dashboard statistics are user-isolated and generated strictly from user DB records.
4. Canonical risk scoring is consistent across Gateway report, Database, and User APIs.
"""

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from app.database import async_session_factory
from app.models.scan import WebsiteScan
from app.auth.service import AuthService
from app.auth.schemas import UserRegister


async def create_user_headers(username: str, email: str, role: str = "user"):
    async with async_session_factory() as session:
        service = AuthService(session)
        user = await service.register(UserRegister(
            email=email,
            username=username,
            password="Password123!",
            full_name=f"{username.capitalize()} User",
        ))
        if role != "user":
            user.role = role
        await session.commit()
        await session.refresh(user)
        tokens = service.create_tokens(user)
        return {"Authorization": f"Bearer {tokens['access_token']}"}, user.id


@pytest.mark.asyncio
async def test_user_scans_isolation(client: AsyncClient):
    """User A's scans must never be returned to User B."""
    headers_a, user_a_id = await create_user_headers("alice_scan", "alice@example.com")
    headers_b, user_b_id = await create_user_headers("bob_scan", "bob@example.com")

    # User A performs a scan
    scan_res = await client.post(
        "/api/gateway/inspect",
        json={"url": "https://github.com/torvalds"},
        headers=headers_a,
    )
    assert scan_res.status_code == 200
    scan_id = scan_res.json()["scan_id"]
    risk_score = scan_res.json()["risk_score"]

    # User A can see their scan in /api/me/scans
    scans_a = await client.get("/api/me/scans", headers=headers_a)
    assert scans_a.status_code == 200
    items_a = scans_a.json()["items"]
    assert len(items_a) == 1
    assert items_a[0]["scan_id"] == scan_id
    assert items_a[0]["risk_score"] == risk_score

    # User B cannot see User A's scan in /api/me/scans
    scans_b = await client.get("/api/me/scans", headers=headers_b)
    assert scans_b.status_code == 200
    items_b = scans_b.json()["items"]
    assert len(items_b) == 0

    # User A can get scan details
    detail_a = await client.get(f"/api/me/scans/{scan_id}", headers=headers_a)
    assert detail_a.status_code == 200
    assert detail_a.json()["scan_id"] == scan_id

    # User B is forbidden / not found for User A's scan
    detail_b = await client.get(f"/api/me/scans/{scan_id}", headers=headers_b)
    assert detail_b.status_code in [403, 404]


@pytest.mark.asyncio
async def test_user_trusted_sites_isolation(client: AsyncClient):
    """User A's trusted site must not leak to User B."""
    headers_a, _ = await create_user_headers("alice_trust", "alice_trust@example.com")
    headers_b, _ = await create_user_headers("bob_trust", "bob_trust@example.com")

    # User A trusts a domain
    add_res = await client.post(
        "/api/me/trusted-sites",
        json={
            "domain": "internal-tools.example.com",
            "trust_type": "permanent",
            "reason": "Internal corporate dashboard",
        },
        headers=headers_a,
    )
    assert add_res.status_code in [200, 201]
    site_id = add_res.json()["id"]

    # User A sees the trusted site
    trusted_a = await client.get("/api/me/trusted-sites", headers=headers_a)
    assert trusted_a.status_code == 200
    trusted_list_a = trusted_a.json().get("trusted_sites", [])
    assert any(s["domain"] == "internal-tools.example.com" for s in trusted_list_a)

    # User B sees none
    trusted_b = await client.get("/api/me/trusted-sites", headers=headers_b)
    assert trusted_b.status_code == 200
    assert len(trusted_b.json().get("trusted_sites", [])) == 0

    # User B cannot delete User A's trusted site
    del_res = await client.delete(f"/api/me/trusted-sites/{site_id}", headers=headers_b)
    assert del_res.status_code == 404


@pytest.mark.asyncio
async def test_user_dashboard_statistics_isolation(client: AsyncClient):
    """Dashboard metrics reflect only the authenticated user's data."""
    headers_a, _ = await create_user_headers("alice_dash", "alice_dash@example.com")
    headers_b, _ = await create_user_headers("bob_dash", "bob_dash@example.com")

    # User A performs 1 safe scan and 1 malicious scan
    await client.post(
        "/api/gateway/inspect",
        json={"url": "https://accounts.google.com/signin"},
        headers=headers_a,
    )
    await client.post(
        "/api/gateway/inspect",
        json={"url": "https://secure-paypal-verify.xyz/login"},
        headers=headers_a,
    )

    # Check Alice's dashboard
    dash_a = await client.get("/api/me/dashboard", headers=headers_a)
    assert dash_a.status_code == 200
    data_a = dash_a.json()
    assert data_a["today"]["websites_scanned"] == 2
    assert data_a["today"]["threats_blocked"] == 1
    assert len(data_a["recent_activity"]) == 2

    # Check Bob's dashboard (should be completely 0)
    dash_b = await client.get("/api/me/dashboard", headers=headers_b)
    assert dash_b.status_code == 200
    data_b = dash_b.json()
    assert data_b["today"]["websites_scanned"] == 0
    assert data_b["today"]["threats_blocked"] == 0
    assert len(data_b["recent_activity"]) == 0


@pytest.mark.asyncio
async def test_canonical_risk_score_consistency(client: AsyncClient):
    """The risk score returned by inspect, persisted to DB, and returned by /api/me/scans must be identical."""
    headers, _ = await create_user_headers("charlie_canon", "charlie@example.com")

    inspect_res = await client.post(
        "/api/gateway/inspect",
        json={"url": "https://fake-login-sample.online/login"},
        headers=headers,
    )
    assert inspect_res.status_code == 200
    inspect_data = inspect_res.json()
    scan_id = inspect_data["scan_id"]
    canonical_score = inspect_data["risk_score"]
    canonical_action = inspect_data["action"]

    # Verify Database row
    async with async_session_factory() as session:
        stmt = select(WebsiteScan).where(WebsiteScan.scan_id == scan_id)
        res = await session.execute(stmt)
        record = res.scalar_one_or_none()
        assert record is not None
        assert record.risk_score == canonical_score
        assert record.action == canonical_action

    # Verify /api/me/scans/{scan_id}
    detail_res = await client.get(f"/api/me/scans/{scan_id}", headers=headers)
    assert detail_res.status_code == 200
    detail_data = detail_res.json()
    assert detail_data["risk_score"] == canonical_score
    assert detail_data["action"] == canonical_action
    assert "arithmetic_breakdown" in detail_data
    assert len(detail_data["arithmetic_breakdown"]) > 0
