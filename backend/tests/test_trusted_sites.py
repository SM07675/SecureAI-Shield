"""
SecureAI Shield — Tests for Trusted Sites Management & Health API
"""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_list_trusted_sites(client: AsyncClient):
    """Test retrieving system verified identity providers."""
    res = await client.get("/api/trusted-sites")
    assert res.status_code == 200
    data = res.json()
    assert "verified_identity_providers" in data
    assert data["total_verified"] >= 10
    providers = [p["provider"] for p in data["verified_identity_providers"]]
    assert any("Google" in p for p in providers)
    assert any("Microsoft" in p for p in providers)


@pytest.mark.asyncio
async def test_evaluate_url_trust_endpoint(client: AsyncClient):
    """Test public trust evaluation endpoint."""
    res = await client.get(
        "/api/trusted-sites/evaluate",
        params={"url": "https://accounts.google.com/signin/v2"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["trust_level"] == "VERIFIED"
    assert data["is_authenticated_provider"] is True
    assert data["registered_domain"] == "google.com"


@pytest.mark.asyncio
async def test_custom_trusted_site_lifecycle(client: AsyncClient, test_user: dict):
    """Test adding and removing custom trusted domains with auth."""
    headers = {"Authorization": f"Bearer {test_user['token']}"}

    # Add custom trusted domain
    add_res = await client.post(
        "/api/trusted-sites",
        headers=headers,
        json={
            "domain": "internal-portal.corp.net",
            "trust_level": "ORGANIZATION_APPROVED",
            "reason": "Internal ERP SSO",
        },
    )
    assert add_res.status_code == 201
    assert add_res.json()["status"] == "success"

    # Verify listed in custom
    list_res = await client.get("/api/trusted-sites")
    custom_domains = [c["domain"] for c in list_res.json()["custom_trusted_domains"]]
    assert "corp.net" in custom_domains or "internal-portal.corp.net" in custom_domains

    # Delete custom domain
    del_res = await client.delete("/api/trusted-sites/internal-portal.corp.net", headers=headers)
    assert del_res.status_code == 200


@pytest.mark.asyncio
async def test_system_health_endpoint(client: AsyncClient):
    """Test enriched /health status."""
    res = await client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "components" in data
    assert data["components"]["trust_engine"] == "active"
    assert data["components"]["gateway_inspection"] == "active"
