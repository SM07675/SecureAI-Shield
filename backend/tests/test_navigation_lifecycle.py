"""
Tests for navigation lifecycle, fast baseline vs deep scan, and detector execution persistence.
"""

import pytest
from httpx import AsyncClient
from app.models.user import User, UserRole
from app.utils.security import hash_password, create_access_token
from app import database as db
from sqlalchemy import select
from app.models.scan import WebsiteScan
from app.models.detector_execution import DetectorExecution


async def create_test_user(username: str, email: str):
    async with db.async_session_factory() as session:
        existing = (await session.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if existing:
            return existing.id, {"Authorization": f"Bearer {create_access_token({'sub': str(existing.id), 'role': existing.role.value})}"}
        user = User(
            username=username,
            email=email,
            hashed_password=hash_password("Password123!"),
            role=UserRole.USER,
            is_active=True,
            is_verified=True,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
        token = create_access_token({"sub": str(user.id), "role": user.role.value})
        return user.id, {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_navigation_start_creates_persistent_scan(client: AsyncClient):
    """Calling /api/gateway/navigation/start must create a persistent scan with status STARTED."""
    user_id, headers = await create_test_user("nav_user_1", "nav1@example.com")

    res = await client.post(
        "/api/gateway/navigation/start",
        json={
            "url": "https://en.wikipedia.org/wiki/Computer_security",
            "tab_id": 42,
            "navigation_id": "nav-test-123",
            "navigation_source": "link",
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    scan_id = data["scan_id"]
    assert data["status"] == "STARTED"

    # Verify directly in database
    async with db.async_session_factory() as session:
        scan = (await session.execute(select(WebsiteScan).where(WebsiteScan.scan_id == scan_id))).scalar_one_or_none()
        assert scan is not None
        assert scan.user_id == user_id
        assert scan.scan_status == "STARTED"
        assert scan.domain == "en.wikipedia.org"
        assert scan.tab_id == 42


@pytest.mark.asyncio
async def test_fast_scan_safe_site_completes_with_allow(client: AsyncClient):
    """Fast baseline scan on a safe site executes <50ms checks, creates detector executions, and completes as ALLOW."""
    user_id, headers = await create_test_user("nav_user_2", "nav2@example.com")

    res = await client.post(
        "/api/gateway/navigation/fast-scan",
        json={
            "url": "https://github.com/torvalds/linux",
            "tab_id": 43,
            "navigation_source": "typed",
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "ALLOW"
    assert data["need_deep_scan"] is False
    assert data["scan_status"] == "COMPLETED"
    scan_id = data["scan_id"]

    # Verify detector executions exist in database
    async with db.async_session_factory() as session:
        execs = (await session.execute(
            select(DetectorExecution).where(DetectorExecution.scan_id == scan_id)
        )).scalars().all()
        assert len(execs) >= 4
        detector_names = [e.detector_name for e in execs]
        assert "SSRF Guard" in detector_names
        assert "Domain Trust" in detector_names
        assert "XGBoost" in detector_names
        assert "Transformer" in detector_names
        for e in execs:
            assert e.status.value == "SUCCESS"
            assert e.user_id == user_id


@pytest.mark.asyncio
async def test_get_scan_detectors_endpoint(client: AsyncClient):
    """Endpoints /api/gateway/scans/{scan_id}/detectors and /api/me/scans/{scan_id} must return detector executions."""
    user_id, headers = await create_test_user("nav_user_3", "nav3@example.com")

    fast_res = await client.post(
        "/api/gateway/navigation/fast-scan",
        json={"url": "https://stackoverflow.com/questions", "tab_id": 44},
        headers=headers,
    )
    assert fast_res.status_code == 200
    scan_id = fast_res.json()["scan_id"]

    # Retrieve detectors via gateway endpoint
    det_res = await client.get(f"/api/gateway/scans/{scan_id}/detectors", headers=headers)
    assert det_res.status_code == 200
    detectors = det_res.json()
    assert len(detectors) >= 4
    assert any(d["detector_name"] == "XGBoost" for d in detectors)

    # Retrieve via /api/me/scans/{scan_id}
    me_res = await client.get(f"/api/me/scans/{scan_id}", headers=headers)
    assert me_res.status_code == 200
    me_data = me_res.json()
    assert "detector_executions" in me_data
    assert len(me_data["detector_executions"]) >= 4
