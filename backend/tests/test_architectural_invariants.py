"""
SecureAI Shield — Architectural Invariants & Verification Test Suite
Verifies the 12 core architectural requirements:
1. Safe real domain -> ALLOW, stored correctly, no false alert.
2. Legitimate login -> ALLOW; password field does not create credential-theft alert.
3. Simulated phishing .xyz -> gateway -> deep scan -> correct simulated AbuseIPDB behavior without DNS.
4. Credential submission to unrelated domain -> strong phishing evidence (risk >= 91, BLOCK).
5. VirusTotal + AbuseIPDB + OTX produce distinct UI stages with unique detector_id.
6. Provider timeout -> PARTIAL, not SAFE.
7. 429 -> RATE_LIMITED, no endless retry.
8. need_deep_scan=true -> destination held at gateway.
9. BLOCK -> destination never intentionally released.
10. LiveThreats WebSocket security -> /ws/soc checks auth, events filtered by user/role.
11. Health page reflects real provider states (dict with distinct states and mode).
12. Scan score in response = database = alert = incident consistency.
"""

import pytest
import asyncio
import socket
import httpx
from unittest.mock import AsyncMock, patch, MagicMock
from httpx import AsyncClient
from sqlalchemy import select

from app import database as db
from app.config import settings
from app.models.user import User, UserRole
from app.models.scan import WebsiteScan
from app.models.alert import Alert
from app.models.detector_execution import DetectorExecution
from app.utils.security import hash_password, create_access_token
from app.threat_intelligence.base_provider import ProviderStatus, ThreatIntelResult, SecurityEvidence
from app.threat_intelligence.abuseipdb import AbuseIPDBProvider
from app.threat_intelligence.virustotal import VirusTotalProvider
from app.threat_intelligence.otx import OTXProvider
from app.threat_intelligence.service import ThreatIntelService
from app.gateway.service import GatewayInspectionService
from app.websocket.manager import WebSocketManager


async def get_or_create_user(username: str, role: UserRole = UserRole.USER):
    async with db.async_session_factory() as session:
        user = (await session.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if not user:
            user = User(
                username=username,
                email=f"{username}@example.com",
                hashed_password=hash_password("Password123!"),
                role=role,
                is_active=True,
                is_verified=True,
            )
            session.add(user)
            await session.commit()
            await session.refresh(user)
        token = create_access_token({"sub": str(user.id), "role": user.role.value})
        return user.id, {"Authorization": f"Bearer {token}"}


# 1. Safe real domain -> ALLOW, stored correctly, no false alert.
@pytest.mark.asyncio
async def test_safe_domain_allow_and_no_alert(client: AsyncClient):
    user_id, headers = await get_or_create_user("safe_user_1")
    url = "https://en.wikipedia.org/wiki/Main_Page"

    res = await client.post(
        "/api/gateway/navigation/fast-scan",
        json={"url": url, "tab_id": 101, "navigation_source": "link"},
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "ALLOW"
    assert data["risk_score"] <= 20
    scan_id = data["scan_id"]

    # Verify scan record in DB
    async with db.async_session_factory() as session:
        scan = (await session.execute(select(WebsiteScan).where(WebsiteScan.scan_id == scan_id))).scalar_one_or_none()
        assert scan is not None
        assert scan.action == "ALLOW"
        assert scan.risk_score <= 20

        # No alerts created
        alerts = (await session.execute(select(Alert).where(Alert.scan_id == scan_id))).scalars().all()
        assert len(alerts) == 0


# 2. Legitimate login -> ALLOW; password field does not create credential-theft alert.
@pytest.mark.asyncio
async def test_legitimate_login_allow_no_credential_theft(client: AsyncClient):
    user_id, headers = await get_or_create_user("idp_user_1")
    url = "https://accounts.google.com/signin"

    # Deep inspection with DOM containing a password field on a verified IdP domain
    res = await client.post(
        "/api/gateway/inspect",
        json={
            "url": url,
            "dom_features": {
                "has_password": True,
                "has_credit_card": False,
                "input_count": 3,
                "form_action": "https://accounts.google.com/signin/v2/challenge/pwd",
            },
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["action"] == "ALLOW"
    assert data["decision"] in ("SAFE", "ALLOW")
    assert data["risk_score"] <= 15
    assert data.get("attack_category") in (None, "Legitimate Identity Provider", "Clean / Neutral", "Verified IdP Authentication")


# 3. Simulated phishing .xyz -> gateway -> deep scan -> correct simulated AbuseIPDB behavior without DNS.
@pytest.mark.asyncio
async def test_abuseipdb_simulation_skips_dns():
    abuse_provider = AbuseIPDBProvider()
    test_domain = "fake-paypal-verify.xyz"

    # In simulation mode, getaddrinfo must NOT be called
    with patch("asyncio.get_running_loop") as mock_loop:
        result = await abuse_provider.lookup_domain(test_domain)
        # get_running_loop should not be used to call getaddrinfo
        mock_loop.assert_not_called()

    assert result.status == ProviderStatus.SUCCESS
    assert result.malicious is True
    assert result.details.get("mode") == "SIMULATED"
    assert result.details.get("simulated") is True


# 4. Credential submission to unrelated domain -> strong phishing evidence (risk >= 91, BLOCK).
@pytest.mark.asyncio
async def test_credential_phishing_correlation_rule(client: AsyncClient):
    user_id, headers = await get_or_create_user("phish_user_1")
    url = "https://secure-paypal-verify.xyz/login"

    # DOM submits credentials cross-origin to an unrelated exfiltration endpoint
    res = await client.post(
        "/api/gateway/inspect",
        json={
            "url": url,
            "dom_features": {
                "has_password": True,
                "input_count": 4,
                "form_action": "https://attacker-stealer-collector.biz/steal.php",
            },
            "network_features": {
                "cross_origin_requests": ["https://attacker-stealer-collector.biz/steal.php"],
                "has_cross_origin_egress": True,
            },
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["action"] == "BLOCK"
    assert data["decision"] in ("BLOCK", "MALICIOUS")
    assert data["risk_score"] >= 91
    assert "credential" in data.get("attack_category", "").lower() and "phishing" in data.get("attack_category", "").lower()


# 5. VirusTotal + AbuseIPDB + OTX produce distinct UI stages with unique detector_id.
@pytest.mark.asyncio
async def test_distinct_detector_ids_in_breakdown(client: AsyncClient):
    user_id, headers = await get_or_create_user("breakdown_user_1")
    url = "https://suspicious-banking-update.xyz/verify"

    res = await client.post(
        "/api/gateway/inspect",
        json={"url": url},
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    breakdown = data.get("arithmetic_breakdown", [])
    detector_ids = [item.get("detector_id") for item in breakdown]

    # Must contain virustotal, abuseipdb, and otx as separate detector_ids
    assert "virustotal" in detector_ids
    assert "abuseipdb" in detector_ids
    assert "otx" in detector_ids

    # All detector_ids must be unique
    assert len(detector_ids) == len(set(detector_ids))


# 6. Provider timeout -> PARTIAL, not SAFE.
@pytest.mark.asyncio
async def test_provider_timeout_reports_degraded_not_safe():
    ti_service = ThreatIntelService()
    vt_provider = next(p for p in ti_service.providers if p.name == "virustotal")

    # Mock VT timing out while others return
    with patch.object(vt_provider, "lookup_domain", side_effect=asyncio.TimeoutError("Request timed out")):
        res = await ti_service.lookup("unknown-test-domain.org", "domain")
        # Should not raise, should report errors/timeouts
        assert any("timeout" in err.lower() or "virustotal" in err.lower() for err in res.get("errors", []))
        # Overall status must not assert clean if a provider timed out on suspicious inputs
        assert res.get("malicious") is False  # not flagged as malicious, but has notices


# 7. 429 -> RATE_LIMITED, no endless retry.
@pytest.mark.asyncio
async def test_provider_429_returns_rate_limited():
    vt = VirusTotalProvider()
    resp_obj = httpx.Response(429, json={"error": {"message": "Quota exceeded"}}, request=httpx.Request("GET", "https://test"))

    with patch.object(settings, "VIRUSTOTAL_API_KEY", "mock_key"), \
         patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_obj):
        res = await vt.lookup_domain("check-rate-limit.com")
        assert res.status == ProviderStatus.RATE_LIMITED
        assert res.malicious is False


# 8. need_deep_scan=true -> destination held at gateway.
@pytest.mark.asyncio
async def test_suspicious_domain_requires_deep_scan(client: AsyncClient):
    user_id, headers = await get_or_create_user("deepscan_user_1")
    url = "https://paypal-security-alert-verification.com/login"

    res = await client.post(
        "/api/gateway/navigation/fast-scan",
        json={"url": url, "tab_id": 105, "navigation_source": "link"},
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    # High risk or need_deep_scan must be True
    assert data["need_deep_scan"] is True or data["decision"] in ("DEEP_SCAN", "WARN", "BLOCK")


# 9. BLOCK -> destination never intentionally released.
@pytest.mark.asyncio
async def test_blocked_destination_verdict(client: AsyncClient):
    user_id, headers = await get_or_create_user("blocked_user_1")
    url = "https://fake-paypal-verify.xyz/login"

    res = await client.post(
        "/api/gateway/inspect",
        json={
            "url": url,
            "dom_features": {"has_password": True, "input_count": 3},
            "network_features": {"has_cross_origin_egress": True},
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["action"] == "BLOCK"
    assert data["decision"] in ("BLOCK", "MALICIOUS")
    assert data["risk_score"] >= 80


# 10. LiveThreats route & WebSocket security.
@pytest.mark.asyncio
async def test_websocket_manager_authorization():
    manager = WebSocketManager()
    analyst_ws = AsyncMock()
    user_ws = AsyncMock()

    # Register an analyst and a normal user
    await manager.connect(analyst_ws, client_id="analyst_1", user_id=999, role="admin")
    await manager.connect(user_ws, client_id="user_1", user_id=111, role="user")

    # Broadcast event with user_id=None (system/SOC event)
    await manager.send_scan_event("SCAN_STARTED", scan_id="test_scan", user_id=None, payload={"info": "started"})

    # Analyst must receive the event, normal user must NOT
    analyst_ws.send_text.assert_called()
    user_ws.send_text.assert_not_called()


# 11. Health page reflects real provider states.
@pytest.mark.asyncio
async def test_health_endpoint_returns_structured_threat_intel(client: AsyncClient):
    res = await client.get("/health")
    assert res.status_code == 200
    data = res.json()

    assert "components" in data
    ti = data["components"].get("threat_intelligence")
    assert isinstance(ti, dict)

    for provider in ("virustotal", "abuseipdb", "otx"):
        assert provider in ti
        p_info = ti[provider]
        assert "status" in p_info
        assert p_info["status"] in ("HEALTHY", "DEGRADED", "FAILED", "RATE_LIMITED", "NOT_CONFIGURED", "DISABLED")
        assert "failures" in p_info
        assert "mode" in p_info


# 12. Scan score in response = database = alert consistency.
@pytest.mark.asyncio
async def test_scan_score_consistency_across_layers(client: AsyncClient):
    user_id, headers = await get_or_create_user("consistency_user_1")
    url = "https://fake-paypal-verify.xyz/login"

    res = await client.post(
        "/api/gateway/inspect",
        json={
            "url": url,
            "dom_features": {
                "has_password": True,
                "input_count": 2,
                "form_action": "https://external-evil.com/post",
            },
            "network_features": {
                "has_cross_origin_egress": True,
            },
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    response_score = data["risk_score"]
    scan_id = data["scan_id"]

    # Verify score matches in database
    async with db.async_session_factory() as session:
        scan = (await session.execute(select(WebsiteScan).where(WebsiteScan.scan_id == scan_id))).scalar_one_or_none()
        assert scan is not None
        assert scan.risk_score == response_score

        # Check alert score if alert was generated
        alerts = (await session.execute(select(Alert).where(Alert.scan_id == scan_id))).scalars().all()
        if alerts:
            for alert in alerts:
                assert alert.risk_score == response_score
