"""
SecureAI Shield — Scan Persistence & Threat Correlation Tests
Validates Section 45, 46, 47, 48 requirements:
1. Every pre-navigation inspection persists a canonical WebsiteScan row.
2. High-risk scans automatically generate correlated Alert and Incident records.
3. Legitimate authentication flows persist without generating false positive alerts.
"""

import asyncio
import pytest
from sqlalchemy import select
from app.gateway.service import gateway_service
from app.database import async_session_factory
from app.models.scan import WebsiteScan
from app.models.alert import Alert
from app.models.incident import Incident


@pytest.mark.asyncio
async def test_scan_persistence_safe_site():
    """A safe navigation persists a WebsiteScan record and generates no alerts."""
    url = "https://accounts.google.com/signin/v2"
    html = """
    <form action="https://accounts.google.com/challenge" method="POST">
        <input type="email" name="identifier">
        <input type="password" name="passwd">
    </form>
    """

    report = await gateway_service.inspect_url(url, html_content=html)
    assert report["decision"] == "SAFE"
    scan_id = report["scan_id"]
    await asyncio.sleep(0.2)

    async with async_session_factory() as session:
        stmt = select(WebsiteScan).where(WebsiteScan.scan_id == scan_id)
        res = await session.execute(stmt)
        record = res.scalar_one_or_none()

        assert record is not None
        assert record.domain == "accounts.google.com"
        assert record.risk_score <= 25.0
        assert record.decision == "SAFE"
        assert record.score_breakdown is not None

        # Verify no alert generated for verified login
        alert_stmt = select(Alert).where(Alert.title.contains("accounts.google.com"))
        alert_res = await session.execute(alert_stmt)
        alerts = alert_res.scalars().all()
        assert len(alerts) == 0


@pytest.mark.asyncio
async def test_scan_persistence_malicious_generates_alert_and_incident():
    """A malicious scan persists and triggers an automated Alert and Incident."""
    url = "https://secure-paypal-verify.xyz/login"

    report = await gateway_service.inspect_url(url)
    assert report["action"] == "BLOCK"
    scan_id = report["scan_id"]
    await asyncio.sleep(0.2)

    async with async_session_factory() as session:
        # Check scan record
        scan_stmt = select(WebsiteScan).where(WebsiteScan.scan_id == scan_id)
        res = await session.execute(scan_stmt)
        record = res.scalar_one_or_none()

        assert record is not None
        assert record.risk_score >= 70.0
        assert record.action == "BLOCK"

        # Check correlated alert
        alert_stmt = select(Alert).where(Alert.title.contains("secure-paypal-verify.xyz"))
        alert_res = await session.execute(alert_stmt)
        alerts = alert_res.scalars().all()
        assert len(alerts) >= 1

        # Check correlated incident
        inc_stmt = select(Incident).where(Incident.title.contains("secure-paypal-verify.xyz"))
        inc_res = await session.execute(inc_stmt)
        incidents = inc_res.scalars().all()
        assert len(incidents) >= 1
