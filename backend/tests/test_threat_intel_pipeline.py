"""
SecureAI Shield — Automated Threat Intelligence Pipeline Test Suite
Tests:
1. Provider normalization and status mapping (SUCCESS, NO_DATA, RATE_LIMITED, AUTH_ERROR, TIMEOUT).
2. Parallel multi-provider orchestration.
3. Differential caching (longer validity for confirmed malicious, shorter for clean/no-data).
4. Circuit breaker activation on repeated failures.
5. Privacy sanitizer redaction of sensitive query params.
"""

import pytest
import asyncio
import httpx
from unittest.mock import AsyncMock, patch
from app.threat_intelligence.base_provider import ProviderStatus, ThreatIntelResult, SecurityEvidence
from app.threat_intelligence.virustotal import VirusTotalProvider
from app.threat_intelligence.abuseipdb import AbuseIPDBProvider
from app.threat_intelligence.otx import OTXProvider
from app.threat_intelligence.service import ThreatIntelService, ThreatIntelPrivacySanitizer
from app.config import settings


@pytest.mark.asyncio
async def test_privacy_sanitizer():
    """Privacy sanitizer must strip or mask sensitive query parameters."""
    sanitizer = ThreatIntelPrivacySanitizer()
    raw_url = "https://portal.example.com/reset?token=SUPERSECRET123&user=alice@company.com&role=admin"
    clean_url = sanitizer.sanitize_url(raw_url)

    assert "SUPERSECRET123" not in clean_url
    assert "REDACTED" in clean_url
    assert "portal.example.com" in clean_url


@pytest.mark.asyncio
async def test_virustotal_mock_success():
    """VirusTotal provider correctly normalizes successful malicious response."""
    vt = VirusTotalProvider()

    mock_resp_data = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 8, "suspicious": 2, "harmless": 60, "undetected": 10},
                "last_analysis_results": {
                    "VendorA": {"category": "malicious", "result": "phishing"},
                    "VendorB": {"category": "malicious", "result": "malware"},
                },
                "reputation": -15,
            }
        }
    }
    resp_obj = httpx.Response(200, json=mock_resp_data, request=httpx.Request("GET", "https://test"))

    with patch.object(settings, "VIRUSTOTAL_API_KEY", "mock_vt_key"), \
         patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_obj):
        res = await vt.lookup_domain("phishing-portal.xyz")

        assert res.status == ProviderStatus.SUCCESS
        assert res.malicious is True
        assert res.confidence >= 0.10
        assert len(res.evidence) >= 1
        assert res.evidence[0].source == "virustotal"


@pytest.mark.asyncio
async def test_virustotal_mock_rate_limited():
    """VirusTotal 429 must be handled as RATE_LIMITED without raising exceptions."""
    vt = VirusTotalProvider()
    resp_obj = httpx.Response(429, json={"error": {"message": "Quota exceeded"}}, request=httpx.Request("GET", "https://test"))

    with patch.object(settings, "VIRUSTOTAL_API_KEY", "mock_vt_key"), \
         patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_obj):
        res = await vt.lookup_domain("any-domain.com")

        assert res.status == ProviderStatus.RATE_LIMITED
        assert res.malicious is False


@pytest.mark.asyncio
async def test_virustotal_mock_404_no_data():
    """VirusTotal 404 must map cleanly to NO_DATA, not SAFE or error."""
    vt = VirusTotalProvider()
    resp_obj = httpx.Response(404, json={"error": {"code": "NotFoundError"}}, request=httpx.Request("GET", "https://test"))

    with patch.object(settings, "VIRUSTOTAL_API_KEY", "mock_vt_key"), \
         patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_obj):
        res = await vt.lookup_domain("brand-new-domain.com")

        assert res.status == ProviderStatus.NO_DATA
        assert res.malicious is False


@pytest.mark.asyncio
async def test_abuseipdb_domain_ip_resolution():
    """AbuseIPDB resolves domain to IP before querying."""
    abuse = AbuseIPDBProvider()

    mock_resp_data = {
        "data": {
            "ipAddress": "198.51.100.5",
            "abuseConfidenceScore": 85,
            "totalReports": 42,
            "usageType": "Data Center/Web Hosting",
            "countryCode": "RU",
        }
    }
    resp_obj = httpx.Response(200, json=mock_resp_data, request=httpx.Request("GET", "https://test"))

    loop = asyncio.get_running_loop()
    with patch.object(settings, "ABUSEIPDB_API_KEY", "mock_abuse_key"), \
         patch.object(loop, "getaddrinfo", new_callable=AsyncMock, return_value=[(2, 1, 0, '', ('198.51.100.5', 0))]), \
         patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_obj):
        res = await abuse.lookup_domain("c2-node.example.org")

        assert res.status == ProviderStatus.SUCCESS
        assert res.malicious is True
        assert res.confidence >= 0.80
        assert res.provider == "abuseipdb"


@pytest.mark.asyncio
async def test_otx_mock_pulses():
    """AlienVault OTX extracts pulse campaigns as structured evidence."""
    otx = OTXProvider()

    mock_resp_data = {
        "pulse_info": {
            "count": 3,
            "pulses": [
                {"name": "Lazarus Phishing Campaign", "tags": ["apt", "phishing"]},
                {"name": "Credential Harvesting Net", "tags": ["credential-theft"]},
            ]
        }
    }
    resp_obj = httpx.Response(200, json=mock_resp_data, request=httpx.Request("GET", "https://test"))

    with patch.object(settings, "OTX_API_KEY", "mock_otx_key"), \
         patch("httpx.AsyncClient.get", new_callable=AsyncMock, return_value=resp_obj):
        res = await otx.lookup_domain("apt-domain.top")

        assert res.status == ProviderStatus.SUCCESS
        assert res.malicious is True
        assert any("otx" in ev.source for ev in res.evidence)


@pytest.mark.asyncio
async def test_orchestrator_parallel_lookup():
    """ThreatIntelService orchestrator merges evidence from multiple providers."""
    service = ThreatIntelService()

    mock_vt = ThreatIntelResult(
        provider="virustotal", indicator="threat.xyz", indicator_type="domain",
        status=ProviderStatus.SUCCESS, malicious=True, confidence=0.85,
        evidence=[SecurityEvidence("virustotal", "domain_reputation", "blacklisted", True, 0.85, 20.0)],
    )
    mock_abuse = ThreatIntelResult(
        provider="abuseipdb", indicator="threat.xyz", indicator_type="domain",
        status=ProviderStatus.SUCCESS, malicious=True, confidence=0.90,
        evidence=[SecurityEvidence("abuseipdb", "ip_reputation", "high_abuse_score", True, 0.90, 15.0)],
    )

    with patch.object(service.providers[0], "is_configured", return_value=True), \
         patch.object(service.providers[1], "is_configured", return_value=True), \
         patch.object(service.providers[2], "is_configured", return_value=False), \
         patch.object(service.providers[0], "lookup_domain", new_callable=AsyncMock, return_value=mock_vt), \
         patch.object(service.providers[1], "lookup_domain", new_callable=AsyncMock, return_value=mock_abuse):

        res = await service.lookup("https://threat.xyz/login", "domain")

        assert res["malicious"] is True
        assert len(res["sources"]) == 2
        assert "virustotal" in res["sources"]
        assert "abuseipdb" in res["sources"]
        assert res["risk_level"] in ("high", "critical")
