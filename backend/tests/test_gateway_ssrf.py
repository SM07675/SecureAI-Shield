"""
SecureAI Shield — SSRF Guard & Gateway Pre-Navigation Inspection Tests
Validates Section 93 & 94 requirements:
1. Rejects dangerous URL schemes (file://, ftp://, gopher://, javascript:).
2. Blocks loopback addresses (127.0.0.1, localhost, ::1).
3. Blocks RFC 1918 private subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
4. Blocks cloud metadata endpoints (169.254.169.254, metadata.google.internal).
5. Permits valid public internet HTTP and HTTPS web destinations.
"""

import pytest
from app.gateway.service import SSRFGuard, gateway_service


def test_ssrf_guard_schemes():
    """Only HTTP and HTTPS schemes must be permitted for scanning."""
    assert SSRFGuard.is_safe_url("https://example.com") is True
    assert SSRFGuard.is_safe_url("http://example.com/blog") is True

    assert SSRFGuard.is_safe_url("file:///etc/passwd") is False
    assert SSRFGuard.is_safe_url("ftp://files.example.com") is False
    assert SSRFGuard.is_safe_url("javascript:alert(1)") is False
    assert SSRFGuard.is_safe_url("gopher://internal.lan") is False


def test_ssrf_guard_loopback():
    """Loopback addresses must be blocked immediately."""
    assert SSRFGuard.is_safe_url("http://127.0.0.1:8000/api") is False
    assert SSRFGuard.is_safe_url("http://localhost:3000") is False
    assert SSRFGuard.is_safe_url("https://127.0.0.1/") is False


def test_ssrf_guard_cloud_metadata():
    """Cloud instance metadata services (AWS, GCP, Azure) must be blocked."""
    assert SSRFGuard.is_safe_url("http://169.254.169.254/latest/meta-data/") is False
    assert SSRFGuard.is_safe_url("http://metadata.google.internal/computeMetadata/v1/") is False


def test_ssrf_guard_private_subnets():
    """RFC 1918 private LAN addresses must be blocked."""
    assert SSRFGuard.is_safe_url("http://192.168.1.1/admin") is False
    assert SSRFGuard.is_safe_url("http://10.0.0.5:8080/dashboard") is False
    assert SSRFGuard.is_safe_url("http://172.16.0.100/status") is False


@pytest.mark.asyncio
async def test_gateway_inspect_ssrf_rejection():
    """Gateway service inspect_url must reject SSRF targets with a controlled response."""
    report = await gateway_service.inspect_url("http://169.254.169.254/secret")
    assert report["status"] in ("blocked", "error")
    assert "SSRF" in report.get("recommendation", "") or "Blocked" in report.get("recommendation", "")
