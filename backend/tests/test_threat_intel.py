"""
Threat Intelligence Tests
"""

import pytest
from app.threat_intelligence.service import ThreatIntelService


@pytest.mark.asyncio
async def test_ti_lookup_fallback():
    service = ThreatIntelService()
    result = await service.lookup("1.2.3.4", "ip")

    assert "indicator" in result
    assert result["indicator"] == "1.2.3.4"
    assert "malicious" in result
    assert "confidence" in result
