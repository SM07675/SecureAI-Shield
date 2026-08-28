"""
SecureAI Shield — AbuseIPDB Provider
Threat intelligence integration with AbuseIPDB API v2.
"""

import httpx
from app.threat_intelligence.base_provider import BaseThreatIntelProvider, ThreatIntelResult
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("abuseipdb")

ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBProvider(BaseThreatIntelProvider):
    """AbuseIPDB threat intelligence provider."""

    @property
    def name(self) -> str:
        return "abuseipdb"

    def is_configured(self) -> bool:
        return bool(settings.ABUSEIPDB_API_KEY)

    def _headers(self) -> dict:
        return {
            "Key": settings.ABUSEIPDB_API_KEY,
            "Accept": "application/json"
        }

    async def lookup_ip(self, ip: str) -> ThreatIntelResult:
        if not self.is_configured():
            return ThreatIntelResult(
                indicator=ip, indicator_type="ip",
                provider=self.name, error="API key not configured"
            )

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{ABUSEIPDB_BASE_URL}/check",
                    headers=self._headers(),
                    params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": "true"}
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    abuse_score = data.get("abuseConfidenceScore", 0)
                    total_reports = data.get("totalReports", 0)

                    return ThreatIntelResult(
                        indicator=ip,
                        indicator_type="ip",
                        provider=self.name,
                        malicious=abuse_score > 50,
                        confidence=round(abuse_score / 100, 4),
                        reputation_score=100 - abuse_score,
                        details={
                            "abuse_confidence_score": abuse_score,
                            "total_reports": total_reports,
                            "country_code": data.get("countryCode", ""),
                            "isp": data.get("isp", ""),
                            "domain": data.get("domain", ""),
                            "is_tor": data.get("isTor", False),
                        },
                    )
                else:
                    return ThreatIntelResult(
                        indicator=ip, indicator_type="ip",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"AbuseIPDB lookup failed: {e}")
            return ThreatIntelResult(
                indicator=ip, indicator_type="ip",
                provider=self.name, error=str(e)
            )

    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        """AbuseIPDB primarily handles IPs — return unsupported for domains."""
        return ThreatIntelResult(
            indicator=domain, indicator_type="domain",
            provider=self.name, error="Domain lookup not supported by AbuseIPDB"
        )

    async def lookup_url(self, url: str) -> ThreatIntelResult:
        return ThreatIntelResult(
            indicator=url, indicator_type="url",
            provider=self.name, error="URL lookup not supported by AbuseIPDB"
        )

    async def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        return ThreatIntelResult(
            indicator=file_hash, indicator_type="hash",
            provider=self.name, error="Hash lookup not supported by AbuseIPDB"
        )
