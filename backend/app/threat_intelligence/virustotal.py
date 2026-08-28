"""
SecureAI Shield — VirusTotal Provider
Threat intelligence integration with VirusTotal API v3.
"""

import httpx
from typing import Optional
from app.threat_intelligence.base_provider import BaseThreatIntelProvider, ThreatIntelResult
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("virustotal")

VT_BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalProvider(BaseThreatIntelProvider):
    """VirusTotal threat intelligence provider."""

    @property
    def name(self) -> str:
        return "virustotal"

    def is_configured(self) -> bool:
        return bool(settings.VIRUSTOTAL_API_KEY)

    def _headers(self) -> dict:
        return {"x-apikey": settings.VIRUSTOTAL_API_KEY}

    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        if not self.is_configured():
            return ThreatIntelResult(
                indicator=domain, indicator_type="domain",
                provider=self.name, error="API key not configured"
            )

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{VT_BASE_URL}/domains/{domain}",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious_count = stats.get("malicious", 0) + stats.get("suspicious", 0)
                    total = sum(stats.values()) or 1

                    return ThreatIntelResult(
                        indicator=domain,
                        indicator_type="domain",
                        provider=self.name,
                        malicious=malicious_count > 2,
                        confidence=round(malicious_count / total, 4),
                        reputation_score=data.get("data", {}).get("attributes", {}).get("reputation", 0),
                        details={"analysis_stats": stats},
                    )
                else:
                    return ThreatIntelResult(
                        indicator=domain, indicator_type="domain",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"VirusTotal domain lookup failed: {e}")
            return ThreatIntelResult(
                indicator=domain, indicator_type="domain",
                provider=self.name, error=str(e)
            )

    async def lookup_ip(self, ip: str) -> ThreatIntelResult:
        if not self.is_configured():
            return ThreatIntelResult(
                indicator=ip, indicator_type="ip",
                provider=self.name, error="API key not configured"
            )

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{VT_BASE_URL}/ip_addresses/{ip}",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious_count = stats.get("malicious", 0)
                    total = sum(stats.values()) or 1

                    return ThreatIntelResult(
                        indicator=ip,
                        indicator_type="ip",
                        provider=self.name,
                        malicious=malicious_count > 2,
                        confidence=round(malicious_count / total, 4),
                        details={"analysis_stats": stats},
                    )
                else:
                    return ThreatIntelResult(
                        indicator=ip, indicator_type="ip",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"VirusTotal IP lookup failed: {e}")
            return ThreatIntelResult(
                indicator=ip, indicator_type="ip",
                provider=self.name, error=str(e)
            )

    async def lookup_url(self, url: str) -> ThreatIntelResult:
        if not self.is_configured():
            return ThreatIntelResult(
                indicator=url, indicator_type="url",
                provider=self.name, error="API key not configured"
            )

        try:
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{VT_BASE_URL}/urls/{url_id}",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious_count = stats.get("malicious", 0) + stats.get("suspicious", 0)
                    total = sum(stats.values()) or 1

                    return ThreatIntelResult(
                        indicator=url,
                        indicator_type="url",
                        provider=self.name,
                        malicious=malicious_count > 2,
                        confidence=round(malicious_count / total, 4),
                        details={"analysis_stats": stats},
                    )
                else:
                    return ThreatIntelResult(
                        indicator=url, indicator_type="url",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"VirusTotal URL lookup failed: {e}")
            return ThreatIntelResult(
                indicator=url, indicator_type="url",
                provider=self.name, error=str(e)
            )

    async def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        if not self.is_configured():
            return ThreatIntelResult(
                indicator=file_hash, indicator_type="hash",
                provider=self.name, error="API key not configured"
            )

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{VT_BASE_URL}/files/{file_hash}",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    malicious_count = stats.get("malicious", 0)
                    total = sum(stats.values()) or 1

                    return ThreatIntelResult(
                        indicator=file_hash,
                        indicator_type="hash",
                        provider=self.name,
                        malicious=malicious_count > 2,
                        confidence=round(malicious_count / total, 4),
                        details={"analysis_stats": stats},
                    )
                else:
                    return ThreatIntelResult(
                        indicator=file_hash, indicator_type="hash",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"VirusTotal hash lookup failed: {e}")
            return ThreatIntelResult(
                indicator=file_hash, indicator_type="hash",
                provider=self.name, error=str(e)
            )
