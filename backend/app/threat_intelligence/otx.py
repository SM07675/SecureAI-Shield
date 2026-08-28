"""
SecureAI Shield — AlienVault OTX Provider
Threat intelligence integration with AlienVault OTX DirectConnect API.
"""

import httpx
from app.threat_intelligence.base_provider import BaseThreatIntelProvider, ThreatIntelResult
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("otx")

OTX_BASE_URL = "https://otx.alienvault.com/api/v1"


class OTXProvider(BaseThreatIntelProvider):
    """AlienVault OTX threat intelligence provider."""

    @property
    def name(self) -> str:
        return "otx"

    def is_configured(self) -> bool:
        return bool(settings.OTX_API_KEY)

    def _headers(self) -> dict:
        return {"X-OTX-API-KEY": settings.OTX_API_KEY}

    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        if not self.is_configured():
            return ThreatIntelResult(
                indicator=domain, indicator_type="domain",
                provider=self.name, error="API key not configured"
            )

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{OTX_BASE_URL}/indicators/domain/{domain}/general",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    pulse_count = data.get("pulse_info", {}).get("count", 0)
                    malicious = pulse_count > 0

                    return ThreatIntelResult(
                        indicator=domain,
                        indicator_type="domain",
                        provider=self.name,
                        malicious=malicious,
                        confidence=min(pulse_count / 10, 1.0) if malicious else 0.0,
                        details={
                            "pulse_count": pulse_count,
                            "alexa_rank": data.get("alexa", ""),
                            "whois": data.get("whois", "")[:200] if data.get("whois") else "",
                        },
                    )
                else:
                    return ThreatIntelResult(
                        indicator=domain, indicator_type="domain",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"OTX domain lookup failed: {e}")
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
                    f"{OTX_BASE_URL}/indicators/IPv4/{ip}/general",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    pulse_count = data.get("pulse_info", {}).get("count", 0)

                    return ThreatIntelResult(
                        indicator=ip,
                        indicator_type="ip",
                        provider=self.name,
                        malicious=pulse_count > 0,
                        confidence=min(pulse_count / 10, 1.0) if pulse_count > 0 else 0.0,
                        details={
                            "pulse_count": pulse_count,
                            "country": data.get("country_name", ""),
                            "asn": data.get("asn", ""),
                        },
                    )
                else:
                    return ThreatIntelResult(
                        indicator=ip, indicator_type="ip",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"OTX IP lookup failed: {e}")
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
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"{OTX_BASE_URL}/indicators/url/{url}/general",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    pulse_count = data.get("pulse_info", {}).get("count", 0)

                    return ThreatIntelResult(
                        indicator=url,
                        indicator_type="url",
                        provider=self.name,
                        malicious=pulse_count > 0,
                        confidence=min(pulse_count / 10, 1.0) if pulse_count > 0 else 0.0,
                        details={"pulse_count": pulse_count},
                    )
                else:
                    return ThreatIntelResult(
                        indicator=url, indicator_type="url",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"OTX URL lookup failed: {e}")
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
                    f"{OTX_BASE_URL}/indicators/file/{file_hash}/general",
                    headers=self._headers()
                )
                if resp.status_code == 200:
                    data = resp.json()
                    pulse_count = data.get("pulse_info", {}).get("count", 0)

                    return ThreatIntelResult(
                        indicator=file_hash,
                        indicator_type="hash",
                        provider=self.name,
                        malicious=pulse_count > 0,
                        confidence=min(pulse_count / 10, 1.0) if pulse_count > 0 else 0.0,
                        details={"pulse_count": pulse_count},
                    )
                else:
                    return ThreatIntelResult(
                        indicator=file_hash, indicator_type="hash",
                        provider=self.name, error=f"HTTP {resp.status_code}"
                    )
        except Exception as e:
            logger.error(f"OTX hash lookup failed: {e}")
            return ThreatIntelResult(
                indicator=file_hash, indicator_type="hash",
                provider=self.name, error=str(e)
            )
