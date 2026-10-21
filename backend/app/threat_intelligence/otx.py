"""
SecureAI Shield — AlienVault OTX Provider
Threat intelligence integration with AlienVault OTX DirectConnect API.
Features: Connection pooling, bounded timeouts, pulse extraction,
explicit ProviderStatus mapping (404 as NO_DATA, 429 as RATE_LIMITED), and SecurityEvidence generation.
"""

import time
import urllib.parse
from typing import Optional, Dict, Any, List
import httpx

from app.threat_intelligence.base_provider import (
    BaseThreatIntelProvider, ThreatIntelResult, ProviderStatus, SecurityEvidence
)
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
        return bool(settings.OTX_API_KEY) or settings.SIMULATION_MODE

    def _headers(self) -> dict:
        return {
            "X-OTX-API-KEY": settings.OTX_API_KEY,
            "Accept": "application/json"
        }

    def _simulate_result(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        is_threat = any(k in indicator.lower() for k in ["phishing", "paypal", "verify", "c2", "bulletproof", "harvest", ".xyz", ".top", "185.220.101"])
        pulse_count = 3 if is_threat else 0
        evidence_items = []
        if is_threat:
            evidence_items.append(
                SecurityEvidence(
                    source=self.name,
                    category=f"{indicator_type}_threat_pulses",
                    signal="simulated_otx_pulses_reported",
                    detected=True,
                    confidence=0.85,
                    score_contribution=15.0,
                    metadata={"simulated": True, "pulse_count": pulse_count, "pulses": ["Simulated Phishing Campaign"]},
                )
            )
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider=self.name,
            status=ProviderStatus.SUCCESS,
            malicious=is_threat,
            malicious_count=pulse_count,
            confidence=0.85 if is_threat else 0.0,
            risk_level="high" if is_threat else "safe",
            evidence=evidence_items,
            latency_ms=8.0,
            details={"simulated": True, "mode": "SIMULATED", "pulse_count": pulse_count},
        )

    async def _execute_request(self, section: str, indicator: str, indicator_type: str) -> ThreatIntelResult:
        if not bool(settings.OTX_API_KEY):
            if settings.SIMULATION_MODE:
                return self._simulate_result(indicator, indicator_type)
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.NOT_CONFIGURED,
                error="AlienVault OTX API key not configured",
            )

        start_time = time.perf_counter()
        client = self.get_client(timeout=settings.OTX_TIMEOUT)

        try:
            resp = await client.get(
                f"{OTX_BASE_URL}/indicators/{section}/{indicator}/general",
                headers=self._headers()
            )
            duration_ms = (time.perf_counter() - start_time) * 1000

            if resp.status_code == 200:
                data = resp.json()
                pulse_info = data.get("pulse_info", {})
                pulse_count = pulse_info.get("count", 0)
                pulses = pulse_info.get("pulses", [])[:5]

                malicious = pulse_count > 0
                confidence = min(max(pulse_count / 10.0, 0.4), 0.95) if malicious else 0.0

                risk_level = (
                    "critical" if pulse_count >= 5 else
                    "high" if pulse_count >= 2 else
                    "medium" if pulse_count == 1 else "safe"
                )

                evidence_items: List[SecurityEvidence] = []
                if pulse_count > 0:
                    pulse_names = [p.get("name", "") for p in pulses if p.get("name")]
                    tags = list(set([tag for p in pulses for tag in p.get("tags", [])]))[:8]
                    evidence_items.append(
                        SecurityEvidence(
                            source=self.name,
                            category=f"{indicator_type}_threat_pulses",
                            signal=f"otx_{pulse_count}_threat_pulses_reported",
                            detected=True,
                            confidence=confidence,
                            score_contribution=min(pulse_count * 10.0, 35.0),
                            metadata={"pulse_count": pulse_count, "pulses": pulse_names, "tags": tags},
                        )
                    )

                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.SUCCESS,
                    malicious=malicious,
                    malicious_count=pulse_count,
                    suspicious_count=0,
                    confidence=confidence,
                    risk_level=risk_level,
                    evidence=evidence_items,
                    reputation_score=max(0, 100 - pulse_count * 15),
                    details={
                        "mode": "LIVE",
                        "pulse_count": pulse_count,
                        "alexa_rank": data.get("alexa", ""),
                        "whois": data.get("whois", "")[:200] if data.get("whois") else "",
                    },
                    latency_ms=duration_ms,
                )

            elif resp.status_code == 404:
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.NO_DATA,
                    malicious=False,
                    confidence=0.0,
                    risk_level="safe",
                    details={"message": "No active threat pulses found in OTX"},
                    latency_ms=duration_ms,
                )
            elif resp.status_code in (401, 403):
                logger.warning("AlienVault OTX authentication failed — check OTX_API_KEY")
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.AUTH_ERROR,
                    error="AlienVault OTX authentication failed",
                    latency_ms=duration_ms,
                )
            elif resp.status_code == 429:
                logger.warning("AlienVault OTX rate limit hit")
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.RATE_LIMITED,
                    error="AlienVault OTX rate limit exceeded",
                    latency_ms=duration_ms,
                )
            else:
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.PROVIDER_ERROR,
                    error=f"OTX returned HTTP {resp.status_code}",
                    latency_ms=duration_ms,
                )

        except httpx.TimeoutException:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.warning(f"OTX timeout for {indicator[:50]} after {duration_ms:.0f}ms")
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.TIMEOUT,
                error="OTX query timed out",
                latency_ms=duration_ms,
            )
        except httpx.NetworkError as ne:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.warning(f"OTX network error: {ne}")
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.NETWORK_ERROR,
                error=f"OTX network error: {str(ne)}",
                latency_ms=duration_ms,
            )
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.error(f"OTX unexpected error: {exc}")
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.PROVIDER_ERROR,
                error=f"OTX error: {str(exc)}",
                latency_ms=duration_ms,
            )

    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        clean_domain = domain.lower().strip()
        return await self._execute_request("domain", clean_domain, "domain")

    async def lookup_ip(self, ip: str) -> ThreatIntelResult:
        clean_ip = ip.strip()
        return await self._execute_request("IPv4", clean_ip, "ip")

    async def lookup_url(self, url: str) -> ThreatIntelResult:
        # Normalize URL scheme & hostname, strip sensitive parameters
        parsed = urllib.parse.urlparse(url)
        clean_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
        return await self._execute_request("url", clean_url, "url")

    async def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        clean_hash = file_hash.strip().lower()
        return await self._execute_request("file", clean_hash, "hash")
