"""
SecureAI Shield — AbuseIPDB Provider
Threat intelligence integration with AbuseIPDB API v2.
Features: Connection pooling, asynchronous DNS resolution for domains/URLs,
bounded timeouts, rate-limiting detection (429), and SecurityEvidence generation.
"""

import asyncio
import socket
import time
import urllib.parse
from typing import Optional, Dict, Any, List
import httpx

from app.threat_intelligence.base_provider import (
    BaseThreatIntelProvider, ThreatIntelResult, ProviderStatus, SecurityEvidence
)
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("abuseipdb")
ABUSEIPDB_BASE_URL = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBProvider(BaseThreatIntelProvider):
    """AbuseIPDB threat intelligence provider with automated domain DNS resolution."""

    @property
    def name(self) -> str:
        return "abuseipdb"

    def is_configured(self) -> bool:
        return bool(settings.ABUSEIPDB_API_KEY) or settings.SIMULATION_MODE

    def _headers(self) -> dict:
        return {
            "Key": settings.ABUSEIPDB_API_KEY,
            "Accept": "application/json"
        }

    def _simulate_result(self, indicator: str, indicator_type: str = "ip") -> ThreatIntelResult:
        is_threat = any(k in indicator.lower() for k in ["185.220.101", "198.51.100", "c2", "malicious", "phish", "paypal", ".xyz", ".top"])
        abuse_score = 92 if is_threat else 0
        total_reports = 45 if is_threat else 0
        evidence_items = []
        if is_threat:
            evidence_items.append(
                SecurityEvidence(
                    source=self.name,
                    category="ip_reputation" if indicator_type == "ip" else "domain_reputation",
                    signal="simulated_abuseipdb_high_abuse_score",
                    detected=True,
                    confidence=0.92,
                    score_contribution=15.0,
                    metadata={"simulated": True, "mode": "SIMULATED", "abuse_confidence_score": abuse_score},
                )
            )
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider=self.name,
            status=ProviderStatus.SUCCESS,
            malicious=is_threat,
            malicious_count=total_reports,
            confidence=0.92 if is_threat else 0.0,
            risk_level="high" if is_threat else "safe",
            evidence=evidence_items,
            latency_ms=10.0,
            details={"simulated": True, "mode": "SIMULATED", "abuse_confidence_score": abuse_score},
        )

    async def lookup_ip(self, ip: str) -> ThreatIntelResult:
        clean_ip = ip.strip()
        if not bool(settings.ABUSEIPDB_API_KEY):
            if settings.SIMULATION_MODE:
                return self._simulate_result(clean_ip)
            return ThreatIntelResult(
                indicator=clean_ip,
                indicator_type="ip",
                provider=self.name,
                status=ProviderStatus.DISABLED,
                error="AbuseIPDB API key not configured",
            )

        start_time = time.perf_counter()
        client = self.get_client(timeout=settings.ABUSEIPDB_TIMEOUT)

        try:
            resp = await client.get(
                f"{ABUSEIPDB_BASE_URL}/check",
                headers=self._headers(),
                params={"ipAddress": clean_ip, "maxAgeInDays": 90, "verbose": "true"}
            )
            duration_ms = (time.perf_counter() - start_time) * 1000

            if resp.status_code == 200:
                data = resp.json().get("data", {})
                abuse_score = data.get("abuseConfidenceScore", 0)
                total_reports = data.get("totalReports", 0)
                is_malicious = abuse_score >= 40
                confidence = round(abuse_score / 100.0, 4)

                risk_level = (
                    "critical" if abuse_score >= 80 else
                    "high" if abuse_score >= 50 else
                    "medium" if abuse_score >= 20 else
                    "low" if abuse_score > 0 else "safe"
                )

                evidence_items: List[SecurityEvidence] = []
                if abuse_score > 0:
                    evidence_items.append(
                        SecurityEvidence(
                            source=self.name,
                            category="ip_reputation",
                            signal="abuseipdb_high_abuse_score" if abuse_score >= 50 else "abuseipdb_suspicious_activity",
                            detected=is_malicious,
                            confidence=confidence,
                            score_contribution=min(abuse_score * 0.35, 35.0),
                            metadata={
                                "abuse_confidence_score": abuse_score,
                                "total_reports": total_reports,
                                "country_code": data.get("countryCode", ""),
                                "isp": data.get("isp", ""),
                                "is_tor": data.get("isTor", False),
                            },
                        )
                    )

                return ThreatIntelResult(
                    indicator=clean_ip,
                    indicator_type="ip",
                    provider=self.name,
                    status=ProviderStatus.SUCCESS,
                    malicious=is_malicious,
                    malicious_count=total_reports if is_malicious else 0,
                    suspicious_count=1 if (20 <= abuse_score < 40) else 0,
                    confidence=confidence,
                    risk_level=risk_level,
                    evidence=evidence_items,
                    reputation_score=max(0, 100 - abuse_score),
                    details={
                        "abuse_confidence_score": abuse_score,
                        "total_reports": total_reports,
                        "country_code": data.get("countryCode", ""),
                        "isp": data.get("isp", ""),
                        "domain": data.get("domain", ""),
                        "is_tor": data.get("isTor", False),
                    },
                    latency_ms=duration_ms,
                )

            elif resp.status_code in (401, 403):
                logger.warning("AbuseIPDB authentication failed — check ABUSEIPDB_API_KEY")
                return ThreatIntelResult(
                    indicator=clean_ip,
                    indicator_type="ip",
                    provider=self.name,
                    status=ProviderStatus.AUTH_ERROR,
                    error="AbuseIPDB authentication failed",
                    latency_ms=duration_ms,
                )
            elif resp.status_code == 429:
                logger.warning("AbuseIPDB rate limit (HTTP 429) hit")
                return ThreatIntelResult(
                    indicator=clean_ip,
                    indicator_type="ip",
                    provider=self.name,
                    status=ProviderStatus.RATE_LIMITED,
                    error="AbuseIPDB daily rate limit exceeded",
                    latency_ms=duration_ms,
                )
            else:
                return ThreatIntelResult(
                    indicator=clean_ip,
                    indicator_type="ip",
                    provider=self.name,
                    status=ProviderStatus.PROVIDER_ERROR,
                    error=f"AbuseIPDB returned HTTP {resp.status_code}",
                    latency_ms=duration_ms,
                )

        except httpx.TimeoutException:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.warning(f"AbuseIPDB timeout for {clean_ip} after {duration_ms:.0f}ms")
            return ThreatIntelResult(
                indicator=clean_ip,
                indicator_type="ip",
                provider=self.name,
                status=ProviderStatus.TIMEOUT,
                error="AbuseIPDB request timed out",
                latency_ms=duration_ms,
            )
        except httpx.NetworkError as ne:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.warning(f"AbuseIPDB network error: {ne}")
            return ThreatIntelResult(
                indicator=clean_ip,
                indicator_type="ip",
                provider=self.name,
                status=ProviderStatus.NETWORK_ERROR,
                error=f"AbuseIPDB network error: {str(ne)}",
                latency_ms=duration_ms,
            )
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.error(f"AbuseIPDB unexpected error: {exc}")
            return ThreatIntelResult(
                indicator=clean_ip,
                indicator_type="ip",
                provider=self.name,
                status=ProviderStatus.PROVIDER_ERROR,
                error=f"AbuseIPDB error: {str(exc)}",
                latency_ms=duration_ms,
            )

    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        """Resolve domain to IPv4 asynchronously and query AbuseIPDB with the resolved host."""
        clean_domain = domain.lower().strip()
        start_time = time.perf_counter()

        if settings.SIMULATION_MODE:
            return self._simulate_result(
                indicator=clean_domain,
                indicator_type="domain",
            )

        try:
            loop = asyncio.get_running_loop()
            addrinfo = await loop.getaddrinfo(clean_domain, None, family=socket.AF_INET)
            if not addrinfo:
                return ThreatIntelResult(
                    indicator=clean_domain,
                    indicator_type="domain",
                    provider=self.name,
                    status=ProviderStatus.NO_DATA,
                    error="Domain could not be resolved to an IP",
                    latency_ms=(time.perf_counter() - start_time) * 1000,
                )

            resolved_ip = addrinfo[0][4][0]
            result = await self.lookup_ip(resolved_ip)
            result.indicator = clean_domain
            result.indicator_type = "domain"
            result.details["resolved_ip"] = resolved_ip
            return result

        except socket.gaierror as ge:
            duration_ms = (time.perf_counter() - start_time) * 1000
            return ThreatIntelResult(
                indicator=clean_domain,
                indicator_type="domain",
                provider=self.name,
                status=ProviderStatus.NO_DATA,
                error=f"DNS resolution failure: {ge}",
                evidence=[],
                latency_ms=duration_ms,
            )
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000
            return ThreatIntelResult(
                indicator=clean_domain,
                indicator_type="domain",
                provider=self.name,
                status=ProviderStatus.PROVIDER_ERROR,
                error=f"Domain lookup via DNS failed: {str(e)}",
                evidence=[],
                latency_ms=duration_ms,
            )

    async def lookup_url(self, url: str) -> ThreatIntelResult:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or url
        return await self.lookup_domain(host)

    async def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        return ThreatIntelResult(
            indicator=file_hash,
            indicator_type="hash",
            provider=self.name,
            status=ProviderStatus.NO_DATA,
            error="Hash lookups are not supported by AbuseIPDB",
        )
