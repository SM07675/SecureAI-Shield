"""
SecureAI Shield — VirusTotal Provider
Threat intelligence integration with VirusTotal API v3.
Features: Connection pooling, privacy URL sanitization, bounded timeouts,
explicit ProviderStatus mapping (404 as NO_DATA, 429 as RATE_LIMITED), and SecurityEvidence generation.
"""

import base64
import time
import urllib.parse
from typing import Optional, Dict, Any, List
import httpx

from app.threat_intelligence.base_provider import (
    BaseThreatIntelProvider, ThreatIntelResult, ProviderStatus, SecurityEvidence
)
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("virustotal")
VT_BASE_URL = "https://www.virustotal.com/api/v3"

SENSITIVE_PARAM_NAMES = {
    "token", "auth", "key", "secret", "password", "pass", "pwd",
    "access_token", "session", "session_id", "email", "code", "otp"
}


def sanitize_url_for_vt(raw_url: str) -> str:
    """Strip sensitive query parameters and fragments to protect user privacy before external lookup."""
    try:
        parsed = urllib.parse.urlparse(raw_url)
        if not parsed.query:
            return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
        
        query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        safe_pairs = [
            (k, "[REDACTED]" if any(s in k.lower() for s in SENSITIVE_PARAM_NAMES) else v)
            for k, v in query_pairs
        ]
        safe_query = urllib.parse.urlencode(safe_pairs)
        return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", safe_query, ""))
    except Exception:
        return raw_url.split("?")[0]


class VirusTotalProvider(BaseThreatIntelProvider):
    """VirusTotal API v3 threat intelligence provider with resilient error handling."""

    @property
    def name(self) -> str:
        return "virustotal"

    def is_configured(self) -> bool:
        return bool(settings.VIRUSTOTAL_API_KEY) or settings.SIMULATION_MODE

    def _headers(self) -> dict:
        return {"x-apikey": settings.VIRUSTOTAL_API_KEY, "Accept": "application/json"}

    def _simulate_result(self, indicator: str, indicator_type: str) -> ThreatIntelResult:
        is_threat = any(k in indicator.lower() for k in ["phishing", "paypal", "verify", "c2", "bulletproof", "harvest", ".xyz", ".top", "185.220.101"])
        mal_count = 8 if is_threat else 0
        susp_count = 2 if is_threat else 0
        evidence = []
        if is_threat:
            evidence.append(
                SecurityEvidence(
                    source=self.name,
                    category=f"{indicator_type}_reputation",
                    signal="simulated_vt_malicious_detection",
                    detected=True,
                    confidence=0.88,
                    score_contribution=20.0,
                    metadata={"simulated": True, "engines_flagged": mal_count},
                )
            )
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            provider=self.name,
            status=ProviderStatus.SUCCESS,
            malicious=is_threat,
            malicious_count=mal_count,
            suspicious_count=susp_count,
            confidence=0.88 if is_threat else 0.0,
            risk_level="high" if is_threat else "safe",
            evidence=evidence,
            latency_ms=12.5,
            details={"simulated": True, "mode": "SIMULATED", "reputation": -15 if is_threat else 100},
        )

    async def _execute_request(self, endpoint: str, indicator: str, indicator_type: str) -> ThreatIntelResult:
        if not bool(settings.VIRUSTOTAL_API_KEY):
            if settings.SIMULATION_MODE:
                return self._simulate_result(indicator, indicator_type)
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.NOT_CONFIGURED,
                error="VirusTotal API key not configured",
            )

        start_time = time.perf_counter()
        client = self.get_client(timeout=settings.VT_TIMEOUT)

        try:
            resp = await client.get(f"{VT_BASE_URL}/{endpoint}", headers=self._headers())
            duration_ms = (time.perf_counter() - start_time) * 1000

            if resp.status_code == 200:
                data = resp.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                
                mal_count = stats.get("malicious", 0)
                susp_count = stats.get("suspicious", 0)
                harmless_count = stats.get("harmless", 0)
                undetected_count = stats.get("undetected", 0)
                total = sum(stats.values()) or 1

                malicious = mal_count > 2 or (mal_count + susp_count > 3)
                confidence = round((mal_count + susp_count) / total, 4) if total > 0 else 0.0

                risk_level = (
                    "critical" if mal_count >= 5 else
                    "high" if mal_count >= 2 else
                    "medium" if mal_count > 0 or susp_count >= 2 else
                    "low" if susp_count == 1 else "safe"
                )

                evidence_items: List[SecurityEvidence] = []
                if mal_count > 0 or susp_count > 0:
                    evidence_items.append(
                        SecurityEvidence(
                            source=self.name,
                            category=f"{indicator_type}_reputation",
                            signal=f"vt_{mal_count}_malicious_detections",
                            detected=True,
                            confidence=confidence,
                            score_contribution=min(mal_count * 8.0 + susp_count * 4.0, 35.0),
                            metadata={"stats": stats, "reputation": attrs.get("reputation", 0)},
                        )
                    )

                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.SUCCESS,
                    malicious=malicious,
                    malicious_count=mal_count,
                    suspicious_count=susp_count,
                    confidence=confidence,
                    risk_level=risk_level,
                    evidence=evidence_items,
                    reputation_score=attrs.get("reputation", 0),
                    details={"mode": "LIVE", "analysis_stats": stats, "categories": attrs.get("categories", {})},
                    latency_ms=duration_ms,
                )

            elif resp.status_code == 404:
                # 404 is standard for newly created / unobserved indicators (NOT an exception)
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.NO_DATA,
                    malicious=False,
                    confidence=0.0,
                    risk_level="safe",
                    details={"message": "Indicator not previously observed in VirusTotal dataset"},
                    latency_ms=duration_ms,
                )
            elif resp.status_code in (401, 403):
                logger.warning("VirusTotal authentication failed — check VIRUSTOTAL_API_KEY")
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.AUTH_ERROR,
                    error="VirusTotal authentication failed",
                    latency_ms=duration_ms,
                )
            elif resp.status_code == 429:
                logger.warning("VirusTotal rate limit (HTTP 429) hit")
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.RATE_LIMITED,
                    error="VirusTotal rate limit exceeded",
                    latency_ms=duration_ms,
                )
            else:
                return ThreatIntelResult(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    provider=self.name,
                    status=ProviderStatus.PROVIDER_ERROR,
                    error=f"VirusTotal responded with HTTP {resp.status_code}",
                    latency_ms=duration_ms,
                )

        except httpx.TimeoutException:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.warning(f"VirusTotal timeout for {indicator[:50]} after {duration_ms:.0f}ms")
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.TIMEOUT,
                error="VirusTotal query timed out",
                latency_ms=duration_ms,
            )
        except httpx.NetworkError as ne:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.warning(f"VirusTotal network error: {ne}")
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.NETWORK_ERROR,
                error=f"VirusTotal network error: {str(ne)}",
                latency_ms=duration_ms,
            )
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000
            logger.error(f"VirusTotal unexpected error: {exc}")
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                provider=self.name,
                status=ProviderStatus.PROVIDER_ERROR,
                error=f"VirusTotal error: {str(exc)}",
                latency_ms=duration_ms,
            )

    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        clean_domain = domain.lower().strip()
        return await self._execute_request(f"domains/{clean_domain}", clean_domain, "domain")

    async def lookup_ip(self, ip: str) -> ThreatIntelResult:
        clean_ip = ip.strip()
        return await self._execute_request(f"ip_addresses/{clean_ip}", clean_ip, "ip")

    async def lookup_url(self, url: str) -> ThreatIntelResult:
        sanitized = sanitize_url_for_vt(url)
        url_id = base64.urlsafe_b64encode(sanitized.encode()).decode().rstrip("=")
        return await self._execute_request(f"urls/{url_id}", sanitized, "url")

    async def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        clean_hash = file_hash.strip().lower()
        return await self._execute_request(f"files/{clean_hash}", clean_hash, "hash")
