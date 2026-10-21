"""
SecureAI Shield — Threat Intelligence Orchestrator & Differential Caching Service
Coordinates all TI providers in parallel, normalizes security evidence, manages differential TTL caching
(24h for malicious, 10m for clean/no-data), enforces circuit breakers, and applies privacy URL sanitization.
"""

import asyncio
import re
import socket
import time
import urllib.parse
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any, Optional, Tuple

from app.threat_intelligence.base_provider import (
    BaseThreatIntelProvider, ThreatIntelResult, ProviderStatus, SecurityEvidence
)
from app.threat_intelligence.virustotal import VirusTotalProvider
from app.threat_intelligence.abuseipdb import AbuseIPDBProvider
from app.threat_intelligence.otx import OTXProvider
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("threat_intelligence")

# Sensitive URL parameters that must never be transmitted to third-party APIs
SENSITIVE_PARAM_NAMES = {
    "token", "auth", "key", "secret", "password", "pass", "pwd",
    "access_token", "session", "session_id", "email", "code", "otp"
}


class ThreatIntelPrivacySanitizer:
    """Pre-flight sanitizer preventing sensitive personal data or tokens from reaching external APIs."""

    @classmethod
    def sanitize_url(cls, url: str) -> str:
        """Convenience method returning only the sanitized URL string."""
        clean_url, _ = cls.sanitize_indicator(url, "url")
        return clean_url

    @staticmethod
    def sanitize_indicator(indicator: str, indicator_type: str) -> Tuple[str, str]:
        """
        Sanitizes and classifies indicators:
        - Removes fragments and sensitive query parameters from URLs
        - Normalizes domain hostnames
        - Detects raw IP vs domain
        """
        indicator = indicator.strip()

        if indicator_type == "url":
            try:
                parsed = urllib.parse.urlparse(indicator)
                if not parsed.scheme or not parsed.netloc:
                    # Treat as domain if malformed URL
                    return parsed.path.lower().split("/")[0], "domain"

                # Check if host is raw IP
                hostname = parsed.hostname or ""
                if ThreatIntelPrivacySanitizer.is_ip_address(hostname):
                    pass

                # Sanitize query parameters
                if parsed.query:
                    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
                    safe_pairs = [
                        (k, "[REDACTED]" if any(s in k.lower() for s in SENSITIVE_PARAM_NAMES) else v)
                        for k, v in pairs
                    ]
                    clean_query = urllib.parse.urlencode(safe_pairs)
                else:
                    clean_query = ""

                clean_url = urllib.parse.urlunparse((
                    parsed.scheme.lower(),
                    parsed.netloc.lower(),
                    parsed.path,
                    "",
                    clean_query,
                    ""
                ))
                return clean_url, "url"
            except Exception:
                return indicator.split("?")[0], "url"

        elif indicator_type in ("domain", "hostname"):
            clean_domain = indicator.lower()
            if "/" in clean_domain:
                clean_domain = clean_domain.split("/")[0]
            if ":" in clean_domain and not ThreatIntelPrivacySanitizer.is_ip_address(clean_domain):
                clean_domain = clean_domain.split(":")[0]

            if ThreatIntelPrivacySanitizer.is_ip_address(clean_domain):
                return clean_domain, "ip"
            return clean_domain, "domain"

        elif indicator_type == "ip":
            clean_ip = indicator.strip()
            return clean_ip, "ip"

        return indicator.strip().lower(), indicator_type

    @staticmethod
    def is_ip_address(text: str) -> bool:
        """Check if string is a valid IPv4 or IPv6 address."""
        try:
            socket.inet_aton(text)
            return True
        except socket.error:
            try:
                socket.inet_pton(socket.AF_INET6, text)
                return True
            except (socket.error, AttributeError):
                return False


# In-memory differential cache: indicator_key -> (expires_at, merged_dict)
_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}

# Circuit breaker tracking
_provider_failures: Dict[str, int] = {}
_provider_tripped_until: Dict[str, float] = {}
_provider_trip_reasons: Dict[str, str] = {}


class ThreatIntelService:
    """Orchestrates all threat intelligence providers in parallel with circuit breaking and differential caching."""

    def __init__(self):
        self.providers: List[BaseThreatIntelProvider] = [
            VirusTotalProvider(),
            AbuseIPDBProvider(),
            OTXProvider(),
        ]
        self.sanitizer = ThreatIntelPrivacySanitizer()

    def get_provider_status(self) -> List[Dict[str, Any]]:
        """List representation of provider status for router and test suite."""
        now = time.time()
        result = []
        for p in self.providers:
            tripped = _provider_tripped_until.get(p.name, 0) > now
            configured = p.is_configured()
            failures = _provider_failures.get(p.name, 0)
            trip_reason = _provider_trip_reasons.get(p.name, "")

            has_live_key = (
                (p.name == "virustotal" and bool(settings.VIRUSTOTAL_API_KEY)) or
                (p.name == "abuseipdb" and bool(settings.ABUSEIPDB_API_KEY)) or
                (p.name == "otx" and bool(settings.OTX_API_KEY))
            )

            # Determine canonical status conforming to Section 11 & Item 2:
            # HEALTHY, DEGRADED, FAILED, RATE_LIMITED, NOT_CONFIGURED, DISABLED
            if not settings.THREAT_INTEL_ENABLED:
                prov_status = "DISABLED"
            elif not has_live_key and not settings.SIMULATION_MODE:
                prov_status = "NOT_CONFIGURED"
            elif tripped and trip_reason == "rate_limited":
                prov_status = "RATE_LIMITED"
            elif tripped:
                prov_status = "FAILED"
            elif failures > 0:
                prov_status = "DEGRADED"
            else:
                prov_status = "HEALTHY"

            mode = "SIMULATED" if (settings.SIMULATION_MODE and not has_live_key) else ("LIVE" if has_live_key else "NOT_CONFIGURED")

            result.append({
                "name": p.name,
                "status": prov_status,
                "configured": configured,
                "consecutive_failures": failures,
                "circuit_tripped": tripped,
                "mode": mode,
            })
        return result

    def get_provider_status_list(self) -> List[Dict[str, Any]]:
        """Alias for get_provider_status."""
        return self.get_provider_status()

    def get_provider_status_dict(self) -> Dict[str, Any]:
        """Dictionary representation of provider status keyed by lowercase provider name."""
        return {
            p["name"].lower(): {
                "status": p["status"],
                "failures": p["consecutive_failures"],
                "configured": p["configured"],
                "mode": p["mode"],
                "circuit_tripped": p["circuit_tripped"],
            }
            for p in self.get_provider_status()
        }

    async def lookup(self, raw_indicator: str, indicator_type: str = "domain") -> Dict[str, Any]:
        """
        Execute parallel, privacy-preserving lookup across all active providers.
        Uses differential TTL caching and circuit breaking.
        """
        if not settings.THREAT_INTEL_ENABLED:
            return self._disabled_result(raw_indicator, indicator_type)

        # 1. Privacy Sanitization & Indicator Normalization
        clean_indicator, actual_type = self.sanitizer.sanitize_indicator(raw_indicator, indicator_type)
        cache_key = f"{actual_type}:{clean_indicator}"
        now = time.time()

        # 2. Check Cache
        if cache_key in _cache:
            expires_at, cached_val = _cache[cache_key]
            if now < expires_at:
                logger.info(f"Threat intelligence cache hit for {cache_key}")
                cached_copy = dict(cached_val)
                cached_copy["cached"] = True
                return cached_copy
            else:
                del _cache[cache_key]

        # 3. Check Database Cache if available
        db_cached = await self._lookup_db_cache(clean_indicator, actual_type)
        if db_cached:
            # Rehydrate in-memory cache
            _cache[cache_key] = (now + settings.CACHE_TTL_NEGATIVE, db_cached)
            return db_cached

        # 4. Filter Active and Untripped Providers
        lookup_method_name = f"lookup_{actual_type}"
        tasks = []
        active_providers = []

        for provider in self.providers:
            # Check Circuit Breaker
            if _provider_tripped_until.get(provider.name, 0) > now:
                logger.warning(f"Provider {provider.name} circuit tripped — skipping in-flight lookup")
                continue

            if provider.is_configured() and hasattr(provider, lookup_method_name):
                method = getattr(provider, lookup_method_name)
                tasks.append(method(clean_indicator))
                active_providers.append(provider.name)

        if not tasks:
            result = self._no_providers_result(clean_indicator, actual_type)
            _cache[cache_key] = (now + settings.CACHE_TTL_NEGATIVE, result)
            return result

        # 5. Parallel Async Execution with Bounded Concurrency
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 6. Parse Results & Manage Circuit Breaker State
        valid_results: List[ThreatIntelResult] = []
        errors: List[str] = []

        for idx, r in enumerate(results):
            prov_name = active_providers[idx] if idx < len(active_providers) else "unknown"

            if isinstance(r, Exception):
                errors.append(f"{prov_name}: {str(r)}")
                _provider_failures[prov_name] = _provider_failures.get(prov_name, 0) + 1
                if _provider_failures[prov_name] >= settings.CIRCUIT_BREAKER_MAX_FAILURES:
                    _provider_tripped_until[prov_name] = now + settings.CIRCUIT_BREAKER_COOLDOWN_SEC
                    _provider_trip_reasons[prov_name] = "failed"
                    logger.warning(f"Circuit breaker tripped for {prov_name} for {settings.CIRCUIT_BREAKER_COOLDOWN_SEC}s")

            elif isinstance(r, ThreatIntelResult):
                if r.status in (ProviderStatus.TIMEOUT, ProviderStatus.NETWORK_ERROR, ProviderStatus.PROVIDER_ERROR):
                    errors.append(f"{r.provider}: {r.error or r.status.value}")
                    _provider_failures[r.provider] = _provider_failures.get(r.provider, 0) + 1
                    if _provider_failures[r.provider] >= settings.CIRCUIT_BREAKER_MAX_FAILURES:
                        _provider_tripped_until[r.provider] = now + settings.CIRCUIT_BREAKER_COOLDOWN_SEC
                        _provider_trip_reasons[r.provider] = "failed"
                elif r.status == ProviderStatus.RATE_LIMITED:
                    errors.append(f"{r.provider}: rate limited")
                    # Trip temporarily for rate limit backoff
                    _provider_tripped_until[r.provider] = now + settings.CIRCUIT_BREAKER_COOLDOWN_SEC
                    _provider_trip_reasons[r.provider] = "rate_limited"
                else:
                    # Successful or clean/no-data query: reset failure count
                    valid_results.append(r)
                    _provider_failures[r.provider] = 0
                    _provider_trip_reasons[r.provider] = ""

        # 7. Merge Normalized Evidence
        merged = self._merge_results(clean_indicator, actual_type, valid_results, errors)

        # 8. Differential Caching (Malicious entries persist longer; clean entries expire faster)
        ttl = settings.CACHE_TTL_POSITIVE if merged.get("malicious") else settings.CACHE_TTL_NEGATIVE
        _cache[cache_key] = (now + ttl, merged)

        # Background DB cache write
        asyncio.create_task(self._write_db_cache(clean_indicator, actual_type, merged, ttl))

        return merged

    def _merge_results(
        self,
        indicator: str,
        indicator_type: str,
        results: List[ThreatIntelResult],
        errors: List[str],
    ) -> Dict[str, Any]:
        """Aggregate evidence from multiple providers into a canonical response."""
        if not results:
            return {
                "indicator": indicator,
                "type": indicator_type,
                "status": "partial" if errors else "no_data",
                "malicious": False,
                "confidence": 0.0,
                "risk_score": 0.0,
                "risk_level": "safe",
                "sources": [],
                "source_count": 0,
                "evidence": [],
                "provider_results": [],
                "errors": errors,
                "cached": False,
            }

        all_evidence: List[Dict[str, Any]] = []
        malicious_sources = []
        total_score_contrib = 0.0
        confidences = []

        for r in results:
            if r.malicious:
                malicious_sources.append(r.provider)
            if r.evidence:
                for ev in r.evidence:
                    ev_dict = ev.to_dict() if hasattr(ev, "to_dict") else ev
                    all_evidence.append(ev_dict)
                    total_score_contrib += ev_dict.get("score_contribution", 0.0)

            if r.confidence > 0:
                confidences.append(r.confidence)

        is_malicious = len(malicious_sources) > 0
        avg_confidence = (sum(confidences) / len(confidences)) if confidences else 0.0

        # High consensus boosts confidence
        if len(malicious_sources) >= 2:
            avg_confidence = max(avg_confidence, 0.88)
            total_score_contrib = max(total_score_contrib, 35.0)

        risk_level = (
            "critical" if total_score_contrib >= 30 else
            "high" if total_score_contrib >= 20 else
            "medium" if is_malicious else "safe"
        )

        return {
            "indicator": indicator,
            "type": indicator_type,
            "status": "completed" if len(results) == len(self.providers) else "partial",
            "malicious": is_malicious,
            "confidence": round(avg_confidence, 4),
            "risk_score": min(round(total_score_contrib, 1), 35.0),
            "risk_level": risk_level,
            "sources": malicious_sources,
            "source_count": len(results),
            "evidence": all_evidence,
            "provider_results": [r.to_dict() for r in results],
            "errors": errors,
            "cached": False,
        }

    def _no_providers_result(self, indicator: str, indicator_type: str) -> Dict[str, Any]:
        return {
            "indicator": indicator,
            "type": indicator_type,
            "status": "unconfigured",
            "malicious": False,
            "confidence": 0.0,
            "risk_score": 0.0,
            "risk_level": "safe",
            "sources": [],
            "source_count": 0,
            "evidence": [],
            "provider_results": [],
            "errors": ["No active threat intelligence providers configured"],
            "cached": False,
        }

    def _disabled_result(self, indicator: str, indicator_type: str) -> Dict[str, Any]:
        return {
            "indicator": indicator,
            "type": indicator_type,
            "status": "disabled",
            "malicious": False,
            "confidence": 0.0,
            "risk_score": 0.0,
            "risk_level": "safe",
            "sources": [],
            "source_count": 0,
            "evidence": [],
            "provider_results": [],
            "errors": ["Threat intelligence subsystem disabled in settings"],
            "cached": False,
        }

    async def _lookup_db_cache(self, indicator: str, indicator_type: str) -> Optional[Dict[str, Any]]:
        """Check database ThreatIntelCache table."""
        try:
            from app.database import async_session_factory
            from app.models.threat_intel import ThreatIntelCache
            from sqlalchemy import select

            async with async_session_factory() as session:
                now_utc = datetime.now(timezone.utc)
                stmt = select(ThreatIntelCache).where(
                    ThreatIntelCache.indicator == indicator,
                    ThreatIntelCache.indicator_type == indicator_type,
                    ThreatIntelCache.expires_at > now_utc,
                ).limit(1)
                result = await session.execute(stmt)
                record = result.scalar_one_or_none()
                if record and record.result:
                    res = dict(record.result)
                    res["cached"] = True
                    return res
        except Exception as e:
            logger.debug(f"DB cache read error (non-fatal): {e}")
        return None

    async def _write_db_cache(self, indicator: str, indicator_type: str, data: Dict[str, Any], ttl_seconds: int):
        """Persist result to ThreatIntelCache table."""
        try:
            from app.database import async_session_factory
            from app.models.threat_intel import ThreatIntelCache
            from sqlalchemy import select

            async with async_session_factory() as session:
                now_utc = datetime.now(timezone.utc)
                expires = now_utc + timedelta(seconds=ttl_seconds)

                stmt = select(ThreatIntelCache).where(
                    ThreatIntelCache.indicator == indicator,
                    ThreatIntelCache.indicator_type == indicator_type,
                ).limit(1)
                res = await session.execute(stmt)
                existing = res.scalar_one_or_none()

                if existing:
                    existing.result = data
                    existing.expires_at = expires
                    existing.cached_at = now_utc
                else:
                    new_entry = ThreatIntelCache(
                        indicator=indicator,
                        indicator_type=indicator_type,
                        provider="orchestrator",
                        result=data,
                        cached_at=now_utc,
                        expires_at=expires,
                    )
                    session.add(new_entry)
                await session.commit()
        except Exception as e:
            logger.debug(f"DB cache write error (non-fatal): {e}")


# Singleton
threat_intel_service = ThreatIntelService()
