"""
SecureAI Shield — Threat Intelligence Service
Orchestrates all TI providers, normalizes results, and manages caching.
"""

import asyncio
from typing import List, Dict, Any, Optional
from app.threat_intelligence.base_provider import BaseThreatIntelProvider, ThreatIntelResult
from app.threat_intelligence.virustotal import VirusTotalProvider
from app.threat_intelligence.abuseipdb import AbuseIPDBProvider
from app.threat_intelligence.otx import OTXProvider
from app.utils.logger import get_logger

logger = get_logger("threat_intelligence")

# In-memory cache (will be replaced with Redis in production)
_cache: Dict[str, Dict[str, Any]] = {}
CACHE_TTL_SECONDS = 3600  # 1 hour


class ThreatIntelService:
    """Threat intelligence service combining all providers."""

    def __init__(self):
        self.providers: List[BaseThreatIntelProvider] = [
            VirusTotalProvider(),
            AbuseIPDBProvider(),
            OTXProvider(),
        ]

    def get_provider_status(self) -> List[Dict[str, Any]]:
        """Get configuration status of all providers."""
        return [
            {
                "name": p.name,
                "configured": p.is_configured(),
            }
            for p in self.providers
        ]

    async def lookup(self, indicator: str, indicator_type: str) -> Dict[str, Any]:
        """
        Look up an indicator across all configured providers.
        Returns a normalized, merged result.
        """
        cache_key = f"{indicator_type}:{indicator}"
        if cache_key in _cache:
            logger.info(f"Cache hit for {cache_key}")
            return _cache[cache_key]

        # Run lookups in parallel across all configured providers
        lookup_method = f"lookup_{indicator_type}"
        tasks = []
        for provider in self.providers:
            if provider.is_configured() and hasattr(provider, lookup_method):
                method = getattr(provider, lookup_method)
                tasks.append(method(indicator))

        if not tasks:
            return self._no_providers_result(indicator, indicator_type)

        results: List[ThreatIntelResult] = await asyncio.gather(*tasks, return_exceptions=True)

        # Filter out exceptions and errors
        valid_results = []
        errors = []
        for r in results:
            if isinstance(r, Exception):
                errors.append(str(r))
            elif isinstance(r, ThreatIntelResult):
                if r.error:
                    errors.append(f"{r.provider}: {r.error}")
                else:
                    valid_results.append(r)

        # Merge results
        merged = self._merge_results(indicator, indicator_type, valid_results, errors)

        # Cache the result
        _cache[cache_key] = merged

        return merged

    def _merge_results(
        self,
        indicator: str,
        indicator_type: str,
        results: List[ThreatIntelResult],
        errors: List[str],
    ) -> Dict[str, Any]:
        """Merge multiple provider results into a single normalized response."""
        if not results:
            return {
                "indicator": indicator,
                "type": indicator_type,
                "malicious": False,
                "confidence": 0.0,
                "sources": [],
                "source_count": 0,
                "provider_results": [],
                "errors": errors,
            }

        # Consensus-based maliciousness
        malicious_count = sum(1 for r in results if r.malicious)
        total_providers = len(results)
        is_malicious = malicious_count > 0
        avg_confidence = sum(r.confidence for r in results) / total_providers if total_providers > 0 else 0.0

        # If majority says malicious, boost confidence
        if malicious_count >= total_providers / 2:
            avg_confidence = max(avg_confidence, 0.7)

        return {
            "indicator": indicator,
            "type": indicator_type,
            "malicious": is_malicious,
            "confidence": round(avg_confidence, 4),
            "sources": [r.provider for r in results if r.malicious],
            "source_count": total_providers,
            "provider_results": [r.to_dict() for r in results],
            "errors": errors,
        }

    def _no_providers_result(self, indicator: str, indicator_type: str) -> Dict[str, Any]:
        return {
            "indicator": indicator,
            "type": indicator_type,
            "malicious": False,
            "confidence": 0.0,
            "sources": [],
            "source_count": 0,
            "provider_results": [],
            "errors": ["No threat intelligence providers configured"],
        }


# Singleton
threat_intel_service = ThreatIntelService()
