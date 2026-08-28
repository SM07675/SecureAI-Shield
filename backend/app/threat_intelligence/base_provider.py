"""
SecureAI Shield — Threat Intelligence Base Provider
Abstract interface for all threat intelligence providers.
"""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from datetime import datetime


class ThreatIntelResult:
    """Normalized threat intelligence result from any provider."""

    def __init__(
        self,
        indicator: str,
        indicator_type: str,
        provider: str,
        malicious: bool = False,
        confidence: float = 0.0,
        reputation_score: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ):
        self.indicator = indicator
        self.indicator_type = indicator_type
        self.provider = provider
        self.malicious = malicious
        self.confidence = min(max(confidence, 0.0), 1.0)
        self.reputation_score = reputation_score
        self.details = details or {}
        self.error = error
        self.queried_at = datetime.utcnow().isoformat()

    def to_dict(self) -> dict:
        return {
            "indicator": self.indicator,
            "type": self.indicator_type,
            "provider": self.provider,
            "malicious": self.malicious,
            "confidence": self.confidence,
            "reputation_score": self.reputation_score,
            "details": self.details,
            "error": self.error,
            "queried_at": self.queried_at,
        }


class BaseThreatIntelProvider(ABC):
    """Abstract interface for threat intelligence providers."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name identifier."""
        pass

    @abstractmethod
    async def lookup_domain(self, domain: str) -> ThreatIntelResult:
        """Look up a domain."""
        pass

    @abstractmethod
    async def lookup_ip(self, ip: str) -> ThreatIntelResult:
        """Look up an IP address."""
        pass

    @abstractmethod
    async def lookup_url(self, url: str) -> ThreatIntelResult:
        """Look up a URL."""
        pass

    @abstractmethod
    async def lookup_hash(self, file_hash: str) -> ThreatIntelResult:
        """Look up a file hash."""
        pass

    @abstractmethod
    def is_configured(self) -> bool:
        """Check if the provider has valid API credentials."""
        pass
