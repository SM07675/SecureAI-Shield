"""
SecureAI Shield — Threat Intelligence Base Provider & Evidence Model
Defines standardized provider interfaces, status enums, and normalized evidence models.
"""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
import httpx


class ProviderStatus(str, Enum):
    SUCCESS = "success"
    NO_DATA = "no_data"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    AUTH_ERROR = "auth_error"
    NETWORK_ERROR = "network_error"
    PROVIDER_ERROR = "provider_error"
    NOT_CONFIGURED = "not_configured"
    DISABLED = "disabled"


class SecurityEvidence:
    """Normalized atomic security evidence signal."""

    def __init__(
        self,
        source: str,
        category: str,
        signal: str,
        detected: bool = False,
        confidence: float = 0.0,
        score_contribution: float = 0.0,
        technique: str = "Threat Intelligence",
        metadata: Optional[Dict[str, Any]] = None,
    ):
        self.source = source
        self.category = category
        self.signal = signal
        self.detected = detected
        self.confidence = min(max(round(confidence, 4), 0.0), 1.0)
        self.score_contribution = round(score_contribution, 1)
        self.technique = technique
        self.metadata = metadata or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "technique": self.technique,
            "category": self.category,
            "signal": self.signal,
            "detected": self.detected,
            "confidence": self.confidence,
            "score_contribution": self.score_contribution,
            "metadata": self.metadata,
        }


class ThreatIntelResult:
    """Normalized threat intelligence result from any provider conforming to Section 11."""

    def __init__(
        self,
        indicator: str,
        indicator_type: str,
        provider: str,
        status: ProviderStatus = ProviderStatus.SUCCESS,
        malicious: bool = False,
        malicious_count: int = 0,
        suspicious_count: int = 0,
        confidence: float = 0.0,
        risk_level: str = "safe",
        evidence: Optional[List[SecurityEvidence]] = None,
        reputation_score: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
        cached: bool = False,
        latency_ms: float = 0.0,
    ):
        self.indicator = indicator
        self.indicator_type = indicator_type
        self.provider = provider
        self.status = status
        self.malicious = malicious
        self.malicious_count = malicious_count
        self.suspicious_count = suspicious_count
        self.confidence = min(max(round(confidence, 4), 0.0), 1.0)
        self.risk_level = risk_level
        self.evidence = evidence or []
        self.reputation_score = reputation_score
        self.details = details or {}
        self.error = error
        self.cached = cached
        self.latency_ms = round(latency_ms, 1)
        self.checked_at = datetime.now(timezone.utc).isoformat()

    @property
    def queried_at(self) -> str:
        """Backwards compatibility alias."""
        return self.checked_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "indicator_type": self.indicator_type,
            "indicator": self.indicator,
            "status": self.status.value if isinstance(self.status, ProviderStatus) else self.status,
            "malicious": self.malicious,
            "malicious_count": self.malicious_count,
            "suspicious_count": self.suspicious_count,
            "confidence": self.confidence,
            "risk_level": self.risk_level,
            "evidence": [e.to_dict() if hasattr(e, "to_dict") else e for e in self.evidence],
            "reputation_score": self.reputation_score,
            "details": self.details,
            "error": self.error,
            "checked_at": self.checked_at,
            "cached": self.cached,
            "latency_ms": self.latency_ms,
        }


class BaseThreatIntelProvider(ABC):
    """Abstract interface for threat intelligence providers with connection management."""

    def __init__(self):
        self._client: Optional[httpx.AsyncClient] = None

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name identifier."""
        pass

    @abstractmethod
    def is_configured(self) -> bool:
        """Check if provider has active API credentials."""
        pass

    def get_client(self, timeout: float = 4.0) -> httpx.AsyncClient:
        """Get or create singleton HTTP client for connection pooling."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=timeout,
                limits=httpx.Limits(max_keepalive_connections=10, max_connections=20)
            )
        return self._client

    async def close(self):
        """Close pooled HTTP connections."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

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

    async def health_check(self) -> Dict[str, Any]:
        """Verify provider availability safely without burning quotas."""
        return {
            "provider": self.name,
            "configured": self.is_configured(),
            "status": "configured" if self.is_configured() else "disabled",
        }
