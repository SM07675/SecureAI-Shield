"""
SecureAI Shield — Threat Intelligence Schemas
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any


class TILookupRequest(BaseModel):
    indicator: str = Field(..., min_length=1, max_length=4096)
    indicator_type: str = Field(..., pattern=r"^(ip|domain|url|hash)$")


class TIProviderResult(BaseModel):
    indicator: str
    type: str
    provider: str
    malicious: bool
    confidence: float
    reputation_score: Optional[int] = None
    details: Dict[str, Any] = {}
    error: Optional[str] = None
    queried_at: str


class TILookupResponse(BaseModel):
    indicator: str
    type: str
    malicious: bool
    confidence: float
    sources: List[str]
    source_count: int
    provider_results: List[Dict[str, Any]]
    errors: List[str]


class TIProviderStatus(BaseModel):
    name: str
    configured: bool
