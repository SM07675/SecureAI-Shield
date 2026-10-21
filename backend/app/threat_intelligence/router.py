"""
SecureAI Shield — Threat Intelligence Router
"""

from fastapi import APIRouter, Depends, Request
from typing import List
from app.threat_intelligence.schemas import TILookupRequest, TILookupResponse, TIProviderStatus
from app.threat_intelligence.service import threat_intel_service
from app.auth.dependencies import get_current_user, require_analyst
from app.utils.rate_limiter import limiter
from app.models.user import User

router = APIRouter(prefix="/api/threat-intelligence", tags=["Threat Intelligence"])


@router.post("/lookup", response_model=TILookupResponse)
@limiter.limit("20/minute")
async def lookup_indicator(
    request: Request,
    data: TILookupRequest,
    user: User = Depends(get_current_user),
):
    """Look up a threat indicator across all configured providers."""
    result = await threat_intel_service.lookup(data.indicator, data.indicator_type)
    return result


@router.get("/providers", response_model=List[TIProviderStatus])
async def get_providers(user: User = Depends(get_current_user)):
    """Get the configuration status of all TI providers."""
    return threat_intel_service.get_provider_status_list()
