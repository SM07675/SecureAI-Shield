"""
SecureAI Shield — Phishing Detection Router
API endpoints for URL security analysis.
"""

from fastapi import APIRouter, Depends, Request
from app.phishing.schemas import (
    URLAnalysisRequest, URLAnalysisResponse, ModelInfoResponse, BatchURLRequest,
)
from app.phishing.service import PhishingService
from app.phishing.ml_engine import ml_engine
from app.auth.dependencies import get_current_user
from app.utils.rate_limiter import limiter
from app.models.user import User

router = APIRouter(prefix="/api/phishing", tags=["Phishing Detection"])
phishing_service = PhishingService()


@router.post("/analyze", response_model=URLAnalysisResponse)
@limiter.limit("30/minute")
async def analyze_url(
    request: Request,
    data: URLAnalysisRequest,
    user: User = Depends(get_current_user),
):
    """Analyze a URL for phishing and security threats."""
    result = await phishing_service.analyze_url(data.url, data.page_data)
    return result


@router.post("/analyze/quick")
@limiter.limit("60/minute")
async def quick_analyze(
    request: Request,
    data: URLAnalysisRequest,
):
    """Quick URL analysis (no auth required, for extension use)."""
    result = await phishing_service.analyze_url(data.url, data.page_data)
    return {
        "url": result["url"],
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "is_phishing": result["is_phishing"],
        "recommendations": result["recommendations"][:3],
    }


@router.post("/analyze/batch")
@limiter.limit("10/minute")
async def batch_analyze(
    request: Request,
    data: BatchURLRequest,
    user: User = Depends(get_current_user),
):
    """Analyze multiple URLs in batch."""
    results = []
    for url in data.urls:
        result = await phishing_service.analyze_url(url)
        results.append({
            "url": result["url"],
            "risk_score": result["risk_score"],
            "severity": result["severity"],
            "is_phishing": result["is_phishing"],
        })
    return {"results": results, "total": len(results)}


@router.get("/models", response_model=ModelInfoResponse)
async def get_model_info(user: User = Depends(get_current_user)):
    """Get information about loaded ML models."""
    return {"models": ml_engine.get_model_info()}
