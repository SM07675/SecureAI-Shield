"""
SecureAI Shield — Risk Engine Router & Schemas
"""

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from typing import Dict, List, Any, Optional
from app.risk.engine import risk_engine
from app.auth.dependencies import get_current_user, require_analyst
from app.models.user import User

router = APIRouter(prefix="/api/risk", tags=["Risk Engine"])


class RiskCalculationRequest(BaseModel):
    ml_score: float = Field(0.0, ge=0, le=100)
    ti_score: float = Field(0.0, ge=0, le=100)
    behavior_score: float = Field(0.0, ge=0, le=100)
    website_behavior_score: float = Field(0.0, ge=0, le=100)
    reputation_score: float = Field(0.0, ge=0, le=100)
    rule_score: float = Field(0.0, ge=0, le=100)


class RiskWeightsUpdate(BaseModel):
    weights: Dict[str, float]


@router.post("/calculate")
async def calculate_risk(
    data: RiskCalculationRequest,
    user: User = Depends(get_current_user),
):
    """Calculate composite risk score from individual signals."""
    result = risk_engine.calculate_risk(
        ml_score=data.ml_score,
        ti_score=data.ti_score,
        behavior_score=data.behavior_score,
        website_behavior_score=data.website_behavior_score,
        reputation_score=data.reputation_score,
        rule_score=data.rule_score,
    )
    return result


@router.get("/weights")
async def get_weights(user: User = Depends(get_current_user)):
    """Get current risk engine weights."""
    return {"weights": risk_engine.weights}


@router.put("/weights")
async def update_weights(
    data: RiskWeightsUpdate,
    user: User = Depends(require_analyst),
):
    """Update risk engine weights (SOC analysts and admins only)."""
    try:
        risk_engine.update_weights(data.weights)
        return {"status": "updated", "weights": risk_engine.weights}
    except ValueError as e:
        from fastapi import HTTPException
        raise HTTPException(status_code=400, detail=str(e))
