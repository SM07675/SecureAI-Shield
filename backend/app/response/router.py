"""
SecureAI Shield — Response Policies Router
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
from app.response.policy_engine import policy_engine, SecurityPolicy
from app.response.service import response_service
from app.auth.dependencies import get_current_user, require_analyst
from app.models.user import User

router = APIRouter(prefix="/api/response", tags=["Incident Response"])


class TriggerResponseRequest(BaseModel):
    risk_score: float
    severity: str
    ti_malicious: Optional[bool] = None
    anomaly_detected: Optional[bool] = None
    domain: Optional[str] = None
    is_simulation: bool = True


@router.get("/policies")
async def list_policies(user: User = Depends(get_current_user)):
    """List all configured response policies."""
    return [
        {
            "id": p.id,
            "name": p.name,
            "conditions": p.conditions,
            "actions": p.actions,
            "is_active": p.is_active,
            "priority": p.priority,
        }
        for p in policy_engine.policies
    ]


@router.post("/trigger")
async def trigger_response(
    data: TriggerResponseRequest,
    user: User = Depends(require_analyst),
):
    """Evaluate event context and execute matching response actions."""
    context = {
        "risk_score": data.risk_score,
        "severity": data.severity,
        "ti_malicious": data.ti_malicious,
        "anomaly_detected": data.anomaly_detected,
        "domain": data.domain,
    }
    return await response_service.process_and_respond(context, is_simulation=data.is_simulation)
