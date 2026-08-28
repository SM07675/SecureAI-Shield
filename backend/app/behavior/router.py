"""
SecureAI Shield — Behavior Analytics Router
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from app.behavior.service import behavior_service
from app.auth.dependencies import get_current_user, require_analyst
from app.models.user import User

router = APIRouter(prefix="/api/behavior", tags=["Behavior Analytics"])


class BehaviorEvaluationRequest(BaseModel):
    user_id: int
    visits_per_hour: float = Field(15.0, ge=0)
    risky_site_ratio: float = Field(0.0, ge=0, le=1.0)
    failed_logins: int = Field(0, ge=0)
    download_volume_mb: float = Field(0.0, ge=0)
    off_hours_ratio: float = Field(0.0, ge=0, le=1.0)
    repeated_warnings: int = Field(0, ge=0)


@router.post("/evaluate")
async def evaluate_user_behavior(
    data: BehaviorEvaluationRequest,
    user: User = Depends(require_analyst),
):
    """Evaluate user activity vector and return calculated behavioral risk."""
    return behavior_service.analyze_user_activity(
        user_id=data.user_id,
        visits_per_hour=data.visits_per_hour,
        risky_site_ratio=data.risky_site_ratio,
        failed_logins=data.failed_logins,
        download_volume_mb=data.download_volume_mb,
        off_hours_ratio=data.off_hours_ratio,
        repeated_warnings=data.repeated_warnings,
    )
