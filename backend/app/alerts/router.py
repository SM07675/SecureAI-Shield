"""
SecureAI Shield — Alerts Service & Router
Alert creation, management, and investigation.
"""

from datetime import datetime, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from app.database import get_db
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.auth.dependencies import get_current_user, require_analyst
from app.models.user import User
from app.websocket.manager import ws_manager
from app.utils.logger import get_logger

logger = get_logger("alerts")
router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


# --- Schemas ---
class AlertCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    severity: str = Field(..., pattern=r"^(safe|low|medium|high|critical)$")
    risk_score: float = Field(0.0, ge=0, le=100)
    detection_method: Optional[str] = None
    evidence: Optional[dict] = None
    ai_explanation: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    ip_address: Optional[str] = None
    user_id: Optional[int] = None


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    feedback: Optional[str] = Field(None, pattern=r"^(TRUE_POSITIVE|FALSE_POSITIVE)$")
    notes: Optional[str] = None


class AlertResponse(BaseModel):
    id: int
    title: str
    severity: str
    status: str
    risk_score: float
    detection_method: Optional[str]
    evidence: Optional[dict]
    ai_explanation: Optional[str]
    domain: Optional[str]
    url: Optional[str]
    ip_address: Optional[str]
    feedback: Optional[str]
    created_at: datetime
    updated_at: datetime
    model_config = {"from_attributes": True}


# --- Routes ---
@router.get("/", response_model=List[AlertResponse])
async def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List alerts with optional filtering."""
    query = select(Alert).order_by(desc(Alert.created_at)).offset(offset).limit(limit)
    if severity:
        query = query.where(Alert.severity == AlertSeverity(severity))
    if status:
        query = query.where(Alert.status == AlertStatus(status))

    result = await db.execute(query)
    return list(result.scalars().all())


@router.post("/", response_model=AlertResponse, status_code=201)
async def create_alert(
    data: AlertCreate,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a new security alert."""
    alert = Alert(
        title=data.title,
        severity=AlertSeverity(data.severity),
        status=AlertStatus.NEW,
        risk_score=data.risk_score,
        detection_method=data.detection_method,
        evidence=data.evidence,
        ai_explanation=data.ai_explanation,
        domain=data.domain,
        url=data.url,
        ip_address=data.ip_address,
        user_id=data.user_id,
    )
    db.add(alert)
    await db.flush()
    await db.refresh(alert)

    # Broadcast to SOC dashboard via WebSocket
    await ws_manager.send_alert({
        "id": alert.id,
        "title": alert.title,
        "severity": data.severity,
        "risk_score": data.risk_score,
        "domain": data.domain,
        "created_at": alert.created_at.isoformat(),
    })

    logger.info(f"Alert created: {alert.id} | {data.severity} | {data.title[:50]}")
    return alert


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get a specific alert by ID."""
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: int,
    data: AlertUpdate,
    user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    """Update alert status or feedback (analysts only)."""
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if data.status:
        alert.status = AlertStatus(data.status)
    if data.feedback:
        alert.feedback = data.feedback
    await db.flush()
    await db.refresh(alert)

    logger.info(f"Alert updated: {alert_id} | status={alert.status}")
    return alert


@router.get("/stats/summary")
async def alert_stats(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get alert statistics for dashboard."""
    total = await db.execute(select(func.count(Alert.id)))
    critical = await db.execute(
        select(func.count(Alert.id)).where(Alert.severity == AlertSeverity.CRITICAL)
    )
    new_alerts = await db.execute(
        select(func.count(Alert.id)).where(Alert.status == AlertStatus.NEW)
    )

    return {
        "total": total.scalar() or 0,
        "critical": critical.scalar() or 0,
        "new": new_alerts.scalar() or 0,
    }
