"""
SecureAI Shield — Incidents Service & Router
Full incident lifecycle management.
"""

from datetime import datetime, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from app.database import get_db
from app.models.incident import Incident, IncidentStatus
from app.auth.dependencies import get_current_user, require_analyst
from app.models.user import User
from app.websocket.manager import ws_manager
from app.utils.logger import get_logger

logger = get_logger("incidents")
router = APIRouter(prefix="/api/incidents", tags=["Incidents"])


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=500)
    severity: str = Field(..., pattern=r"^(safe|low|medium|high|critical)$")
    description: Optional[str] = None
    affected_user_id: Optional[int] = None
    indicators: Optional[dict] = None
    evidence: Optional[dict] = None
    risk_score: Optional[float] = None
    detection_method: Optional[str] = None


class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    assigned_analyst_id: Optional[int] = None
    notes: Optional[str] = None
    ai_analysis: Optional[str] = None
    response_actions: Optional[list] = None


class TimelineEntry(BaseModel):
    timestamp: str
    action: str
    user: Optional[str] = None
    details: Optional[str] = None


class IncidentResponse(BaseModel):
    id: int
    title: str
    severity: str
    status: str
    description: Optional[str]
    affected_user_id: Optional[int]
    assigned_analyst_id: Optional[int]
    indicators: Optional[dict]
    evidence: Optional[dict]
    timeline: Optional[list]
    ai_analysis: Optional[str]
    response_actions: Optional[list]
    notes: Optional[str]
    risk_score: Optional[float]
    detection_method: Optional[str]
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime]
    model_config = {"from_attributes": True}


@router.get("/", response_model=List[IncidentResponse])
async def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List incidents with optional filtering."""
    query = select(Incident).order_by(desc(Incident.created_at)).offset(offset).limit(limit)
    if status:
        query = query.where(Incident.status == IncidentStatus(status))
    if severity:
        query = query.where(Incident.severity == severity)
    result = await db.execute(query)
    return list(result.scalars().all())


@router.post("/", response_model=IncidentResponse, status_code=201)
async def create_incident(
    data: IncidentCreate,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Create a new security incident."""
    now = datetime.now(timezone.utc)
    incident = Incident(
        title=data.title,
        severity=data.severity,
        status=IncidentStatus.NEW,
        description=data.description,
        affected_user_id=data.affected_user_id,
        indicators=data.indicators,
        evidence=data.evidence,
        risk_score=data.risk_score,
        detection_method=data.detection_method,
        timeline=[{
            "timestamp": now.isoformat(),
            "action": "Incident created",
            "user": user.username,
        }],
    )
    db.add(incident)
    await db.flush()
    await db.refresh(incident)

    await ws_manager.send_incident_update({
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity,
        "status": "new",
        "created_at": incident.created_at.isoformat(),
    })

    logger.info(f"Incident created: {incident.id} | {data.severity} | {data.title[:50]}")
    return incident


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(
    incident_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get incident details."""
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.patch("/{incident_id}", response_model=IncidentResponse)
async def update_incident(
    incident_id: int,
    data: IncidentUpdate,
    user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    """Update incident (analysts only)."""
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    now = datetime.now(timezone.utc)
    timeline = incident.timeline or []

    if data.status:
        old_status = incident.status
        incident.status = IncidentStatus(data.status)
        timeline.append({
            "timestamp": now.isoformat(),
            "action": f"Status changed: {old_status} → {data.status}",
            "user": user.username,
        })
        if data.status in ("resolved", "false_positive"):
            incident.resolved_at = now

    if data.assigned_analyst_id is not None:
        incident.assigned_analyst_id = data.assigned_analyst_id
        timeline.append({
            "timestamp": now.isoformat(),
            "action": f"Assigned to analyst {data.assigned_analyst_id}",
            "user": user.username,
        })

    if data.notes:
        incident.notes = data.notes
        timeline.append({
            "timestamp": now.isoformat(),
            "action": "Notes updated",
            "user": user.username,
        })

    if data.ai_analysis:
        incident.ai_analysis = data.ai_analysis

    if data.response_actions:
        incident.response_actions = data.response_actions

    incident.timeline = timeline
    await db.flush()
    await db.refresh(incident)

    await ws_manager.send_incident_update({
        "id": incident.id,
        "status": incident.status.value,
        "updated_at": incident.updated_at.isoformat(),
    })

    logger.info(f"Incident updated: {incident_id} | status={incident.status}")
    return incident


@router.get("/stats/summary")
async def incident_stats(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get incident statistics."""
    total = await db.execute(select(func.count(Incident.id)))
    active = await db.execute(
        select(func.count(Incident.id)).where(
            Incident.status.in_([IncidentStatus.NEW, IncidentStatus.INVESTIGATING])
        )
    )
    return {
        "total": total.scalar() or 0,
        "active": active.scalar() or 0,
    }
