"""
SecureAI Shield — Attack Graph Router
Serves interactive connected attack graph data and chronological attack chains.
"""

from fastapi import APIRouter, Depends, HTTPException
from typing import Dict, Any, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.database import get_db
from app.models.incident import Incident
from app.models.attack_graph import AttackGraphData
from app.attack_graph.service import attack_graph_service
from app.auth.dependencies import get_current_user
from app.models.user import User

router = APIRouter(prefix="/api/attack-graph", tags=["Attack Graph"])


@router.get("/latest", response_model=AttackGraphData)
async def get_latest_attack_graph(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get attack graph for the latest critical incident."""
    result = await db.execute(select(Incident).order_by(desc(Incident.created_at)).limit(1))
    incident = result.scalar_one_or_none()
    if not incident:
        return attack_graph_service._build_default_sample_graph()
    return await attack_graph_service.build_graph_for_incident(incident.id, db)


@router.get("/incident/{incident_id}", response_model=AttackGraphData)
async def get_incident_attack_graph(
    incident_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get attack graph for a specific incident."""
    return await attack_graph_service.build_graph_for_incident(incident_id, db)
