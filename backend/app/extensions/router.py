"""
SecureAI Shield — Browser Extensions Security Router
API endpoints for extension inventory, risk analysis, and SOC quarantine.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.database import get_db
from app.models.browser_extension import BrowserExtension
from app.extensions.service import extension_service
from app.auth.dependencies import get_current_user, require_analyst
from app.models.user import User
from app.websocket.manager import ws_manager

router = APIRouter(prefix="/api/extensions", tags=["Browser Extension Security"])


class ExtensionTelemetryIn(BaseModel):
    extension_id: str
    name: str
    version: Optional[str] = "1.0.0"
    publisher: Optional[str] = None
    description: Optional[str] = None
    permissions: List[str] = []
    accessed_domain: Optional[str] = None
    user_id: Optional[int] = None


class QuarantineRequest(BaseModel):
    quarantined: bool = True
    reason: Optional[str] = None


@router.get("/", response_model=List[Dict[str, Any]])
async def list_extensions(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """List all tracked browser extensions across the fleet with risk scores."""
    result = await db.execute(select(BrowserExtension).order_by(desc(BrowserExtension.risk_score)))
    exts = result.scalars().all()
    return [
        {
            "id": e.id,
            "extension_id": e.extension_id,
            "name": e.name,
            "version": e.version,
            "publisher": e.publisher,
            "description": e.description,
            "permissions": e.permissions or [],
            "risk_score": e.risk_score,
            "risk_factors": e.risk_factors or [],
            "is_blocked": e.is_blocked,
            "is_quarantined": e.is_quarantined,
            "accessed_domains": e.accessed_domains or [],
            "user_count": len(e.user_ids or []),
            "threat_intel_matches": e.threat_intel_matches or [],
            "installed_at": e.installed_at.isoformat(),
            "last_seen_at": e.last_seen_at.isoformat(),
        }
        for e in exts
    ]


@router.post("/telemetry", status_code=status.HTTP_201_CREATED)
async def ingest_extension_telemetry(
    data: ExtensionTelemetryIn,
    db: AsyncSession = Depends(get_db),
):
    """Ingest extension heartbeat, permission inspection, or domain access."""
    ext = await extension_service.ingest_telemetry(data.model_dump(), db)
    return {
        "status": "success",
        "extension_id": ext.extension_id,
        "risk_score": ext.risk_score,
        "is_quarantined": ext.is_quarantined,
    }


@router.post("/{extension_id}/quarantine")
async def toggle_quarantine(
    extension_id: str,
    data: QuarantineRequest,
    user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    """Quarantine or un-quarantine an extension fleet-wide."""
    ext = await extension_service.set_quarantine_status(extension_id, data.quarantined, db)
    if not ext:
        raise HTTPException(status_code=404, detail="Extension not found")
    
    # Broadcast to WebSocket
    await ws_manager.send_event("extension_quarantined", {
        "extension_id": ext.extension_id,
        "name": ext.name,
        "is_quarantined": ext.is_quarantined,
        "analyst": user.username,
    })
    return {"status": "success", "extension_id": ext.extension_id, "is_quarantined": ext.is_quarantined}
