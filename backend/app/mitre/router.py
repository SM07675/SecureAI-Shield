"""
SecureAI Shield — MITRE ATT&CK Matrix Router
"""

from fastapi import APIRouter, Depends
from typing import Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.mitre.service import mitre_service
from app.auth.dependencies import get_current_user
from app.models.user import User

router = APIRouter(prefix="/api/mitre", tags=["MITRE ATT&CK Mapping"])


@router.get("/matrix", response_model=Dict[str, Any])
async def get_mitre_matrix(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get the full MITRE ATT&CK matrix enriched with active platform detections."""
    return await mitre_service.get_matrix_with_active_mappings(db)
