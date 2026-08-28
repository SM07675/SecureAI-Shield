"""
SecureAI Shield — SIEM / IDS Ingestion Webhook Router
"""

from fastapi import APIRouter, Depends, Request
from typing import Dict, Any
from app.integrations.adapters import SIEMAdapter
from app.websocket.manager import ws_manager
from app.utils.logger import get_logger

logger = get_logger("integrations_router")
router = APIRouter(prefix="/api/integrations", tags=["SIEM & IDS Integrations"])


@router.post("/webhook/wazuh")
async def ingest_wazuh(payload: Dict[str, Any]):
    """Ingest security alerts from Wazuh agent/manager."""
    normalized = SIEMAdapter.normalize_wazuh_event(payload)
    logger.info(f"Ingested Wazuh alert: {normalized['title']}")

    await ws_manager.send_event("siem_alert", normalized)
    return {"status": "processed", "event": normalized}


@router.post("/webhook/suricata")
async def ingest_suricata(payload: Dict[str, Any]):
    """Ingest network IDS/IPS alerts from Suricata."""
    normalized = SIEMAdapter.normalize_suricata_event(payload)
    logger.info(f"Ingested Suricata alert: {normalized['title']}")

    await ws_manager.send_event("siem_alert", normalized)
    return {"status": "processed", "event": normalized}


@router.post("/webhook/zeek")
async def ingest_zeek(payload: Dict[str, Any]):
    """Ingest network flow logs from Zeek."""
    normalized = SIEMAdapter.normalize_zeek_event(payload)
    logger.info(f"Ingested Zeek flow log: {normalized['title']}")

    return {"status": "processed", "event": normalized}
