"""
SecureAI Shield — CyberGPT SOC Telemetry Grounding Service
Pulls real platform evidence from the database and constructs RAG context for the AI Copilot.
"""

from typing import Dict, Any, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func
from app.models.incident import Incident
from app.models.alert import Alert, AlertSeverity
from app.models.browser_extension import BrowserExtension
from app.models.user import User
from app.rag.retriever import rag_retriever
from app.utils.logger import get_logger

logger = get_logger("copilot_grounding")


class CopilotGroundingService:
    """Extracts live telemetry context from the SOC database to ground CyberGPT answers."""

    async def get_soc_context_summary(self, query: str, db: AsyncSession) -> str:
        """Gather real-time SOC metrics, active incidents, and relevant knowledge base chunks."""
        # 1. Active incidents
        inc_result = await db.execute(
            select(Incident).order_by(desc(Incident.created_at)).limit(3)
        )
        recent_incidents = inc_result.scalars().all()

        # 2. Critical alerts
        alert_result = await db.execute(
            select(Alert).where(Alert.severity == AlertSeverity.CRITICAL).order_by(desc(Alert.created_at)).limit(5)
        )
        crit_alerts = alert_result.scalars().all()

        # 3. High risk extensions
        ext_result = await db.execute(
            select(BrowserExtension).where(BrowserExtension.risk_score >= 50.0).limit(3)
        )
        high_risk_exts = ext_result.scalars().all()

        # 4. RAG knowledge docs
        rag_chunks = rag_retriever.search_knowledge_base(query, top_k=2)

        # Build structured context string
        context_parts = ["=== CURRENT LIVE SOC TELEMETRY ==="]

        if recent_incidents:
            context_parts.append("\n[Active Security Incidents]:")
            for inc in recent_incidents:
                context_parts.append(
                    f"- Incident #{inc.id} ({inc.severity.upper()}): {inc.title} | Status: {inc.status.value} | "
                    f"Risk Score: {inc.risk_score}/100 | Containment: {inc.containment_status} | "
                    f"Indicators: {inc.indicators}"
                )
        else:
            context_parts.append("\n[Active Incidents]: None currently open.")

        if crit_alerts:
            context_parts.append("\n[Recent Critical Alerts]:")
            for a in crit_alerts:
                context_parts.append(
                    f"- Alert #{a.id}: {a.title} on domain '{a.domain or a.ip_address}' (Risk: {a.risk_score}/100)"
                )

        if high_risk_exts:
            context_parts.append("\n[Tracked High-Risk Extensions]:")
            for e in high_risk_exts:
                context_parts.append(
                    f"- Extension '{e.name}' (ID: {e.extension_id}) | Score: {e.risk_score}/100 | "
                    f"Quarantined: {e.is_quarantined} | Permissions: {e.permissions}"
                )

        if rag_chunks:
            context_parts.append("\n=== RELEVANT PLAYBOOKS & MITRE FRAMEWORK ===")
            for doc in rag_chunks:
                context_parts.append(f"[{doc['title']}]: {doc['content']}")

        return "\n".join(context_parts)


copilot_grounding = CopilotGroundingService()
