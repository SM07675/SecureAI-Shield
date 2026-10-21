"""
SecureAI Shield — CyberGPT SOC Telemetry Grounding Service
Pulls real platform evidence from the database, including live WebsiteScans, active incidents,
alerts, and RAG playbooks to ground CyberGPT answers in verified observations.
"""

from typing import Dict, Any, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, or_
from app.models.incident import Incident
from app.models.alert import Alert, AlertSeverity
from app.models.browser_extension import BrowserExtension
from app.models.scan import WebsiteScan
from app.rag.retriever import rag_retriever
from app.utils.logger import get_logger

logger = get_logger("copilot_grounding")


class CopilotGroundingService:
    """Extracts live telemetry context from the SOC database to ground CyberGPT answers."""

    async def get_soc_context_summary(self, query: str, db: AsyncSession) -> str:
        """Gather real-time SOC metrics, active incidents, recent website scans, and RAG playbooks."""
        context_parts = ["=== CURRENT LIVE SOC TELEMETRY ==="]

        # 1. Check for specific scan or domain mentioned in query
        matched_scan = None
        for word in query.split():
            clean_word = word.strip("?,!.'\":;()[]{}")
            if "scan-" in clean_word or "." in clean_word and len(clean_word) > 4:
                scan_stmt = select(WebsiteScan).where(
                    or_(
                        WebsiteScan.scan_id == clean_word,
                        WebsiteScan.domain == clean_word,
                        WebsiteScan.url.like(f"%{clean_word}%")
                    )
                ).order_by(desc(WebsiteScan.created_at)).limit(1)
                scan_res = await db.execute(scan_stmt)
                matched_scan = scan_res.scalar_one_or_none()
                if matched_scan:
                    break

        if matched_scan:
            context_parts.append("\n[Target Website Scan Telemetry]:")
            context_parts.append(
                f"- Scan ID: {matched_scan.scan_id}\n"
                f"- URL: {matched_scan.url}\n"
                f"- Domain: {matched_scan.domain} (Registered: {matched_scan.registered_domain})\n"
                f"- Final Risk Score: {matched_scan.risk_score}/100 (Severity: {matched_scan.severity.upper()})\n"
                f"- Decision: {matched_scan.decision} (Action: {matched_scan.action})\n"
                f"- Recommendation: {matched_scan.recommendation}\n"
                f"- Score Components: {matched_scan.score_breakdown}\n"
                f"- Captured Sensitive Data: {len(matched_scan.captured_data or [])} field(s)\n"
                f"- Data Destinations: {matched_scan.data_destinations}\n"
                f"- Threat Intelligence: {matched_scan.threat_intel_results}\n"
                f"- Redirect Chain: {matched_scan.redirect_chain}"
            )
        else:
            # Otherwise include the 3 most recent scans
            recent_scans_stmt = select(WebsiteScan).order_by(desc(WebsiteScan.created_at)).limit(3)
            recent_scans = (await db.execute(recent_scans_stmt)).scalars().all()
            if recent_scans:
                context_parts.append("\n[Recent Website Inspections]:")
                for s in recent_scans:
                    context_parts.append(
                        f"- Scan {s.scan_id} | Domain: {s.domain} | Score: {s.risk_score}/100 ({s.decision}) | "
                        f"Captured: {len(s.captured_data or [])} fields | Reason: {s.recommendation}"
                    )

        # 2. Active incidents
        inc_result = await db.execute(
            select(Incident).order_by(desc(Incident.created_at)).limit(3)
        )
        recent_incidents = inc_result.scalars().all()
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

        # 3. Critical alerts
        alert_result = await db.execute(
            select(Alert).where(Alert.severity == AlertSeverity.CRITICAL).order_by(desc(Alert.created_at)).limit(5)
        )
        crit_alerts = alert_result.scalars().all()
        if crit_alerts:
            context_parts.append("\n[Recent Critical Alerts]:")
            for a in crit_alerts:
                context_parts.append(
                    f"- Alert #{a.id}: {a.title} on domain '{a.domain or a.ip_address}' (Risk: {a.risk_score}/100)"
                )

        # 4. High risk extensions
        ext_result = await db.execute(
            select(BrowserExtension).where(BrowserExtension.risk_score >= 50.0).limit(3)
        )
        high_risk_exts = ext_result.scalars().all()
        if high_risk_exts:
            context_parts.append("\n[Tracked High-Risk Extensions]:")
            for e in high_risk_exts:
                context_parts.append(
                    f"- Extension '{e.name}' (ID: {e.extension_id}) | Score: {e.risk_score}/100 | "
                    f"Quarantined: {e.is_quarantined}"
                )

        # 5. RAG knowledge docs
        rag_chunks = rag_retriever.search_knowledge_base(query, top_k=2)
        if rag_chunks:
            context_parts.append("\n=== RELEVANT PLAYBOOKS & MITRE FRAMEWORK ===")
            for doc in rag_chunks:
                context_parts.append(f"[{doc['title']}]: {doc['content']}")

        return "\n".join(context_parts)


copilot_grounding = CopilotGroundingService()
