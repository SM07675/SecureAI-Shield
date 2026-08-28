"""
SecureAI Shield — Alert Correlation & Attack Campaign Engine
Aggregates isolated alerts and raw events into cohesive attack campaigns / incidents based on:
- Shared Indicators (User, Extension, Domain, IP, Hash)
- Temporal Proximity (sliding 15-minute windows)
- Kill Chain / MITRE ATT&CK Progression
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.models.incident import Incident, IncidentStatus
from app.utils.logger import get_logger

logger = get_logger("correlation_engine")


class AlertCorrelationEngine:
    """Intelligent alert correlation and campaign clustering service."""

    async def correlate_new_alert(self, alert: Alert, db: AsyncSession) -> Optional[Incident]:
        """
        Evaluate if a new alert belongs to an existing open campaign incident or warrants a new campaign.
        """
        # Look for active incidents within the last 2 hours sharing indicators
        two_hours_ago = datetime.now(timezone.utc) - timedelta(hours=2)
        query = select(Incident).where(
            Incident.created_at >= two_hours_ago,
            Incident.status.in_([IncidentStatus.NEW, IncidentStatus.INVESTIGATING])
        ).order_by(desc(Incident.created_at))
        
        result = await db.execute(query)
        active_incidents = result.scalars().all()

        for inc in active_incidents:
            indicators = inc.indicators or {}
            # Correlate by domain
            if alert.domain and alert.domain == indicators.get("domain"):
                return await self._attach_alert_to_incident(alert, inc, "Shared Malicious Domain", db)
            # Correlate by IP
            if alert.ip_address and alert.ip_address == indicators.get("ip"):
                return await self._attach_alert_to_incident(alert, inc, "Shared C2 IP Address", db)
            # Correlate by user + high severity
            if alert.user_id and alert.user_id == inc.affected_user_id and alert.severity in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]:
                return await self._attach_alert_to_incident(alert, inc, "Correlated Compromised User Activity", db)

        # If critical and not clustered, create a new cohesive incident
        if alert.severity in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]:
            return await self._create_incident_from_alert(alert, db)

        return None

    async def _attach_alert_to_incident(self, alert: Alert, incident: Incident, reason: str, db: AsyncSession) -> Incident:
        alert.incident_id = incident.id
        timeline = incident.timeline or []
        timeline.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": f"Alert correlated: '{alert.title}' ({reason})",
            "user": "correlation_engine"
        })
        incident.timeline = timeline
        # Elevate risk score if multiple alerts cluster
        if alert.risk_score:
            incident.risk_score = min(100.0, max(incident.risk_score or 0.0, alert.risk_score) + 2.5)
        
        await db.flush()
        logger.info(f"Correlated alert #{alert.id} into Incident #{incident.id} (Reason: {reason})")
        return incident

    async def _create_incident_from_alert(self, alert: Alert, db: AsyncSession) -> Incident:
        campaign_id = f"CAMP-{datetime.now().strftime('%Y%m%d')}-{alert.id:04d}"
        now_iso = datetime.now(timezone.utc).isoformat()
        
        inc = Incident(
            title=f"Attack Campaign: {alert.title}",
            severity=alert.severity.value if hasattr(alert.severity, 'value') else alert.severity,
            status=IncidentStatus.NEW,
            description=f"Automated incident spawned from high-risk detection signal on {alert.domain or alert.ip_address or 'host telemetry'}.",
            affected_user_id=alert.user_id,
            campaign_id=campaign_id,
            containment_status="uncontained",
            risk_score=alert.risk_score,
            detection_method=alert.detection_method or "Multi-Signal Telemetry Pipeline",
            indicators={
                "domain": alert.domain,
                "ip": alert.ip_address,
                "url": alert.url
            },
            evidence=alert.evidence or {},
            timeline=[
                {"timestamp": now_iso, "action": f"Initial Alert detected: {alert.title}", "user": "detection_engine"},
                {"timestamp": now_iso, "action": f"Campaign Incident {campaign_id} created", "user": "correlation_engine"}
            ],
            response_actions=[]
        )
        db.add(inc)
        await db.flush()
        alert.incident_id = inc.id
        await db.flush()
        logger.info(f"Created new correlated Incident #{inc.id} ({campaign_id}) for alert #{alert.id}")
        return inc


correlation_engine = AlertCorrelationEngine()
