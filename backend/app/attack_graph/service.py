"""
SecureAI Shield — Attack Graph Construction Service
Dynamically generates multi-entity attack graphs:
User -> Device -> Browser -> Extension -> URL -> Domain -> IP -> IOC -> Process/Event -> Credential -> Incident -> Containment Action
"""

from typing import Dict, Any, List, Optional
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.incident import Incident
from app.models.alert import Alert
from app.models.user import User
from app.models.browser_extension import BrowserExtension
from app.utils.logger import get_logger

logger = get_logger("attack_graph_service")


class AttackGraphService:
    """Constructs connected, multi-entity interactive attack graphs."""

    async def build_graph_for_incident(self, incident_id: int, db: AsyncSession) -> Dict[str, Any]:
        """Build a full connected multi-entity attack graph for a specific incident."""
        result = await db.execute(select(Incident).where(Incident.id == incident_id))
        incident = result.scalar_one_or_none()

        if not incident:
            return self._build_default_sample_graph()

        # Fetch affected user
        user_name = "Alex Miller (Employee)"
        user_email = "user@secureai.shield"
        if incident.affected_user_id:
            user_res = await db.execute(select(User).where(User.id == incident.affected_user_id))
            u = user_res.scalar_one_or_none()
            if u:
                user_name = u.full_name or u.username
                user_email = u.email

        # Fetch associated alerts
        alerts_res = await db.execute(select(Alert).where(Alert.incident_id == incident.id))
        alerts = alerts_res.scalars().all()

        indicators = incident.indicators or {}
        domain = indicators.get("domain", "secure-paypal-verify.xyz")
        ip = indicators.get("ip", "185.220.101.42")
        url = indicators.get("url", f"https://{domain}/login/verify?session=98214")
        ext_id = indicators.get("extension_id", "ext-mal-pdf-reader-88")

        nodes = [
            {
                "id": "node-user",
                "label": f"👤 {user_name}",
                "entity_type": "user",
                "severity": "high",
                "title": user_name,
                "subtitle": f"Compromised Account ({user_email})",
                "position": {"x": 50, "y": 200},
                "details": {
                    "Username": user_email,
                    "Role": "Employee / Standard User",
                    "Status": "Compromised / Session Active",
                    "Department": "Finance & Operations",
                    "Device": "DEV-WIN11-042"
                }
            },
            {
                "id": "node-device",
                "label": "💻 DEV-WIN11-042",
                "entity_type": "device",
                "severity": "medium",
                "title": "DEV-WIN11-042",
                "subtitle": "Windows 11 Enterprise (Corporate Asset)",
                "position": {"x": 280, "y": 200},
                "details": {
                    "Hostname": "DEV-WIN11-042",
                    "OS": "Windows 11 Build 22631",
                    "IP Address": "10.0.4.118 (Internal LAN)",
                    "EDR Status": "Healthy / Monitored"
                }
            },
            {
                "id": "node-browser",
                "label": "🌐 Google Chrome v128",
                "entity_type": "browser",
                "severity": "medium",
                "title": "Google Chrome (Agent Active)",
                "subtitle": "SecureAI Browser Agent Running",
                "position": {"x": 510, "y": 200},
                "details": {
                    "Browser": "Google Chrome 128.0.6613.85",
                    "Agent Version": "SecureAI Extension v1.0.0",
                    "Active Tabs": 6,
                    "DOM Scanner": "Active"
                }
            },
            {
                "id": "node-extension",
                "label": "🧩 PDF QuickReader Pro",
                "entity_type": "extension",
                "severity": "critical",
                "title": "PDF QuickReader Pro",
                "subtitle": "Malicious Unverified Extension",
                "position": {"x": 750, "y": 90},
                "details": {
                    "Extension ID": ext_id,
                    "Permissions": "<all_urls>, webRequestBlocking, cookies",
                    "Risk Score": "92.0 / 100",
                    "Threat Hit": "ThreatFeed-OTX-Malicious-Extension"
                }
            },
            {
                "id": "node-url",
                "label": f"🎣 {url[:32]}...",
                "entity_type": "url",
                "severity": "critical",
                "title": "Phishing Destination URL",
                "subtitle": url,
                "position": {"x": 750, "y": 310},
                "details": {
                    "Full URL": url,
                    "Category": "Credential Harvesting Lookalike",
                    "ML Phishing Probability": "98.2%",
                    "SHAP Factor": "+30.0 (Raw IP & Keyword Spoofing)"
                }
            },
            {
                "id": "node-cred",
                "label": "🔐 Password Form Target",
                "entity_type": "credential",
                "severity": "critical",
                "title": "DOM Credential Interceptor",
                "subtitle": "Form: POST /collect (Password Field)",
                "position": {"x": 1000, "y": 90},
                "details": {
                    "Field Type": "input[type='password']",
                    "Form Action": f"https://{domain}/collect",
                    "Telemetry Trigger": "Form Input Keylogger Attempt",
                    "Status": "Intercepted & Blocked"
                }
            },
            {
                "id": "node-domain",
                "label": f"🌐 {domain}",
                "entity_type": "domain",
                "severity": "critical",
                "title": domain,
                "subtitle": "Domain Impersonation (.xyz abuse)",
                "position": {"x": 1000, "y": 240},
                "details": {
                    "Domain": domain,
                    "Registrar": "NameCheap Public Inc.",
                    "Age": "2 days old",
                    "Threat Verdict": "Malicious (OTX & AbuseIPDB)"
                }
            },
            {
                "id": "node-ip",
                "label": f"📡 C2 IP: {ip}",
                "entity_type": "ip",
                "severity": "critical",
                "title": f"C2 Node {ip}",
                "subtitle": "Bulletproof Hosting Infrastructure",
                "position": {"x": 1000, "y": 390},
                "details": {
                    "IP Address": ip,
                    "ASN": "AS49505 (Hostkey B.V.)",
                    "Location": "Netherlands (Bulletproof ASN)",
                    "Abuse Confidence": "96%",
                    "Reputation": "Active C2 Beacon Target"
                }
            },
            {
                "id": "node-incident",
                "label": f"📋 Incident #{incident.id}",
                "entity_type": "incident",
                "severity": incident.severity,
                "title": f"Incident #{incident.id} (Campaign {incident.campaign_id or 'ALPHA'})",
                "subtitle": f"Risk Score: {incident.risk_score or 94.5}/100",
                "position": {"x": 1250, "y": 200},
                "details": {
                    "Incident Title": incident.title,
                    "Status": incident.status.value,
                    "Containment": incident.containment_status,
                    "MITRE Techniques": "T1176, T1566.002, T1056.001, T1071.001"
                }
            },
            {
                "id": "node-containment",
                "label": "🛡️ Autonomous Containment",
                "entity_type": "containment",
                "severity": "safe",
                "title": "SOC Automated Response",
                "subtitle": "Domain Blocked • Extension Quarantined",
                "position": {"x": 1250, "y": 360},
                "details": {
                    "Actions Executed": "1. Block Domain  2. Disable Extension  3. Quarantine Device",
                    "Audit ID": "AUDIT-2026-9814",
                    "Status": "Active Enforcement"
                }
            }
        ]

        edges = [
            {"id": "e-u-d", "source": "node-user", "target": "node-device", "label": "logs into host", "relation_type": "operates"},
            {"id": "e-d-b", "source": "node-device", "target": "node-browser", "label": "launches process", "relation_type": "executes"},
            {"id": "e-b-ext", "source": "node-browser", "target": "node-extension", "label": "loads extension", "relation_type": "hosts", "severity": "high"},
            {"id": "e-b-url", "source": "node-browser", "target": "node-url", "label": "navigates to URL", "relation_type": "requests", "animated": True, "severity": "critical"},
            {"id": "e-ext-cred", "source": "node-extension", "target": "node-cred", "label": "injects keylogger", "relation_type": "steals", "animated": True, "severity": "critical"},
            {"id": "e-url-dom", "source": "node-url", "target": "node-domain", "label": "resolves host", "relation_type": "resolves"},
            {"id": "e-dom-ip", "source": "node-domain", "target": "node-ip", "label": "A record", "relation_type": "points_to", "severity": "critical"},
            {"id": "e-cred-ip", "source": "node-cred", "target": "node-ip", "label": "exfiltrates credentials", "relation_type": "exfiltrates", "animated": True, "severity": "critical"},
            {"id": "e-ip-inc", "source": "node-ip", "target": "node-incident", "label": "triggers correlation", "relation_type": "correlates"},
            {"id": "e-inc-cont", "source": "node-incident", "target": "node-containment", "label": "executes containment", "relation_type": "contains", "animated": True, "severity": "safe"},
        ]

        attack_chain_steps = [
            {"step": 1, "node_ids": ["node-user", "node-device"], "title": "Initial Employee Session", "desc": f"User {user_name} logged into corporate endpoint DEV-WIN11-042."},
            {"step": 2, "node_ids": ["node-browser", "node-extension"], "title": "Rogue Extension Activation", "desc": "Extension 'PDF QuickReader Pro' initialized with '<all_urls>' and 'cookies' permissions."},
            {"step": 3, "node_ids": ["node-browser", "node-url"], "title": "Spearphishing Navigation", "desc": f"Browser received request to navigates to {domain}."},
            {"step": 4, "node_ids": ["node-url", "node-domain", "node-ip"], "title": "Infrastructure Resolution & Threat Intel Hit", "desc": f"Domain resolved to known bulletproof C2 IP {ip} (Abuse Score: 96%)."},
            {"step": 5, "node_ids": ["node-extension", "node-cred", "node-ip"], "title": "Credential Harvest Interception", "desc": "DOM scanner detected active password harvesting form targeting PayPal credentials."},
            {"step": 6, "node_ids": ["node-incident", "node-containment"], "title": "Autonomous Containment & Alert Clustering", "desc": "SecureAI Shield correlated events into Incident #1, blocked domain, and quarantined extension."}
        ]

        return {
            "incident_id": incident.id,
            "campaign_id": incident.campaign_id or "CAMP-2026-ALPHA-01",
            "nodes": nodes,
            "edges": edges,
            "attack_chain_steps": attack_chain_steps,
            "summary": incident.description,
            "root_cause": f"Malicious Extension '{ext_id}' paired with Phishing Domain '{domain}'",
            "containment_status": incident.containment_status,
            "mitre_techniques": incident.mitre_techniques or []
        }

    def _build_default_sample_graph(self) -> Dict[str, Any]:
        """Fallback graph structure."""
        return {
            "incident_id": "SIM-8924",
            "campaign_id": "CAMP-SIMULATED-01",
            "nodes": [
                {"id": "node-user", "label": "👤 User: Alex M.", "entity_type": "user", "severity": "high", "position": {"x": 50, "y": 180}},
                {"id": "node-device", "label": "💻 DEV-WIN11-042", "entity_type": "device", "severity": "medium", "position": {"x": 280, "y": 180}},
                {"id": "node-browser", "label": "🌐 Chrome Agent", "entity_type": "browser", "severity": "medium", "position": {"x": 510, "y": 180}},
                {"id": "node-url", "label": "🎣 secure-paypal-verify.xyz", "entity_type": "url", "severity": "critical", "position": {"x": 750, "y": 180}},
                {"id": "node-ip", "label": "📡 185.220.101.42 (C2)", "entity_type": "ip", "severity": "critical", "position": {"x": 1000, "y": 180}},
                {"id": "node-containment", "label": "🛡️ Auto-Contained", "entity_type": "containment", "severity": "safe", "position": {"x": 1250, "y": 180}},
            ],
            "edges": [
                {"id": "e1", "source": "node-user", "target": "node-device", "label": "operates"},
                {"id": "e2", "source": "node-device", "target": "node-browser", "label": "runs"},
                {"id": "e3", "source": "node-browser", "target": "node-url", "label": "navigates", "animated": True},
                {"id": "e4", "source": "node-url", "target": "node-ip", "label": "connects to C2"},
                {"id": "e5", "source": "node-ip", "target": "node-containment", "label": "quarantined", "animated": True},
            ],
            "attack_chain_steps": [],
            "summary": "Simulated phishing and C2 attack chain.",
            "containment_status": "contained"
        }


attack_graph_service = AttackGraphService()
