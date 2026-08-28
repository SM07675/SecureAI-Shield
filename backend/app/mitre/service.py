"""
SecureAI Shield — MITRE ATT&CK Matrix Mapping Service
Provides matrix tactics, technique catalog, and active incident mapping with evidence links.
"""

from typing import List, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.models.incident import Incident
from app.models.alert import Alert
from app.utils.logger import get_logger

logger = get_logger("mitre_service")

# Comprehensive MITRE ATT&CK Knowledge Catalog
MITRE_TACTICS = [
    {
        "tactic_id": "TA0001",
        "name": "Initial Access",
        "description": "Techniques that use various entry vectors to gain an initial foothold.",
        "techniques": [
            {"id": "T1566.002", "name": "Spearphishing Link", "score_impact": 25, "detection": "URL Reputation / Heuristics"},
            {"id": "T1566.001", "name": "Spearphishing Attachment", "score_impact": 30, "detection": "Malicious Download Scanner"},
            {"id": "T1189", "name": "Drive-by Compromise", "score_impact": 35, "detection": "DOM Script Injection Scanner"},
            {"id": "T1190", "name": "Exploit Public-Facing App", "score_impact": 40, "detection": "Web Honeypot / WAF"},
        ]
    },
    {
        "tactic_id": "TA0002",
        "name": "Execution",
        "description": "Techniques that result in adversary-controlled code running on a local or remote system.",
        "techniques": [
            {"id": "T1059.007", "name": "JavaScript Execution", "score_impact": 20, "detection": "Content Script Sandbox"},
            {"id": "T1204.001", "name": "Malicious Link Click", "score_impact": 15, "detection": "Navigation Interceptor"},
            {"id": "T1059.001", "name": "PowerShell Command", "score_impact": 30, "detection": "Process Execution Telemetry"},
        ]
    },
    {
        "tactic_id": "TA0003",
        "name": "Persistence",
        "description": "Techniques adversaries use to keep access to systems across restarts or changed credentials.",
        "techniques": [
            {"id": "T1176", "name": "Browser Extensions", "score_impact": 35, "detection": "Extension Permission Monitor"},
            {"id": "T1547.001", "name": "Registry Run Keys / Startup", "score_impact": 30, "detection": "Host Integrity Monitor"},
            {"id": "T1098", "name": "Account Manipulation", "score_impact": 25, "detection": "Auth Anomaly Engine"},
        ]
    },
    {
        "tactic_id": "TA0006",
        "name": "Credential Access",
        "description": "Techniques for stealing credentials like account names and passwords.",
        "techniques": [
            {"id": "T1056.001", "name": "Keylogging / DOM Credential Harvesting", "score_impact": 35, "detection": "DOM Input Inspector"},
            {"id": "T1539", "name": "Steal Web Session Cookie", "score_impact": 30, "detection": "Cookie Access Guard"},
            {"id": "T1110.001", "name": "Password Guessing / Brute Force", "score_impact": 20, "detection": "Failed Login Rate Limiter"},
        ]
    },
    {
        "tactic_id": "TA0011",
        "name": "Command & Control",
        "description": "Techniques adversaries use to communicate with systems under their control.",
        "techniques": [
            {"id": "T1071.001", "name": "Web Protocols (HTTP/HTTPS C2)", "score_impact": 30, "detection": "Threat Intel IP/Domain Feed"},
            {"id": "T1568.002", "name": "Domain Generation Algorithms (DGA)", "score_impact": 35, "detection": "Entropy URL Analysis"},
            {"id": "T1090", "name": "Proxy / Tor Exit Node", "score_impact": 25, "detection": "AbuseIPDB Threat Feed"},
        ]
    },
    {
        "tactic_id": "TA0010",
        "name": "Exfiltration",
        "description": "Techniques adversaries use to steal data from your network.",
        "techniques": [
            {"id": "T1041", "name": "Exfiltration Over C2 Channel", "score_impact": 35, "detection": "Egress Traffic Analyzer"},
            {"id": "T1048.003", "name": "Exfiltration Over Web Service", "score_impact": 30, "detection": "DLP Web Request Filter"},
        ]
    }
]


class MitreService:
    """Service providing MITRE ATT&CK matrix and mapping active incident evidence."""

    async def get_matrix_with_active_mappings(self, db: AsyncSession) -> Dict[str, Any]:
        """Aggregate active incident techniques across the MITRE matrix."""
        result = await db.execute(select(Incident).order_by(desc(Incident.created_at)).limit(20))
        incidents = result.scalars().all()

        active_tech_counts: Dict[str, int] = {}
        active_tech_evidence: Dict[str, List[Dict[str, Any]]] = {}

        for inc in incidents:
            techniques = inc.mitre_techniques or []
            for t in techniques:
                t_id = t.get("id")
                if t_id:
                    active_tech_counts[t_id] = active_tech_counts.get(t_id, 0) + 1
                    evidence_list = active_tech_evidence.setdefault(t_id, [])
                    evidence_list.append({
                        "incident_id": inc.id,
                        "incident_title": inc.title,
                        "severity": inc.severity,
                        "confidence": t.get("confidence", 0.9),
                        "tactic": t.get("tactic", "Unknown"),
                        "timestamp": inc.created_at.isoformat(),
                    })

        enriched_tactics = []
        for tac in MITRE_TACTICS:
            enriched_techniques = []
            for tech in tac["techniques"]:
                tech_id = tech["id"]
                hit_count = active_tech_counts.get(tech_id, 0)
                enriched_techniques.append({
                    **tech,
                    "active_hits": hit_count,
                    "is_active": hit_count > 0,
                    "evidence": active_tech_evidence.get(tech_id, [])
                })
            enriched_tactics.append({
                **tac,
                "techniques": enriched_techniques
            })

        return {
            "tactics": enriched_tactics,
            "total_mapped_techniques": len(active_tech_counts),
            "total_technique_detections": sum(active_tech_counts.values())
        }


mitre_service = MitreService()
