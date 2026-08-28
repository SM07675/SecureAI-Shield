"""
SecureAI Shield — SIEM / IDS Event Adapters
Normalizes Wazuh, Suricata, and Zeek alerts into unified SecurityEvent format.
"""

from typing import Dict, Any
from datetime import datetime, timezone
from app.utils.logger import get_logger

logger = get_logger("integrations_adapter")


class SIEMAdapter:
    """Normalizes third-party telemetry into internal SecurityEvent structures."""

    @staticmethod
    def normalize_wazuh_event(raw: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize Wazuh agent/manager security alert."""
        rule = raw.get("rule", {})
        agent = raw.get("agent", {})
        data = raw.get("data", {})

        level = rule.get("level", 5)
        severity = "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 4 else "low"

        return {
            "source": "wazuh",
            "event_type": "host_intrusion_alert",
            "title": rule.get("description", "Wazuh Alert"),
            "severity": severity,
            "agent_name": agent.get("name"),
            "agent_ip": agent.get("ip"),
            "rule_id": rule.get("id"),
            "raw": raw,
            "timestamp": raw.get("timestamp", datetime.now(timezone.utc).isoformat()),
        }

    @staticmethod
    def normalize_suricata_event(raw: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize Suricata EVE-JSON network alert."""
        alert = raw.get("alert", {})
        src_ip = raw.get("src_ip", "")
        dest_ip = raw.get("dest_ip", "")

        severity_num = alert.get("severity", 3)
        severity = "critical" if severity_num == 1 else "high" if severity_num == 2 else "medium"

        return {
            "source": "suricata",
            "event_type": "network_ids_alert",
            "title": alert.get("signature", "Suricata Network Threat"),
            "severity": severity,
            "ip_address": dest_ip or src_ip,
            "signature_id": alert.get("signature_id"),
            "category": alert.get("category", "Network Threat"),
            "raw": raw,
            "timestamp": raw.get("timestamp", datetime.now(timezone.utc).isoformat()),
        }

    @staticmethod
    def normalize_zeek_event(raw: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize Zeek network connection/DNS/HTTP log."""
        id_orig = raw.get("id.orig_h", "")
        id_resp = raw.get("id.resp_h", "")
        proto = raw.get("proto", "tcp")
        service = raw.get("service", "http")

        return {
            "source": "zeek",
            "event_type": "network_flow_log",
            "title": f"Zeek Flow {id_orig} -> {id_resp} ({proto}/{service})",
            "severity": "low",
            "ip_address": id_resp,
            "raw": raw,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
