"""
SecureAI Shield — Policy Engine
Configurable IF/THEN rules for policy-controlled autonomous response.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from app.utils.logger import get_logger

logger = get_logger("policy_engine")


class SecurityPolicy:
    """Security policy definition."""

    def __init__(
        self,
        id: int,
        name: str,
        conditions: Dict[str, Any],
        actions: List[str],
        is_active: bool = True,
        priority: int = 100,
    ):
        self.id = id
        self.name = name
        self.conditions = conditions
        self.actions = actions
        self.is_active = is_active
        self.priority = priority

    def evaluate(self, event_context: Dict[str, Any]) -> bool:
        """Check if context satisfies all conditions."""
        if not self.is_active:
            return False

        # Condition checks
        min_risk = self.conditions.get("min_risk_score")
        if min_risk is not None and event_context.get("risk_score", 0) < min_risk:
            return False

        severity_in = self.conditions.get("severity_in")
        if severity_in and event_context.get("severity") not in severity_in:
            return False

        ti_must_be_malicious = self.conditions.get("ti_malicious")
        if ti_must_be_malicious is not None and event_context.get("ti_malicious") != ti_must_be_malicious:
            return False

        anomaly_required = self.conditions.get("anomaly_detected")
        if anomaly_required is not None and event_context.get("anomaly_detected") != anomaly_required:
            return False

        return True


DEFAULT_POLICIES = [
    SecurityPolicy(
        id=1,
        name="Auto-Contain Critical Phishing",
        conditions={"min_risk_score": 85, "severity_in": ["critical"]},
        actions=["block_navigation", "add_indicator_blocklist", "create_incident", "notify_analyst", "generate_ai_summary"],
        priority=1,
    ),
    SecurityPolicy(
        id=2,
        name="Warn & Review High Threat",
        conditions={"min_risk_score": 60, "severity_in": ["high", "critical"]},
        actions=["show_browser_warning", "create_alert", "notify_analyst"],
        priority=2,
    ),
    SecurityPolicy(
        id=3,
        name="Behavioral Anomaly Review",
        conditions={"anomaly_detected": True, "min_risk_score": 40},
        actions=["create_alert", "flag_user_session", "request_analyst_review"],
        priority=3,
    ),
]


class PolicyEngine:
    """Evaluates security events against active response policies."""

    def __init__(self):
        self.policies: List[SecurityPolicy] = list(DEFAULT_POLICIES)

    def evaluate_event(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Evaluate context against all active policies.
        Returns matching policies and list of actions to execute.
        """
        matched = []
        for policy in sorted(self.policies, key=lambda p: p.priority):
            if policy.evaluate(context):
                matched.append({
                    "policy_id": policy.id,
                    "policy_name": policy.name,
                    "actions": policy.actions,
                })

        logger.info(f"Policy engine evaluated context (risk={context.get('risk_score')}) — {len(matched)} matches")
        return matched


policy_engine = PolicyEngine()
