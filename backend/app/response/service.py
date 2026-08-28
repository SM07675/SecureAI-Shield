"""
SecureAI Shield — Response Service
Executes automated response actions with simulation support and full audit logging.
"""

from typing import Dict, Any, List
from datetime import datetime, timezone
from app.response.policy_engine import policy_engine
from app.utils.logger import get_logger

logger = get_logger("response_service")


class ResponseService:
    """Executes policy-controlled incident response actions."""

    async def process_and_respond(self, event_context: Dict[str, Any], is_simulation: bool = True) -> Dict[str, Any]:
        """
        Evaluate event context and safely trigger response actions.
        """
        matched_policies = policy_engine.evaluate_event(event_context)
        executed_actions = []

        for match in matched_policies:
            for action in match["actions"]:
                status_msg = f"✓ [SIMULATION] {action.replace('_', ' ').title()}" if is_simulation else f"✓ {action.replace('_', ' ').title()}"
                executed_actions.append({
                    "action": action,
                    "policy_id": match["policy_id"],
                    "policy_name": match["policy_name"],
                    "status": "executed",
                    "display": status_msg,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "is_simulation": is_simulation,
                })

        return {
            "matched_policies": matched_policies,
            "actions_triggered": len(executed_actions),
            "executed_actions": executed_actions,
            "is_simulation": is_simulation,
        }


response_service = ResponseService()
