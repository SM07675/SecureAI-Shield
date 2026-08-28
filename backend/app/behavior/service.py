"""
SecureAI Shield — Behavior Analytics Service
Calculates user risk score based on security events, anomalies, and history.
"""

from typing import Dict, Any, List
from app.behavior.anomaly_detector import anomaly_detector
from app.utils.logger import get_logger

logger = get_logger("behavior_service")


class BehaviorAnalyticsService:
    """Calculates privacy-preserving user risk metrics."""

    def analyze_user_activity(
        self,
        user_id: int,
        visits_per_hour: float = 12.0,
        risky_site_ratio: float = 0.0,
        failed_logins: int = 0,
        download_volume_mb: float = 2.0,
        off_hours_ratio: float = 0.0,
        repeated_warnings: int = 0,
    ) -> Dict[str, Any]:
        """
        Evaluate user activity and return calculated user risk score (0-100).
        """
        vector = [visits_per_hour, risky_site_ratio, float(failed_logins), download_volume_mb, off_hours_ratio]
        anomaly_res = anomaly_detector.evaluate_behavior_vector(vector)

        # Composite user risk
        base_score = anomaly_res["anomaly_score"] * 0.5
        warning_penalty = min(repeated_warnings * 15.0, 30.0)
        failed_login_penalty = min(failed_logins * 10.0, 20.0)

        final_user_risk = min(base_score + warning_penalty + failed_login_penalty, 100.0)

        reasons = []
        if anomaly_res["is_anomaly"]:
            reasons.append("Anomalous behavioral baseline deviation detected (Isolation Forest)")
        if repeated_warnings > 0:
            reasons.append(f"User bypassed or triggered {repeated_warnings} security warning(s)")
        if failed_logins >= 2:
            reasons.append(f"Multiple failed authentication attempts ({failed_logins})")
        if risky_site_ratio > 0.1:
            reasons.append("High ratio of visits to unverified or suspicious websites")

        return {
            "user_id": user_id,
            "user_risk_score": round(final_user_risk, 1),
            "severity": "critical" if final_user_risk >= 80 else "high" if final_user_risk >= 60 else "medium" if final_user_risk >= 40 else "low" if final_user_risk >= 20 else "safe",
            "anomaly_analysis": anomaly_res,
            "reasons": reasons,
            "metrics": {
                "visits_per_hour": visits_per_hour,
                "risky_site_ratio": risky_site_ratio,
                "failed_logins": failed_logins,
                "download_volume_mb": download_volume_mb,
                "repeated_warnings": repeated_warnings,
            },
        }


behavior_service = BehaviorAnalyticsService()
