"""
SecureAI Shield — Centralized Risk Engine
Single source of truth for composite risk calculation, evidence fusion, and security decisions.
Combines signals from: XGBoost, Character Transformer, Threat Intelligence, DOM/Form,
JavaScript, Redirects, Trust/Reputation Engine, and Lexical Rules.
"""

from typing import Dict, Any, List, Optional
from app.utils.logger import get_logger

logger = get_logger("risk_engine")

# Default weights (configurable, sum to 1.0)
DEFAULT_WEIGHTS = {
    "ml_detection": 0.25,
    "threat_intelligence": 0.20,
    "behavior_analysis": 0.15,
    "website_behavior": 0.15,
    "reputation": 0.05,
    "rule_engine": 0.20,
}

SEVERITY_THRESHOLDS = {
    "safe": (0, 20),
    "low": (21, 40),
    "medium": (41, 60),
    "high": (61, 80),
    "critical": (81, 100),
}


class RiskEngine:
    """Centralized risk scoring engine with transparent arithmetic breakdown."""

    def __init__(self, weights: Optional[Dict[str, float]] = None):
        self.weights = weights or DEFAULT_WEIGHTS.copy()

    def calculate_risk(
        self,
        ml_score: float = 0.0,
        ti_score: float = 0.0,
        behavior_score: float = 0.0,
        website_behavior_score: float = 0.0,
        reputation_score: float = 0.0,
        rule_score: float = 0.0,
        is_trusted: bool = False,
        xgboost_score: Optional[float] = None,
        transformer_score: Optional[float] = None,
        detailed_breakdown: Optional[List[Dict[str, Any]]] = None,
        normalize_active: bool = True,
    ) -> Dict[str, Any]:
        """
        Calculate the final composite risk score (0-100) and actionable security decision.
        All sub-scores are normalized on a 0-100 scale.
        """
        # If granular ML sub-scores provided, fuse them
        if xgboost_score is not None or transformer_score is not None:
            xgb = xgboost_score if xgboost_score is not None else ml_score
            trans = transformer_score if transformer_score is not None else ml_score
            ml_score = (xgb * 0.65) + (trans * 0.35)

        # Base weighted fusion
        signals = [
            (ml_score, self.weights["ml_detection"]),
            (ti_score, self.weights["threat_intelligence"]),
            (behavior_score, self.weights["behavior_analysis"]),
            (website_behavior_score, self.weights["website_behavior"]),
            (reputation_score, self.weights["reputation"]),
            (rule_score, self.weights["rule_engine"]),
        ]

        weighted_score = sum(val * w for val, w in signals)
        active_weights = sum(w for val, w in signals if val > 0)

        # When only a subset of detectors is run (e.g. quick URL check without behavioral sessions),
        # normalize by active detector weights so missing detectors do not dilute true positives.
        if 0.0 < active_weights < 1.0 and normalize_active:
            weighted_score = weighted_score / active_weights

        # Context-Aware Trust Calibration
        if is_trusted:
            # Verified Authentic Provider without cross-origin credential theft:
            # Apply trust credit and cap to safe ceiling
            final_score = min(max(weighted_score * 0.25, 0.0), 15.0)
        else:
            final_score = min(max(weighted_score, 0.0), 100.0)

        final_score = round(final_score, 1)
        severity = self._get_severity(final_score)
        confidence = self._calculate_confidence(
            ml_score, ti_score, behavior_score, website_behavior_score,
            reputation_score, rule_score
        )

        # Contributing factors for UI display
        factors = self._build_factors(
            ml_score, ti_score, behavior_score,
            website_behavior_score, reputation_score, rule_score
        )

        # Standard Canonical Decision Mapping
        decision_map = {
            "critical": "BLOCK",
            "high": "REQUIRE_USER_DECISION",
            "medium": "WARN",
            "low": "ALLOW_WITH_MONITORING",
            "safe": "ALLOW",
        }
        decision = decision_map.get(severity, "ALLOW")
        recommended_action = self._get_recommended_action(final_score, severity)

        # Granular Score Component Breakdown (Section 47 & 50)
        score_components = {
            "xgboost": round((xgboost_score or ml_score) * 0.65 * self.weights["ml_detection"], 1),
            "transformer": round((transformer_score or ml_score) * 0.35 * self.weights["ml_detection"], 1),
            "threat_intelligence": round(ti_score * self.weights["threat_intelligence"], 1),
            "website_behavior": round(website_behavior_score * self.weights["website_behavior"], 1),
            "reputation": round(reputation_score * self.weights["reputation"], 1),
            "rule_engine": round(rule_score * self.weights["rule_engine"], 1),
            "trust_deduction": -25.0 if is_trusted else 0.0,
        }

        result = {
            "score": final_score,
            "risk_score": final_score,  # Alias for consistency
            "severity": severity,
            "decision": decision,
            "action": decision,        # Standard unified action
            "confidence": round(confidence, 2),
            "reasons": [f["description"] for f in factors if f["contribution"] > 0],
            "evidence": {
                "ml_score": round(ml_score, 2),
                "xgboost_score": round(xgboost_score or ml_score, 2),
                "transformer_score": round(transformer_score or 0.0, 2),
                "ti_score": round(ti_score, 2),
                "behavior_score": round(behavior_score, 2),
                "website_behavior_score": round(website_behavior_score, 2),
                "reputation_score": round(reputation_score, 2),
                "rule_score": round(rule_score, 2),
            },
            "score_components": score_components,
            "contributing_factors": factors,
            "breakdown": detailed_breakdown or factors,
            "weights": self.weights,
            "recommended_action": recommended_action,
        }

        logger.info(f"Risk calculated: {final_score} ({severity}) -> {decision}")
        return result

    def _get_severity(self, score: float) -> str:
        """Map risk score to severity level."""
        for level, (low, high) in SEVERITY_THRESHOLDS.items():
            if low <= score <= high:
                return level
        return "critical" if score > 80 else "safe"

    def _calculate_confidence(self, *scores: float) -> float:
        """Calculate confidence percentage based on signal availability."""
        active_signals = sum(1 for s in scores if s > 0)
        total_signals = len(scores)
        return (active_signals / total_signals) * 100 if total_signals > 0 else 0.0

    def _build_factors(
        self,
        ml_score: float,
        ti_score: float,
        behavior_score: float,
        website_behavior_score: float,
        reputation_score: float,
        rule_score: float,
    ) -> List[Dict[str, Any]]:
        """Build a list of contributing factors with descriptions."""
        factors = []
        if rule_score > 0:
            factors.append({
                "source": "rule_engine",
                "raw_score": round(rule_score, 2),
                "contribution": round(rule_score * self.weights["rule_engine"], 2),
                "description": f"Rule engine detected suspicious patterns (+{round(rule_score * self.weights['rule_engine'], 1)})",
            })
        if ml_score > 0:
            factors.append({
                "source": "ml_detection",
                "raw_score": round(ml_score, 2),
                "contribution": round(ml_score * self.weights["ml_detection"], 2),
                "description": f"ML classifier flagged threat (+{round(ml_score * self.weights['ml_detection'], 1)})",
            })
        if ti_score > 0:
            factors.append({
                "source": "threat_intelligence",
                "raw_score": round(ti_score, 2),
                "contribution": round(ti_score * self.weights["threat_intelligence"], 2),
                "description": f"Threat intelligence match (+{round(ti_score * self.weights['threat_intelligence'], 1)})",
            })
        if behavior_score > 0:
            factors.append({
                "source": "behavior_analysis",
                "raw_score": round(behavior_score, 2),
                "contribution": round(behavior_score * self.weights["behavior_analysis"], 2),
                "description": f"Behavioral anomaly detected (+{round(behavior_score * self.weights['behavior_analysis'], 1)})",
            })
        if website_behavior_score > 0:
            factors.append({
                "source": "website_behavior",
                "raw_score": round(website_behavior_score, 2),
                "contribution": round(website_behavior_score * self.weights["website_behavior"], 2),
                "description": f"Suspicious website behavior (+{round(website_behavior_score * self.weights['website_behavior'], 1)})",
            })
        if reputation_score > 0:
            factors.append({
                "source": "reputation",
                "raw_score": round(reputation_score, 2),
                "contribution": round(reputation_score * self.weights["reputation"], 2),
                "description": f"Poor domain/IP reputation (+{round(reputation_score * self.weights['reputation'], 1)})",
            })

        factors.sort(key=lambda x: x["contribution"], reverse=True)
        return factors

    def _get_recommended_action(self, score: float, severity: str) -> str:
        """Determine recommended action based on risk level."""
        if severity == "critical":
            return "block_and_alert"
        elif severity == "high":
            return "warn_and_alert"
        elif severity == "medium":
            return "warn"
        elif severity == "low":
            return "monitor"
        return "allow"

    def update_weights(self, new_weights: Dict[str, float]):
        """Update risk engine weights (must sum to 1.0)."""
        total = sum(new_weights.values())
        if abs(total - 1.0) > 0.01:
            raise ValueError(f"Weights must sum to 1.0, got {total}")
        self.weights.update(new_weights)
        logger.info(f"Risk weights updated: {self.weights}")


# Singleton
risk_engine = RiskEngine()
