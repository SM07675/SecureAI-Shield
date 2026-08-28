"""
SecureAI Shield — Phishing Detection Service
Orchestrates rule engine, ML engine, and threat intelligence for URL analysis.
"""

from typing import Dict, Any, List
from app.phishing.rule_engine import RuleEngine
from app.phishing.ml_engine import ml_engine
from app.phishing.feature_pipeline import extract_features
from app.utils.logger import get_logger

logger = get_logger("phishing_service")


class PhishingService:
    """Phishing detection service combining multiple detection methods."""

    def __init__(self):
        self.rule_engine = RuleEngine()

    async def analyze_url(self, url: str, page_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Full phishing analysis pipeline:
        1. Rule engine analysis
        2. ML classification
        3. Risk scoring
        4. Recommendation generation
        """
        # Stage 1: Rule engine
        rule_signals = self.rule_engine.analyze(url, page_data)
        rule_score = self.rule_engine.calculate_rule_score(rule_signals)

        # Stage 2: ML classification
        ml_result = ml_engine.analyze_url(url, page_data)
        ml_prediction = ml_result["prediction"]
        feature_importance = ml_result["feature_importance"]

        # Stage 3: Composite scoring
        ml_prob = ml_prediction.get("phishing_probability", 0.0)
        composite_score = self._calculate_composite_score(rule_score, ml_prob)
        severity = self._get_severity(composite_score)
        is_phishing = composite_score >= 60

        # Stage 4: Generate recommendations
        recommendations = self._generate_recommendations(composite_score, rule_signals, ml_prediction)

        # Stage 5: Build evidence
        evidence = {
            "rule_score": round(rule_score, 2),
            "ml_score": round(ml_prob * 100, 2),
            "composite_score": round(composite_score, 2),
            "signals_detected": len(rule_signals),
            "ml_classification": ml_prediction["classification"],
            "model_used": ml_prediction["model_name"],
        }

        result = {
            "url": url,
            "risk_score": round(composite_score, 1),
            "severity": severity,
            "is_phishing": is_phishing,
            "rule_signals": [s.to_dict() for s in rule_signals],
            "ml_prediction": ml_prediction,
            "feature_importance": feature_importance,
            "recommendations": recommendations,
            "evidence": evidence,
        }

        logger.info(
            f"URL analyzed: {url[:80]} | Score: {composite_score:.1f} | "
            f"Severity: {severity} | Signals: {len(rule_signals)}"
        )

        return result

    def _calculate_composite_score(self, rule_score: float, ml_probability: float) -> float:
        """
        Combine rule engine score and ML probability into a single risk score (0-100).
        Weights: 40% rule engine, 60% ML
        """
        ml_score = ml_probability * 100
        composite = (rule_score * 0.4) + (ml_score * 0.6)
        return min(max(composite, 0.0), 100.0)

    def _get_severity(self, score: float) -> str:
        """Map risk score to severity level."""
        if score <= 20:
            return "safe"
        elif score <= 40:
            return "low"
        elif score <= 60:
            return "medium"
        elif score <= 80:
            return "high"
        else:
            return "critical"

    def _generate_recommendations(
        self, score: float, signals: list, ml_prediction: dict
    ) -> List[str]:
        """Generate actionable security recommendations based on analysis."""
        recommendations = []

        if score >= 80:
            recommendations.append("DO NOT ENTER ANY CREDENTIALS on this website")
            recommendations.append("Leave this website immediately")
            recommendations.append("Report this URL to your security team")
        elif score >= 60:
            recommendations.append("Exercise extreme caution on this website")
            recommendations.append("Do not enter sensitive information")
            recommendations.append("Verify the website URL carefully")
        elif score >= 40:
            recommendations.append("Be cautious when interacting with this website")
            recommendations.append("Verify the website is legitimate before entering data")
        elif score >= 20:
            recommendations.append("This website shows minor suspicious indicators")
            recommendations.append("Proceed with normal caution")
        else:
            recommendations.append("This website appears safe")

        # Add signal-specific recommendations
        signal_types = set()
        if signals:
            for s in signals:
                if hasattr(s, "signal"):
                    signal_types.add(s.signal)
                elif isinstance(s, dict) and "signal" in s:
                    signal_types.add(s["signal"])

        if "credential_harvesting" in signal_types:
            recommendations.append("Password fields detected — verify this is the legitimate login page")
        if "domain_impersonation" in signal_types:
            recommendations.append("This domain may be impersonating a known brand")
        if "ip_based_url" in signal_types:
            recommendations.append("Legitimate websites rarely use IP addresses instead of domain names")

        return recommendations
