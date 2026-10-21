"""
SecureAI Shield — Phishing Detection Service
Orchestrates rule engine, XGBoost ML engine, Character-level Transformer, and central Risk Engine.
"""

from typing import Dict, Any, List
from app.phishing.rule_engine import RuleEngine
from app.phishing.trust_engine import trust_engine, TrustLevel
from app.phishing.ml_engine import ml_engine
from app.phishing.transformer_engine import transformer_classifier
from app.risk.engine import risk_engine
from app.utils.logger import get_logger

logger = get_logger("phishing_service")


class PhishingService:
    """Phishing detection service unifying XGBoost, Transformer, and Central Risk Engine."""

    def __init__(self):
        self.rule_engine = RuleEngine()

    async def analyze_url(self, url: str, page_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Full phishing analysis pipeline:
        1. Trust engine evaluation
        2. Rule engine analysis
        3. XGBoost ML classification (32 features)
        4. Character-level Transformer URL classification (entropy, homoglyphs, zero-width, punycode)
        5. Central Risk Engine unified fusion
        6. Security recommendation synthesis
        """
        page_data = page_data or {}

        # Stage 0: Trust evaluation
        pw_fields = page_data.get("password_fields", 0)
        ext_forms = page_data.get("external_form_actions", [])
        trust_eval = trust_engine.evaluate_navigation(
            url, form_actions=ext_forms, has_password_field=pw_fields > 0
        )
        is_trusted = (
            trust_eval.trust_level in [TrustLevel.VERIFIED, TrustLevel.TRUSTED, TrustLevel.ORGANIZATION_APPROVED]
            and not trust_eval.cross_origin_violation
        )

        # Stage 1: Rule engine
        rule_signals = self.rule_engine.analyze(url, page_data)
        rule_score = self.rule_engine.calculate_rule_score(rule_signals)

        # Stage 2: XGBoost ML classification
        ml_result = ml_engine.analyze_url(url, page_data)
        ml_prediction = ml_result["prediction"]
        feature_importance = ml_result["feature_importance"]
        xgb_prob = ml_prediction.get("phishing_probability", 0.0)

        # Stage 3: Character-level Transformer classification
        transformer_res = transformer_classifier.classify(url)
        trans_prob = transformer_res.get("phishing_probability", 0.0)

        # Stage 4: Central Risk Engine Scoring
        risk_calc = risk_engine.calculate_risk(
            rule_score=rule_score,
            xgboost_score=xgb_prob * 100.0,
            transformer_score=trans_prob * 100.0,
            ml_score=((xgb_prob * 0.65) + (trans_prob * 0.35)) * 100.0,
            is_trusted=is_trusted,
        )

        composite_score = risk_calc["score"]
        severity = risk_calc["severity"]
        decision = risk_calc["decision"]
        is_phishing = composite_score >= 60

        # Stage 5: Generate recommendations
        recommendations = self._generate_recommendations(composite_score, rule_signals, ml_prediction)
        if is_trusted and composite_score <= 20:
            recommendations.insert(0, f"✓ Verified authentic identity provider: {trust_eval.provider_name or trust_eval.registered_domain}")

        # Stage 6: Build evidence
        evidence = {
            "rule_score": round(rule_score, 2),
            "ml_score": round(((xgb_prob * 0.65) + (trans_prob * 0.35)) * 100, 2),
            "xgboost_score": round(xgb_prob * 100, 2),
            "transformer_score": round(trans_prob * 100, 2),
            "composite_score": round(composite_score, 2),
            "trust_level": trust_eval.trust_level.value,
            "is_auth_provider": trust_eval.is_authenticated_provider,
            "signals_detected": len(rule_signals),
            "ml_classification": ml_prediction["classification"],
            "models_used": ["XGBoost Phishing Classifier", "CharacterLevelTransformerClassifier"],
            "score_components": risk_calc.get("score_components", {}),
        }

        result = {
            "url": url,
            "registered_domain": trust_eval.registered_domain,
            "trust_level": trust_eval.trust_level.value,
            "risk_score": round(composite_score, 1),
            "severity": severity,
            "decision": decision,
            "is_phishing": is_phishing,
            "rule_signals": [s.to_dict() for s in rule_signals],
            "ml_prediction": ml_prediction,
            "transformer_prediction": transformer_res,
            "feature_importance": feature_importance,
            "recommendations": recommendations,
            "score_components": risk_calc.get("score_components", {}),
            "evidence": evidence,
        }

        logger.info(
            f"URL analyzed: {url[:80]} | Score: {composite_score:.1f} | "
            f"Severity: {severity} | Decision: {decision} | Signals: {len(rule_signals)} | Trust: {trust_eval.trust_level.value}"
        )

        return result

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
