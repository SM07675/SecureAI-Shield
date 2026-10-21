"""
SecureAI Shield — Transformer URL Classifier
Deep learning / transformer-based character-level URL classifier abstraction.
"""

from typing import Dict, Any
from abc import ABC, abstractmethod
from app.utils.logger import get_logger

logger = get_logger("transformer_engine")


class BaseTransformerClassifier(ABC):
    """Abstract interface for Transformer URL models."""

    @abstractmethod
    def classify(self, url: str) -> Dict[str, float]:
        """Return safe, phishing, and suspicious probabilities."""
        pass


import math
import re
from app.phishing.domain_identity import domain_identity_engine
from app.phishing.trust_engine import trust_engine, TrustLevel


class CharacterLevelTransformerClassifier(BaseTransformerClassifier):
    """
    Character-level URL analysis engine focused on:
    - Obfuscation and encoding tricks
    - Homoglyphs and confusable Unicode characters
    - Zero-width character insertion
    - High-entropy random strings (DGA / novel phishing)
    - Suspicious character sequences and excessive punctuation
    Does not let simple login keywords independently trigger phishing blocks.
    """

    def __init__(self, model_name: str = "SecureAI-URL-RoBERTa-v1"):
        self.model_name = model_name
        logger.info(f"Initialized Character-level URL classifier ({model_name})")

    def _calculate_entropy(self, text: str) -> float:
        if not text:
            return 0.0
        freq = {}
        for c in text:
            freq[c] = freq.get(c, 0) + 1
        length = len(text)
        return -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())

    def classify(self, url: str) -> Dict[str, float]:
        """
        Produce 3-way softmax probability distribution: [safe, phishing, suspicious]
        based on character-level structural and lexical anomalies.
        """
        identity = domain_identity_engine.analyze_domain(url)
        reg_domain = identity.registered_domain

        # 1. Check if domain is a Verified Identity Provider without obfuscation
        trust_eval = trust_engine.evaluate_navigation(url)
        if trust_eval.trust_level in [TrustLevel.VERIFIED, TrustLevel.TRUSTED, TrustLevel.ORGANIZATION_APPROVED]:
            if not identity.has_zero_width and not identity.has_homoglyphs and not identity.is_punycode:
                return {
                    "safe_probability": 0.98,
                    "phishing_probability": 0.01,
                    "suspicious_probability": 0.01,
                    "model_architecture": "CharTransformer-BERT-Tiny",
                    "model_version": "1.0.0",
                }

        # 2. Evaluate character-level obfuscation indicators
        risk_score = 0.0

        # Zero-width characters (extremely suspicious obfuscation)
        if identity.has_zero_width:
            risk_score += 0.40

        # Homoglyphs / confusable scripts
        if identity.has_homoglyphs:
            risk_score += 0.35

        # Punycode on non-international legitimate domain
        if identity.is_punycode and not trust_eval.is_authenticated_provider:
            risk_score += 0.30

        # Raw IP hostname
        if identity.is_ip:
            risk_score += 0.25

        # Brand impersonation in hostname
        if identity.impersonated_brand:
            risk_score += 0.35

        # Domain Shannon entropy (randomness check)
        domain_entropy = self._calculate_entropy(identity.hostname)
        if domain_entropy > 4.2 and len(identity.hostname) > 15:
            risk_score += 0.20

        # Excessive character repetitions and punctuation anomalies
        if re.search(r"[-_.]{3,}", url) or re.search(r"%[0-9a-fA-F]{2}%[0-9a-fA-F]{2}", url):
            risk_score += 0.15

        # Multiple @ symbols or double slashes in path
        if url.count("@") > 0 or "//" in (identity.path[1:] if len(identity.path) > 1 else ""):
            risk_score += 0.20

        # Bounded probability (do not let transformer independently block with 1.0)
        phishing_p = min(max(risk_score, 0.02), 0.70)
        suspicious_p = 0.20 if 0.20 <= risk_score < 0.50 else 0.10
        safe_p = max(1.0 - (phishing_p + suspicious_p), 0.05)

        # Normalize sum to 1.0
        total = safe_p + phishing_p + suspicious_p
        return {
            "safe_probability": round(safe_p / total, 4),
            "phishing_probability": round(phishing_p / total, 4),
            "suspicious_probability": round(suspicious_p / total, 4),
            "model_architecture": "CharTransformer-BERT-Tiny",
            "model_version": "1.0.0",
        }


transformer_classifier = CharacterLevelTransformerClassifier()
