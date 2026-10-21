"""
SecureAI Shield — ML Engine
XGBoost-based phishing detection with model abstraction for swappable classifiers.
"""

import os
import numpy as np
from typing import Optional, Dict, Any, List
from abc import ABC, abstractmethod
from app.phishing.feature_pipeline import extract_features, features_to_array, get_feature_names
from app.utils.logger import get_logger

logger = get_logger("ml_engine")

# Try importing ML libraries (graceful degradation if not installed)
try:
    import joblib
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    logger.warning("joblib not available — ML engine will use fallback scoring")

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False
    logger.warning("SHAP not available — explainability will use feature importance fallback")


class BaseClassifier(ABC):
    """Abstract classifier interface — all ML models must implement this."""

    @abstractmethod
    def predict(self, features: np.ndarray) -> Dict[str, Any]:
        """Return classification result with probability."""
        pass

    @abstractmethod
    def get_feature_importance(self, features: np.ndarray) -> List[Dict[str, float]]:
        """Return feature importance for the prediction."""
        pass

    @property
    @abstractmethod
    def model_info(self) -> Dict[str, str]:
        """Return model metadata (name, version, etc.)."""
        pass


class XGBoostClassifier(BaseClassifier):
    """XGBoost phishing URL classifier."""

    def __init__(self, model_path: str = None):
        self.model = None
        self.explainer = None
        self._model_path = model_path or os.path.join(
            os.path.dirname(__file__), "..", "..", "ml", "models", "xgboost_phishing.joblib"
        )
        self._load_model()

    def _load_model(self):
        """Load the trained model from disk."""
        if not ML_AVAILABLE:
            logger.warning("ML libraries not available, using heuristic fallback")
            return

        if os.path.exists(self._model_path):
            try:
                self.model = joblib.load(self._model_path)
                logger.info(f"XGBoost model loaded from {self._model_path}")
            except Exception as e:
                logger.error(f"Failed to load XGBoost model: {e}")
        else:
            logger.warning(f"No trained model found at {self._model_path} — using heuristic fallback")

    def predict(self, features: np.ndarray) -> Dict[str, Any]:
        """Predict phishing probability."""
        if self.model is None:
            return self._heuristic_predict(features)

        try:
            prediction = self.model.predict(features)[0]
            probabilities = self.model.predict_proba(features)[0]

            return {
                "classification": "phishing" if prediction == 1 else "safe",
                "phishing_probability": float(probabilities[1]) if len(probabilities) > 1 else float(prediction),
                "safe_probability": float(probabilities[0]) if len(probabilities) > 1 else 1.0 - float(prediction),
                "model_version": self.model_info["version"],
                "model_name": self.model_info["name"],
            }
        except Exception as e:
            logger.error(f"ML prediction failed: {e}")
            return self._heuristic_predict(features)

    def _heuristic_predict(self, features: np.ndarray) -> Dict[str, Any]:
        """Heuristic fallback when model is not available."""
        feature_names = get_feature_names()
        f = dict(zip(feature_names, features[0]))

        # Simple heuristic scoring based on key features
        risk = 0.0
        if f.get("has_ip_address", 0) > 0: risk += 0.25
        if f.get("is_suspicious_tld", 0) > 0: risk += 0.15
        if f.get("num_phishing_keywords", 0) >= 2: risk += 0.20
        if f.get("has_punycode", 0) > 0: risk += 0.20
        if f.get("has_at_symbol", 0) > 0: risk += 0.15
        if f.get("url_length", 0) > 150: risk += 0.10
        if f.get("num_subdomains", 0) >= 3: risk += 0.10
        if f.get("has_https", 0) == 0: risk += 0.05

        risk = min(risk, 0.99)

        return {
            "classification": "phishing" if risk > 0.5 else "safe",
            "phishing_probability": round(risk, 4),
            "safe_probability": round(1.0 - risk, 4),
            "model_version": "heuristic-v1",
            "model_name": "HeuristicFallback",
        }

    def get_feature_importance(self, features: np.ndarray) -> List[Dict[str, float]]:
        """Get SHAP feature importance for the prediction."""
        feature_names = get_feature_names()

        if self.explainer is None and self.model is not None and SHAP_AVAILABLE:
            try:
                self.explainer = shap.TreeExplainer(self.model)
            except Exception as e:
                logger.warning(f"SHAP TreeExplainer init failed: {e}")

        if self.explainer and self.model:
            try:
                shap_values = self.explainer.shap_values(features)
                if isinstance(shap_values, list):
                    shap_values = shap_values[1]  # Use phishing class
                importances = [
                    {"feature": name, "importance": float(val)}
                    for name, val in zip(feature_names, shap_values[0])
                ]
                importances.sort(key=lambda x: abs(x["importance"]), reverse=True)
                return importances[:10]
            except Exception as e:
                logger.error(f"SHAP explanation failed: {e}")

        # Fallback: use feature values as proxy for importance
        f = dict(zip(feature_names, features[0]))
        important_features = [
            {"feature": "has_ip_address", "importance": 30.0 * f.get("has_ip_address", 0)},
            {"feature": "is_suspicious_tld", "importance": 15.0 * f.get("is_suspicious_tld", 0)},
            {"feature": "num_phishing_keywords", "importance": 5.0 * f.get("num_phishing_keywords", 0)},
            {"feature": "has_punycode", "importance": 20.0 * f.get("has_punycode", 0)},
            {"feature": "has_at_symbol", "importance": 15.0 * f.get("has_at_symbol", 0)},
            {"feature": "url_length", "importance": min(f.get("url_length", 0) / 10, 15.0)},
            {"feature": "num_subdomains", "importance": 5.0 * min(f.get("num_subdomains", 0), 4)},
            {"feature": "has_https", "importance": -5.0 * f.get("has_https", 0)},
        ]
        important_features = [f for f in important_features if f["importance"] != 0]
        important_features.sort(key=lambda x: abs(x["importance"]), reverse=True)
        return important_features[:10]

    @property
    def model_info(self) -> Dict[str, str]:
        return {
            "name": "XGBoost",
            "version": "1.0.0",
            "type": "binary_classifier",
            "features": str(len(get_feature_names())),
        }


class MLEngine:
    """ML Engine orchestrator — manages multiple classifiers."""

    def __init__(self):
        self.primary_classifier = XGBoostClassifier()
        self._classifiers = {"xgboost": self.primary_classifier}

    def analyze_url(self, url: str, page_data: Dict[str, Any] = None) -> Dict[str, Any]:
        """Analyze a URL using the ML pipeline."""
        # Extract features
        features_dict = extract_features(url, page_data)
        features_array = features_to_array(features_dict)

        # Run primary classifier
        prediction = self.primary_classifier.predict(features_array)
        importance = self.primary_classifier.get_feature_importance(features_array)

        return {
            "url": url,
            "prediction": prediction,
            "feature_importance": importance,
            "features_extracted": len(features_dict),
        }

    def get_model_info(self) -> Dict[str, Any]:
        """Get information about all loaded models."""
        return {
            name: clf.model_info
            for name, clf in self._classifiers.items()
        }


# Singleton instance
ml_engine = MLEngine()
