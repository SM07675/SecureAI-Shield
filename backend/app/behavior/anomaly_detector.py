"""
SecureAI Shield — Anomaly Detector
Isolation Forest-based behavior anomaly detection for user activity signals.
"""

import numpy as np
from typing import Dict, Any, List, Optional
from app.utils.logger import get_logger

logger = get_logger("anomaly_detector")

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    logger.warning("scikit-learn not available, using heuristic anomaly detector")


class AnomalyDetector:
    """Detects abnormal user browsing and authentication behaviors."""

    def __init__(self, contamination: float = 0.05):
        self.contamination = contamination
        self.model: Optional[IsolationForest] = None
        self._is_trained = False
        if SKLEARN_AVAILABLE:
            self._init_baseline_model()

    def _init_baseline_model(self):
        """Initialize and fit with baseline normal user activity distributions."""
        # Baseline features: [visits_per_hour, risky_site_ratio, failed_logins, download_volume_mb, off_hours_ratio]
        np.random.seed(42)
        normal_samples = np.random.normal(
            loc=[15.0, 0.02, 0.1, 5.0, 0.05],
            scale=[5.0, 0.01, 0.3, 3.0, 0.02],
            size=(500, 5),
        )
        normal_samples = np.clip(normal_samples, a_min=0, a_max=None)

        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100,
        )
        self.model.fit(normal_samples)
        self._is_trained = True

    def evaluate_behavior_vector(self, feature_vector: List[float]) -> Dict[str, Any]:
        """
        Evaluate a 5-element feature vector:
        [visits_per_hour, risky_site_ratio, failed_logins, download_volume_mb, off_hours_ratio]
        """
        features = np.array([feature_vector])

        if self.model and self._is_trained:
            try:
                pred = self.model.predict(features)[0]  # -1 for anomaly, 1 for normal
                score_raw = self.model.decision_function(features)[0]
                # Normalize decision function score: lower value means more abnormal
                anomaly_probability = float(np.clip(1.0 - (score_raw + 0.5), 0.0, 1.0))

                is_anomaly = pred == -1
                return {
                    "is_anomaly": bool(is_anomaly),
                    "anomaly_score": round(anomaly_probability * 100, 1),
                    "confidence": round(abs(float(score_raw)), 4),
                    "method": "IsolationForest",
                }
            except Exception as e:
                logger.error(f"Isolation Forest evaluation error: {e}")

        # Heuristic fallback
        visits, risky, failed, dl, offhours = feature_vector
        risk = 0.0
        if risky > 0.15: risk += 35
        if failed >= 3: risk += 30
        if dl > 50: risk += 20
        if offhours > 0.5: risk += 15

        risk = min(risk, 100.0)
        return {
            "is_anomaly": risk >= 50,
            "anomaly_score": round(risk, 1),
            "confidence": 0.75,
            "method": "HeuristicFallback",
        }


anomaly_detector = AnomalyDetector()
