"""
Risk Engine Tests
"""

import pytest
from app.risk.engine import RiskEngine


def test_risk_engine_calculation():
    engine = RiskEngine()
    result = engine.calculate_risk(
        ml_score=90.0,
        ti_score=85.0,
        behavior_score=70.0,
        website_behavior_score=80.0,
        reputation_score=75.0,
        rule_score=85.0,
    )

    assert result["score"] >= 80.0
    assert result["severity"] == "critical"
    assert result["recommended_action"] == "block_and_alert"
    assert len(result["contributing_factors"]) > 0


def test_risk_weights_sum():
    engine = RiskEngine()
    total_weight = sum(engine.weights.values())
    assert abs(total_weight - 1.0) < 0.001
