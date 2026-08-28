"""
Phishing Detection Tests
"""

import pytest
from httpx import AsyncClient
from app.phishing.rule_engine import RuleEngine
from app.phishing.feature_pipeline import extract_features


def test_rule_engine_ip_phishing():
    engine = RuleEngine()
    signals = engine.analyze("http://192.168.1.50/paypal/login/verify.php", {"password_fields": 1})

    signal_names = [s.signal for s in signals]
    assert "ip_based_url" in signal_names
    assert "credential_harvesting" in signal_names

    score = engine.calculate_rule_score(signals)
    assert score >= 50


def test_feature_extraction():
    url = "https://secure-login.bank-update.xyz/verify?session=12345"
    features = extract_features(url)

    assert features["url_length"] == len(url)
    assert features["is_suspicious_tld"] == 1.0
    assert features["num_phishing_keywords"] >= 2
    assert features["has_https"] == 1.0


@pytest.mark.asyncio
async def test_quick_analyze_endpoint(client: AsyncClient):
    res = await client.post(
        "/api/phishing/analyze/quick",
        json={"url": "http://185.220.101.42/secure-banking/login.xyz"},
    )
    assert res.status_code == 200
    data = res.json()
    assert "risk_score" in data
    assert "severity" in data
    assert data["risk_score"] > 30
