# SecureAI Shield — Testing & Verification Guide

This document details the automated test suite, regression tests, and diagnostic scripts.

---

## 1. Running the Automated Test Suite

All 40 unit and integration tests use pytest and an in-memory SQLite database. Tests run completely offline with mocked external APIs to avoid burning API quotas:

```bash
cd backend
venv\Scripts\pytest tests -v
```

Expected output:
```text
======================= 40 passed in 5.32s ========================
```

---

## 2. Test Suite Breakdown

### Authentication & Legitimate Login Protection
- `tests/test_login_false_positives.py`: Critical regression tests verifying that legitimate authentication portals (Google Sign-In, Microsoft Azure AD, GitHub) receive `ALLOW` decisions and zero false-positive credential-harvesting alerts.
- `tests/test_authentication_hardening.py`: Validates enterprise Single Sign-On providers (Okta, GitLab, Salesforce, Slack) and detects Punycode lookalike domains (`xn--...`).

### SSRF Defense & Pre-Navigation Safety
- `tests/test_gateway_ssrf.py`: Validates that `SSRFGuard` rejects private LAN IPs (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), loopbacks (`127.0.0.1`, `localhost`), cloud metadata services (`169.254.169.254`), and unsupported schemes (`file://`, `ftp://`).

### Threat Intelligence Pipeline
- `tests/test_threat_intel_pipeline.py`: Validates parallel multi-provider orchestration, HTTP 429 rate limit backoff, 404 `NO_DATA` handling, differential cache TTLs, circuit breakers, and sensitive query parameter redaction (`ThreatIntelPrivacySanitizer`).

### Scan Persistence & SOC Alert Correlation
- `tests/test_scan_persistence.py`: Verifies that every pre-navigation inspection persists a canonical `WebsiteScan` record, high-risk attacks automatically create correlated `Alert` and `Incident` records, and verified login flows produce no false alerts.

### Phishing Detection & Central Risk Engine
- `tests/test_phishing.py`: Tests XGBoost feature extraction, lexical rule matching, and IP-based phishing classification.
- `tests/test_risk.py`: Confirms that risk engine weights sum to 1.00 and verifies transparent score arithmetic.

---

## 3. Subsystem Diagnostic Script

To perform a fast verification of all subsystems, models, database tables, and configured providers without exposing secrets, run:

```bash
cd backend
venv\Scripts\python verify_integrations.py
```

Expected output:
```text
=================================================================
   SecureAI Shield — Integration & Subsystem Verification
=================================================================

[1] Central Configuration & Secret Safety:
  Protection Mode:               PARTIAL
  Active TI / AI Providers:      nvidia
  Missing Optional Providers:    virustotal, abuseipdb, otx

[2] Core Subsystems:
  Database (14 tables)           PASS (READY)
  XGBoost Phishing Classifier    PASS (LOADED)
  Character-Level Transformer    PASS (INITIALIZED)
  Central Risk Engine            PASS (CALIBRATED)
  SSRF Security Guard            PASS (PROTECTING INGESTION)

[3] Threat Intelligence Providers:
  Threat Intel: virustotal       UNCONFIGURED (OPTIONAL)
  Threat Intel: abuseipdb        UNCONFIGURED (OPTIONAL)
  Threat Intel: otx              UNCONFIGURED (OPTIONAL)

[4] AI Reasoning Layer:
  NVIDIA NIM / CyberGPT Copilot  PASS (CONFIGURED - meta/llama-3.2-11b-vision-instruct)

=================================================================
  >>> SECUREAI SHIELD INTEGRATION STATUS: OPERATIONAL <<<
  Operating Mode: PARTIAL
=================================================================
```

---

## 4. Live Integration Tests (Optional)

To execute live external queries against third-party threat-intelligence APIs (only if valid API keys are configured and quota consumption is acceptable):

```bash
set RUN_LIVE_INTEGRATION_TESTS=true
venv\Scripts\python verify_integrations.py
```
