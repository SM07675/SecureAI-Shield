# SecureAI Shield — Threat Intelligence & API Integration Guide

This document details how external threat-intelligence providers and AI services integrate into SecureAI Shield.

---

## 1. Third-Party Provider Overview

SecureAI Shield integrates three threat-intelligence providers and one AI reasoning provider:

| Provider | Indicator Types | Primary Responsibilities | Rate-Limit Handling | Circuit Breaker |
|---|---|---|---|---|
| **VirusTotal (v3)** | Domains, URLs, IPs, File Hashes | Domain/URL reputation, engine detections, category classification | HTTP 429 backoff, status `RATE_LIMITED` | Trips after 3 consecutive failures (60s cooldown) |
| **AbuseIPDB (v2)** | IP Addresses, Resolved Domains | IP abuse confidence score, reported malicious activities, Tor/hosting metadata | HTTP 429 backoff, status `RATE_LIMITED` | Trips after 3 consecutive failures (60s cooldown) |
| **AlienVault OTX (v1)** | Domains, Hostnames, IPs, URLs | Threat pulses, APT campaign association, malicious adversary infrastructure | HTTP 429 backoff, status `RATE_LIMITED` | Trips after 3 consecutive failures (60s cooldown) |
| **NVIDIA NIM** | Structured Security Evidence | Explaining risk reasoning, summarizing evidence without hallucination | Graceful fallback to heuristic explanations | Bounded 3.5s timeout |

---

## 2. API Key Management & Architecture

API keys **NEVER** leave the backend server:

```text
Chrome Extension (Client)
       │  (No API keys stored or transmitted)
       ▼
SecureAI Shield FastAPI Backend
       │
       ├── VirusTotal Provider (via backend/.env)
       ├── AbuseIPDB Provider  (via backend/.env)
       ├── AlienVault OTX Provider (via backend/.env)
       └── NVIDIA NIM Service (via backend/.env)
```

Keys must be defined in `backend/.env`:
```env
VIRUSTOTAL_API_KEY=your_virustotal_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
OTX_API_KEY=your_otx_key_here
NVIDIA_API_KEY=your_nvidia_nim_key_here
```

If any key is omitted or invalid:
1. The provider marks itself as `disabled` or `auth_error`.
2. The platform transitions into `PARTIAL` protection mode.
3. The server starts normally without crashing.
4. Remaining detectors (XGBoost, Transformer, DOM, JS, Rules) continue operating seamlessly.

---

## 3. Privacy Sanitizer (Pre-Flight Filter)

Before any destination URL is transmitted to external providers, the `ThreatIntelPrivacySanitizer` cleanses sensitive data:
- **Redacts Sensitive Parameters**: `token`, `password`, `key`, `code`, `secret`, `email`, `session`, `auth` are replaced with `[REDACTED]`.
- **Strips Fragments**: In-page `#anchors` are removed.
- **Extracts Registered Domains**: Resolves subdomains to registered domain for reputation lookups.
- **Asynchronous DNS Resolution**: Resolves hostnames to IPv4 locally before querying IP-only providers like AbuseIPDB.

---

## 4. Differential Caching Policy

Threat intelligence responses are cached in memory and in the `threat_intel_cache` database table:
- **Confirmed Malicious Indicators**: Cached for **24 hours** (`CACHE_TTL_POSITIVE=86400`).
- **Clean / No Data Indicators**: Cached for **10 minutes** (`CACHE_TTL_NEGATIVE=600`).
- **Rationale**: Fresh phishing campaigns initially have `NO_DATA` across third-party feeds; caching negative results for too long creates false negatives as campaigns are identified.

---

## 5. Normalized Response Schema

All providers normalize their output into the canonical `ThreatIntelResult` model:

```json
{
  "provider": "virustotal",
  "indicator": "phishing-portal.xyz",
  "indicator_type": "domain",
  "status": "success",
  "malicious": true,
  "malicious_count": 8,
  "suspicious_count": 2,
  "confidence": 0.85,
  "risk_level": "high",
  "evidence": [
    {
      "source": "virustotal",
      "category": "domain_reputation",
      "signal": "vt_8_engines_flagged_malicious",
      "detected": true,
      "confidence": 0.85,
      "score_contribution": 20.0,
      "metadata": {
        "malicious_count": 8,
        "suspicious_count": 2
      }
    }
  ],
  "latency_ms": 412.5,
  "cached": false
}
```

---

## 6. Central Risk Engine Fusion

Providers **never** unilaterally set the risk score to 100. All provider signals are converted into `SecurityEvidence` objects and evaluated by the Central Risk Engine:

```python
score = (
    0.25 * ml_detection +
    0.20 * threat_intelligence +
    0.20 * rule_engine +
    0.15 * website_behavior +
    0.15 * behavior_analysis +
    0.05 * reputation
)
```

Verified authentic identity providers (Google, Microsoft, Okta, Slack, etc.) receive trust calibration credits, guaranteeing zero false positives during legitimate business workflows.
