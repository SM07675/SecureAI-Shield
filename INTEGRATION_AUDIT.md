# SecureAI Shield — Comprehensive Integration & Architecture Audit
**Document:** INTEGRATION_AUDIT.md  
**Generated:** 2026-09-17  
**Platform Version:** 1.0.0  
**Environment:** Python 3.14.6 / FastAPI / SQLite (aiosqlite) / React 18 / Chrome Extension Manifest V3

---

## 1. Executive Summary

This document performs an exhaustive, evidence-based integration audit of **SecureAI Shield**. Every subsystem has been traced across actual source code, file structures, routes, execution paths, and live tests.

### Subsystem Classification Summary

| Subsystem | Classification | Primary File(s) | Status Summary |
|---|---|---|---|
| **Chrome Extension (MV3)** | **WORKING** | `extension/public/manifest.json`, `extension/vite.config.ts` | Builds to `extension/dist`, valid MV3 declarative rules & permissions. |
| **Service Worker** | **WORKING** | `extension/src/background/index.ts` | Intercepts `onBeforeNavigate`, handles trust fast-path, badge updates. |
| **Content Scripts** | **WORKING** | `extension/src/content/index.ts`, `dom-analyzer.ts`, `behavior-monitor.ts` | Structural metadata extracted, form/download listeners active. |
| **Popup UI** | **WORKING** | `extension/src/popup/Popup.tsx`, `index.html` | Displays tab risk score, severity, status, and telemetry. |
| **Interstitial Screens** | **WORKING** | `extension/src/gateway/index.html`, `extension/src/warning/index.html` | Isolated gateway inspection screen and full-page block warning. |
| **Backend API (FastAPI)** | **WORKING** | `backend/app/main.py` | 18 API routers mounted, rate-limiting, CORS, global error handling. |
| **Database Layer** | **PARTIAL** | `backend/app/database.py`, `backend/app/models/` | Async SQLite/SQLAlchemy operational; lacks unified `WebsiteScan` persistence model. |
| **XGBoost Phishing Classifier** | **WORKING** | `backend/app/phishing/ml_engine.py`, `backend/ml/models/xgboost_phishing.joblib` | 32-feature vector correctly extracted and loaded via joblib. |
| **SHAP Explainability** | **WORKING** | `backend/app/phishing/ml_engine.py` | Uses `shap.TreeExplainer` when available; graceful fallback to feature weights. |
| **Character Transformer** | **DISCONNECTED** | `backend/app/phishing/transformer_engine.py` | Implemented (entropy, homoglyphs, zero-width, punycode), but NOT called by scan pipeline. |
| **Isolation Forest** | **WORKING** | `backend/app/behavior/anomaly_detector.py`, `service.py` | Outlier isolation on user behavior vectors; not in per-URL fast-path. |
| **VirusTotal Integration** | **PARTIAL** | `backend/app/threat_intelligence/virustotal.py` | API client implemented; unconfigured key, lacks privacy filter, 404/429 handling, client reuse. |
| **AbuseIPDB Integration** | **BROKEN / DISCONNECTED** | `backend/app/threat_intelligence/abuseipdb.py` | Only supports IP lookup; rejects domain lookups without resolving IP first. |
| **AlienVault OTX Integration** | **PARTIAL** | `backend/app/threat_intelligence/otx.py` | DirectConnect client implemented; unconfigured key, lacks rate limit backoff & pooling. |
| **NVIDIA / LLM (CyberGPT)** | **WORKING (DISCONNECTED)** | `backend/app/copilot/router.py`, `service.py` | Active key in `.env`, OpenAI-compatible client works; not wired to real-time scan explanation. |
| **DOM Scanner** | **WORKING** | `backend/app/gateway/service.py`, `extension/src/content/dom-analyzer.ts` | Classifies forms, inputs, password fields, hidden iframes. |
| **JavaScript Scanner** | **WORKING** | `backend/app/gateway/service.py` | Regex static analysis for keyloggers, DOM scrapers, beacons, dynamic eval. |
| **Redirect Scanner** | **PARTIAL** | `backend/app/gateway/service.py` | Follows redirects via HTTP client; lacks recursive multi-hop per-hop inspection. |
| **Form Scanner** | **WORKING** | `backend/app/gateway/service.py` (`_analyze_forms`, `_classify_field`) | Categorizes financial, auth, identity, and personal input fields. |
| **Malvertising Scanner** | **PARTIAL** | `backend/app/gateway/service.py`, `extension/src/content/dom-analyzer.ts` | Detects hidden iframes and ad/tracker domains, but lacks explicit malvertising classes. |
| **Central Risk Engine** | **DISCONNECTED** | `backend/app/risk/engine.py` | Weighted fusion engine exists, but Gateway and Phishing services compute separate ad-hoc scores. |
| **Scan Persistence** | **NOT IMPLEMENTED** | `backend/app/gateway/router.py`, `service.py` | Scans return to extension but are NEVER stored in the database. |
| **Dashboard** | **PARTIAL** | `frontend/src/pages/Dashboard.tsx`, `SystemHealth.tsx` | Dashboard works with simulated/alert data; mismatch in SystemHealth provider schema. |
| **WebSockets** | **WORKING** | `backend/app/websocket/manager.py`, `backend/app/main.py` | Broadcasts `/ws/soc` events; client connection manager operational. |
| **Alerts Subsystem** | **WORKING** | `backend/app/alerts/router.py`, `models/alert.py` | Models and endpoints ready; scans fail to auto-generate alerts on high/critical. |
| **Incidents Subsystem** | **WORKING** | `backend/app/incidents/router.py`, `models/incident.py` | CRUD and containment endpoints ready; not triggered automatically by critical scans. |
| **Attack Graph** | **WORKING** | `backend/app/attack_graph/service.py` | Generates graph for incident IDs; lacks live link to ad-hoc website scans. |
| **CyberGPT** | **WORKING** | `backend/app/copilot/router.py`, `service.py` | Context grounding queries incidents/alerts; cannot explain unscanned websites. |

---

## 2. Detailed Subsystem Audit

### 2.1 Threat Intelligence Providers & Orchestration

#### VirusTotal (`backend/app/threat_intelligence/virustotal.py`)
- **Status:** `PARTIAL`
- **Configuration:** `VIRUSTOTAL_API_KEY` is currently empty in `.env`.
- **Defects:**
  1. `lookup_url` sends the full URL encoded via base64, including query parameters such as `?token=`, `?password=`, violating user privacy.
  2. HTTP 404 (indicator unknown to VT) is treated as an error (`HTTP 404`) instead of a valid `NO_DATA` status.
  3. HTTP 429 (Rate limited) is not caught as `RATE_LIMITED` to trigger cooldown.
  4. Every query instantiates a new `httpx.AsyncClient(timeout=15)` instead of using connection pooling.

#### AbuseIPDB (`backend/app/threat_intelligence/abuseipdb.py`)
- **Status:** `BROKEN / DISCONNECTED for domains`
- **Configuration:** `ABUSEIPDB_API_KEY` is currently empty in `.env`.
- **Defects:**
  1. `lookup_domain` immediately returns `error="Domain lookup not supported by AbuseIPDB"`.
  2. In reality, the domain should be resolved via DNS to its IPv4 address, and the IP should then be queried against AbuseIPDB.
  3. Consequently, in the primary gateway lookup (`threat_intel_service.lookup(hostname, "domain")`), AbuseIPDB is 100% dead.

#### AlienVault OTX (`backend/app/threat_intelligence/otx.py`)
- **Status:** `PARTIAL`
- **Configuration:** `OTX_API_KEY` is currently empty in `.env`.
- **Defects:**
  1. No rate limit (HTTP 429) backoff or error handling.
  2. Unbounded client creation per call.
  3. Returns raw pulse count without normalizing into the canonical `SecurityEvidence` structure.

#### Threat Intel Service & Orchestrator (`backend/app/threat_intelligence/service.py`)
- **Status:** `PARTIAL`
- **Defects:**
  1. In-memory dictionary cache `_cache` with a flat 1-hour TTL. Does not differentiate positive (malicious) TTL from negative (clean/no data) TTL.
  2. Does NOT utilize the existing `ThreatIntelCache` SQLAlchemy database model (`backend/app/models/threat_intel.py`).
  3. No URL privacy sanitizer.
  4. Does not return the normalized schema specified by Section 11 of the requirement.

---

### 2.2 Machine Learning & Deep Learning Engines

#### XGBoost Phishing Classifier (`backend/app/phishing/ml_engine.py`)
- **Status:** `WORKING`
- **Details:** Model loaded from `backend/ml/models/xgboost_phishing.joblib`. 32 features extracted in strict order by `backend/app/phishing/feature_pipeline.py`.
- **Verification:** Verified by unit tests `test_feature_extraction` and `test_quick_analyze_endpoint`.

#### Character Transformer (`backend/app/phishing/transformer_engine.py`)
- **Status:** `DISCONNECTED`
- **Defects:**
  1. `transformer_classifier` is fully implemented in `transformer_engine.py` with entropy calculation, homoglyph detection, zero-width detection, and Punycode checking.
  2. However, it is NEVER imported or called in `backend/app/gateway/service.py` or `backend/app/phishing/service.py`!
  3. Its probability output is completely absent from the scan scoring pipeline.

#### Behavioral Anomaly Detector (`backend/app/behavior/anomaly_detector.py`)
- **Status:** `WORKING`
- **Details:** Isolation Forest operates on user session vectors (visits/hr, risky ratio, download MB). Operates out-of-band for SOC profiling.

---

### 2.3 Pre-Navigation Gateway & Scanners (`backend/app/gateway/service.py`)

#### isolated HTTP Fetch & SSRF Vulnerability
- **Status:** `BROKEN / SECURITY RISK`
- **Defects:**
  1. `httpx.AsyncClient().get(target_url)` does NOT check for private IP addresses (`127.0.0.1`, `10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), `localhost`, link-local (`169.254.169.254`), or non-HTTP schemes (`file://`, `gopher://`).
  2. A malicious user or script could point the scanner to internal cloud metadata services.
  3. Must add strict SSRF validation rejecting private/loopback/cloud-metadata targets before fetching.

#### Form & Data Flow Scanner
- **Status:** `WORKING`
- **Details:** Extracts form targets, method, sensitive field categories (financial, auth, identity). Checks same-origin vs cross-origin destination.

#### JavaScript Static Analysis
- **Status:** `WORKING`
- **Details:** Scans for keylogger event listeners, DOM input scraping, background beacons, dynamic code evaluation.

---

### 2.4 Central Risk Engine & Score Disconnect

- **File:** `backend/app/risk/engine.py` vs `backend/app/gateway/service.py` vs `backend/app/phishing/service.py`
- **Status:** `DISCONNECTED`
- **The Problem:**
  - `RiskEngine` defines weighted multi-signal fusion: ML (25%), Threat Intel (20%), Behavior (20%), Website Behavior (15%), Reputation (10%), Rules (10%).
  - BUT `GatewayInspectionService` has its own `_calculate_transparent_risk_score` function with hardcoded point additions/deductions.
  - AND `PhishingService` has its own `_calculate_composite_score` (`rule_score * 0.4 + ml_score * 0.6`).
  - Result: The central `RiskEngine` is completely bypassed during live scans! There is no single source of truth for risk calculation.

---

### 2.5 Scan Persistence & Unified Evidence Store

- **Status:** `NOT IMPLEMENTED`
- **Defects:**
  - Neither `/api/gateway/inspect` nor `/api/phishing/analyze/quick` stores scan results in the database.
  - No `scan_id`, `navigation_id`, detector latency, provider execution metadata, or score breakdown is persisted.
  - When the user views the dashboard or CyberGPT, they cannot inspect past website scans because they simply evaporated after the HTTP response was sent.

---

### 2.6 Dashboard & Frontend Discrepancies

- **Files:** `frontend/src/pages/SystemHealth.tsx`, `Dashboard.tsx`, `backend/app/main.py`
- **Status:** `PARTIAL`
- **Defects:**
  - In `backend/app/main.py`: `GET /health` returns `threat_intelligence: [...]` as a list of dicts.
  - In `frontend/src/pages/SystemHealth.tsx`: Expects `health.components.threat_intelligence` to be a dictionary keyed by provider name (`health?.components?.threat_intelligence?.[provName.toLowerCase()]`).
  - Result: Provider cards in `SystemHealth.tsx` always fall back to defaults or fail to render live failure/breaker counts.
  - Dashboard recent alerts only reflect seeded or simulation alerts, never actual user navigation scans.

---

### 2.7 CyberGPT & AI Reasoning

- **Files:** `backend/app/copilot/router.py`, `service.py`
- **Status:** `WORKING (DISCONNECTED from scans)`
- **Details:**
  - Configured with valid `NVIDIA_API_KEY` in `.env`. Calls `meta/llama-3.2-11b-vision-instruct` via `https://integrate.api.nvidia.com/v1`.
  - Grounds on incidents, alerts, and RAG chunks.
  - BUT because scans are not saved as alerts or scan records, asking CyberGPT "Why was this website blocked?" falls back to generic explanation because the scan record does not exist in the database!

---

## 3. Current Real Pipeline vs. Target Pipeline

### Current Real Execution Path Today
```text
User navigates to URL
  ↓
Extension background/index.ts
  ↓
Is host in hardcoded GLOBAL_VERIFIED_PROVIDERS?
  ├── YES → ALLOW (Fast path)
  └── NO  → evaluateUrlLocally()
              ├── score < 30 → ALLOW (Passive monitoring)
              └── score >= 30 → Redirect to src/gateway/index.html?target=...
                                  ↓
                        fetch(/api/gateway/inspect)
                                  ↓
                        backend/app/gateway/service.py
                                  ├── Isolated HTTP fetch (NO SSRF CHECK)
                                  ├── _analyze_forms()
                                  ├── _analyze_scripts()
                                  ├── _map_data_destinations()
                                  ├── trust_engine.evaluate_navigation()
                                  ├── threat_intel_service.lookup(host, "domain")
                                  │     ├── VT (unconfigured / no key)
                                  │     ├── AbuseIPDB (fails: domain unsupported)
                                  │     └── OTX (unconfigured / no key)
                                  ├── phishing_service.analyze_url() [XGBoost only]
                                  │     └── Transformer NOT called
                                  ├── _calculate_transparent_risk_score() [Ad-hoc formula]
                                  │     └── Central RiskEngine NOT called
                                  ├── NO DATABASE PERSISTENCE
                                  └── Return JSON report to Extension Gateway UI
```

### Target Unified Pipeline Required
```text
USER CLICKS URL
        ↓
EXTENSION (Background Service Worker)
        ↓
NORMALIZE URL & PRIVACY SANITIZATION
        ↓
FAST LOCAL CHECK (Rules + Local Trust)
        ↓
ALLOW (Low Risk) OR DEEP SCAN (Suspicious/Unknown)
        ↓
ISOLATED GATEWAY INSPECTION (SSRF Protected)
   ┌──────────────┼──────────────┬──────────────┐
   ↓              ↓              ↓              ↓
 DOM/FORMS    JAVASCRIPT    REDIRECTS    THREAT INTEL (Parallel)
                  │                            ├── VT (URL & Domain)
                  │                            ├── AbuseIPDB (Resolved IP)
                  │                            └── OTX (URL & Domain)
                  │                                  ↓
                  │                          Normalized Evidence
   └──────────────┴──────────────┬──────────────┘
                                 ↓
                  ML MODELS (XGBoost + Char Transformer)
                                 ↓
                  SECURITY EVIDENCE NORMALIZATION
                                 ↓
                  CENTRAL RISK ENGINE (Unified Scoring)
                                 ↓
                  FINAL RISK SCORE + SEVERITY + DECISION
                                 ↓
                  AI/LLM EVIDENCE EXPLANATION (Optional / Async)
                                 ↓
                  DATABASE PERSISTENCE (WebsiteScan + Alert if High/Crit)
                                 ↓
                  WEBSOCKET BROADCAST (SCAN_COMPLETED / CRITICAL_THREAT)
        ┌────────────────────────┼────────────────────────┐
        ↓                        ↓                        ↓
  EXTENSION UI              DASHBOARD LIVE FEED       CYBERGPT & ATTACK GRAPH
(ALLOW/WARN/BLOCK)       (Inspectable Report)       (Grounded in Real Scan ID)
```

---

## 4. Priority Remediation Roadmap

1. **Security & Configuration (Phases 1-2):**
   - Create `backend/.env.example` with standard keys.
   - Implement strict SSRF filter in gateway inspector (block private IPs, localhost, metadata IP `169.254.169.254`, invalid schemes).
   - Implement `ThreatIntelPrivacySanitizer` to scrub sensitive query parameters before any external API lookup.

2. **Threat Intelligence Layer (Phases 3-6):**
   - Refactor `BaseThreatIntelProvider` with standardized status enum: `SUCCESS`, `NO_DATA`, `TIMEOUT`, `RATE_LIMITED`, `AUTH_ERROR`, `NETWORK_ERROR`, `PROVIDER_ERROR`, `DISABLED`.
   - Fix AbuseIPDB to resolve domains to IPv4 asynchronously before lookup.
   - Implement connection pooling (`httpx.AsyncClient` singleton per provider).
   - Differentiate positive cache TTL (e.g. 24h) from negative cache TTL (e.g. 10m).
   - Connect `threat_intel_service` to database cache `ThreatIntelCache`.

3. **Detection Pipeline & Central Risk Engine (Phases 7-10):**
   - Connect `CharacterLevelTransformerClassifier` into the scan pipeline alongside XGBoost.
   - Unify scoring in `backend/app/risk/engine.py` as the sole source of truth for risk calculation.
   - Normalize all signals into `SecurityEvidence` objects.

4. **Persistence, Observability & UI (Phases 11-15):**
   - Create `WebsiteScan` database model for complete scan telemetry persistence.
   - Automatically generate `Alert` and correlate `Incident` for High/Critical scans.
   - Fix `GET /health` and `SystemHealth.tsx` schema compatibility.
   - Enable CyberGPT to query and explain specific `scan_id` evidence.

5. **Testing & Verification (Phases 16-20):**
   - Comprehensive test suite covering mock providers, rate limits, timeouts, legitimate logins, phishing simulations, and end-to-end integration.
