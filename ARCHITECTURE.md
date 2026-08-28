# SecureAI Shield — System Architecture

## Overview

SecureAI Shield operates on a hybrid client-server defensive model designed to intercept credential harvesting and browser-borne attacks in real-time, while escalating telemetry into a centralized Security Operations Center (SOC) with AI-powered investigation.

```
┌─────────────────────────────────────────────────────────────┐
│                    Chrome Browser Extension                 │
│  ┌───────────────────────┐       ┌───────────────────────┐  │
│  │ DOM & Form Interceptor│       │ Local Heuristic Engine│  │
│  └───────────┬───────────┘       └───────────┬───────────┘  │
│              └───────────────┬───────────────┘              │
│                              │                              │
│                 Background Service Worker                   │
└──────────────────────────────┼──────────────────────────────┘
                               │ HTTPS / JSON & WebSockets
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                     FastAPI API Gateway                     │
│  ┌───────────────┐   ┌────────────────┐   ┌───────────────┐ │
│  │ Rate Limiter  │   │ JWT Auth & RBAC│   │ CORS & Sec Hdr│ │
│  └───────┬───────┘   └────────┬───────┘   └───────┬───────┘ │
└──────────┼────────────────────┼───────────────────┼─────────┘
           │                    │                   │
           ▼                    ▼                   ▼
┌─────────────────────────────────────────────────────────────┐
│                   Security Processing Layer                 │
│  ┌───────────────────┐               ┌───────────────────┐  │
│  │ Phishing Analyzer │               │ Threat Intel Hub  │  │
│  │ • Rule Engine     │               │ • VirusTotal      │  │
│  │ • XGBoost v1.0.0  │               │ • AbuseIPDB       │  │
│  │ • Char-Transformer│               │ • AlienVault OTX  │  │
│  │ • SHAP Explainer  │               │ • Memory/Redis TTL│  │
│  └─────────┬─────────┘               └─────────┬─────────┘  │
│            │                                   │            │
│            ▼                                   ▼            │
│  ┌───────────────────┐               ┌───────────────────┐  │
│  │ Behavior Analytics│               │ SIEM Ingestion    │  │
│  │ • Isolation Forest│               │ • Wazuh Agent     │  │
│  │ • Anomaly Vector  │               │ • Suricata IDS    │  │
│  │ • Baseline Engine │               │ • Zeek Flow Logs  │  │
│  └─────────┬─────────┘               └─────────┬─────────┘  │
└────────────┼───────────────────────────────────┼────────────┘
             │                                   │
             └─────────────────┬─────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────┐
│                   Centralized Risk Engine                   │
│                                                             │
│       Final Score = 25% ML + 20% TI + 20% Behavior          │
│                   + 15% Site + 10% Rep + 10% Rules          │
│                                                             │
│       Severity: SAFE (0-20) | LOW (21-40) | MED (41-60)     │
│                 HIGH (61-80) | CRITICAL (81-100)            │
└──────────────────────────────┬──────────────────────────────┘
                               │
         ┌─────────────────────┼─────────────────────┐
         ▼                     ▼                     ▼
┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
│ Response Engine │   │   CyberGPT AI   │   │  SOC Dashboard  │
│ • Policy IF/THEN│   │ • LLM / Ollama  │   │ • React / Vite  │
│ • Auto-Block    │   │ • RAG Knowledge │   │ • Attack Graph  │
│ • Incident Gen  │   │ • Report Export │   │ • Live Stream   │
└─────────────────┘   └─────────────────┘   └─────────────────┘
```

## Data Privacy Principles

1. **Zero Full-DOM Transmission:** The extension analyzes forms, password inputs, and DOM structures client-side, transmitting only numerical feature counts and hostnames.
2. **Minimal Log Retention:** Browsing history is never stored; only security events crossing anomaly or risk thresholds enter database storage.
3. **Local Degraded Mode:** If the backend is unreachable or the user enables Privacy Mode, the extension falls back entirely to local regex heuristics and local blocklists.
