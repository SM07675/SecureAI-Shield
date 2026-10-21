# SecureAI Shield — Environment Variables & Configuration

This document specifies all environment variables utilized across the SecureAI Shield platform.

---

## Environment File Location

All backend local secrets must be defined in:
```text
backend/.env
```
A template containing no secrets is provided at:
```text
backend/.env.example
```

---

## Configuration Variables Reference

### Core Application Settings
| Variable | Default | Description |
|---|---|---|
| `ENVIRONMENT` | `development` | Deployment environment (`development`, `staging`, `production`) |
| `DEBUG` | `false` | Enable verbose debugging logs |
| `DATABASE_URL` | `sqlite+aiosqlite:///./secureai_shield.db` | SQLAlchemy async database connection URI |
| `JWT_SECRET` | `change-me-in-production...` | Secret key for signing user auth tokens |
| `JWT_ALGORITHM` | `HS256` | Token signing algorithm |
| `JWT_EXPIRATION_HOURS` | `24` | Token expiration duration in hours |
| `CORS_ORIGINS` | `["http://localhost:5173"]` | JSON list of allowed CORS origins |

### Threat Intelligence Provider API Keys
| Variable | Required? | Description |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | Optional | VirusTotal v3 API key for URL, domain, IP, and file hash reputation |
| `ABUSEIPDB_API_KEY` | Optional | AbuseIPDB v2 API key for IP abuse confidence and attack reporting |
| `OTX_API_KEY` | Optional | AlienVault OTX API key for IOC threat pulses and campaign intelligence |
| `THREAT_INTEL_ENABLED` | `true` | Master toggle to enable/disable external threat-intelligence lookups |

### Provider Bounded Timeouts & Circuit Breakers
| Variable | Default | Description |
|---|---|---|
| `VT_TIMEOUT` | `3.5` | Timeout in seconds for VirusTotal API calls |
| `ABUSEIPDB_TIMEOUT` | `3.0` | Timeout in seconds for AbuseIPDB API calls |
| `OTX_TIMEOUT` | `3.5` | Timeout in seconds for AlienVault OTX API calls |
| `NVIDIA_TIMEOUT` | `3.5` | Timeout in seconds for NVIDIA NIM AI requests |
| `CACHE_TTL_POSITIVE` | `86400` | Cache time-to-live (seconds) for confirmed malicious indicators (24 hours) |
| `CACHE_TTL_NEGATIVE` | `600` | Cache time-to-live (seconds) for clean or no-data indicators (10 minutes) |
| `CIRCUIT_BREAKER_MAX_FAILURES`| `3` | Number of consecutive provider failures before tripping circuit breaker |
| `CIRCUIT_BREAKER_COOLDOWN_SEC`| `60` | Cooldown duration (seconds) before attempting to re-engage a tripped provider |

### AI Reasoning & CyberGPT Copilot
| Variable | Default | Description |
|---|---|---|
| `NVIDIA_API_KEY` | `""` | NVIDIA NIM API key for llama-3.2 or equivalent LLMs |
| `LLM_PROVIDER` | `nvidia` | AI reasoning provider (`nvidia`, `ollama`, `heuristic`) |
| `LLM_MODEL` | `meta/llama-3.2-11b-vision-instruct` | LLM model identifier |
| `LLM_BASE_URL` | `https://integrate.api.nvidia.com/v1`| LLM API base endpoint |

---

## Startup Protection Modes

On backend initialization, SecureAI Shield automatically reports its protection mode:

- **`FULL`**: All three threat intelligence providers (`virustotal`, `abuseipdb`, `otx`) and `nvidia` AI are configured.
- **`PARTIAL`**: One or more optional external providers are missing. All internal engines (XGBoost, Transformer, DOM/Form, JS, Redirect, Lexical Rules) remain 100% functional.
- **`DEGRADED`**: Threat intelligence is disabled or circuit breakers are currently tripped.
