# SecureAI Shield — REST & WebSocket API Specification

## Base URLs
- REST API: `http://localhost:8000`
- WebSocket: `ws://localhost:8000/ws/soc`
- Interactive OpenAPI Docs: `http://localhost:8000/docs`

---

## 1. Authentication (`/api/auth`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/api/auth/register` | Register new user account | No |
| `POST` | `/api/auth/login` | Login and receive JWT access & refresh tokens | No |
| `POST` | `/api/auth/refresh` | Exchange refresh token for new access token | No |
| `GET`  | `/api/auth/me` | Fetch authenticated user profile | Yes (Bearer) |
| `GET`  | `/api/auth/users` | List all users | Yes (Admin) |

## 2. Phishing Analysis (`/api/phishing`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/api/phishing/analyze` | Deep URL security & ML feature analysis | Yes |
| `POST` | `/api/phishing/analyze/quick` | Fast URL risk check for browser extensions | No |
| `POST` | `/api/phishing/analyze/batch` | Batch evaluate up to 50 URLs | Yes |
| `GET`  | `/api/phishing/models` | List active ML model metadata & versions | Yes |

## 3. Threat Intelligence (`/api/threat-intelligence`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/api/threat-intelligence/lookup` | Multi-source indicator check (VT, AbuseIPDB, OTX) | Yes |
| `GET`  | `/api/threat-intelligence/providers` | Provider API configuration status | Yes |

## 4. Risk Engine (`/api/risk`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/api/risk/calculate` | Compute weighted composite risk score (0-100) | Yes |
| `GET`  | `/api/risk/weights` | Retrieve current weight distribution | Yes |
| `PUT`  | `/api/risk/weights` | Update engine weights (Analyst / Admin) | Yes (Analyst) |

## 5. Alerts & Incidents (`/api/alerts`, `/api/incidents`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `GET`  | `/api/alerts/` | Query security alerts with severity filters | Yes |
| `POST` | `/api/alerts/` | Ingest new security alert | Yes |
| `PATCH`| `/api/alerts/{id}` | Update alert status / True Positive feedback | Yes (Analyst) |
| `GET`  | `/api/incidents/` | Query security incidents | Yes |
| `POST` | `/api/incidents/` | Create new incident ticket | Yes |
| `PATCH`| `/api/incidents/{id}` | Update status, timeline, analyst notes | Yes (Analyst) |

## 6. CyberGPT Copilot & RAG (`/api/copilot`, `/api/rag`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/api/copilot/chat` | Context-aware chat with AI Security Copilot | Yes |
| `POST` | `/api/copilot/analyze` | Ask Copilot to analyze raw log or IOC evidence | Yes |
| `GET`  | `/api/rag/search` | Search MITRE ATT&CK and playbook knowledge | Yes |

## 7. SIEM & IDS Webhooks (`/api/integrations`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `POST` | `/api/integrations/webhook/wazuh` | Wazuh agent alert ingestion | Secret Token |
| `POST` | `/api/integrations/webhook/suricata` | Suricata EVE-JSON alert ingestion | Secret Token |
| `POST` | `/api/integrations/webhook/zeek` | Zeek network log ingestion | Secret Token |

## 8. Simulation Lab (`/api/simulation`)
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| `GET`  | `/api/simulation/scenarios` | List available safe attack scenarios | Yes |
| `POST` | `/api/simulation/run/{id}` | Execute end-to-end synthetic scenario | Yes |
