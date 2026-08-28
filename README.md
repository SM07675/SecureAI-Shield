# 🛡️ SecureAI Shield

### AI-Powered Browser Security & Autonomous SOC Platform

SecureAI Shield is a comprehensive cybersecurity platform combining **AI-powered browser security**, **real-time phishing detection**, **threat intelligence**, **behavioral analytics**, and a full **Security Operations Center (SOC)** with an **AI Security Copilot**.

---

## 🏗️ Architecture

```
Browser Extension → FastAPI Gateway → Security Processing → AI Detection
                                         ↓
                        Threat Intelligence ← VirusTotal, AbuseIPDB, OTX
                                         ↓
                              Risk Engine (0-100 Score)
                                         ↓
                    Alert → SOC Dashboard → CyberGPT → Response
```

## ✨ Key Features

| Feature | Description |
|---------|-------------|
| **Multi-Layer AI Detection** | Rules + XGBoost + Threat Intel + Behavior Analysis |
| **Browser Extension** | Chrome Manifest V3 with real-time website analysis |
| **SOC Dashboard** | Professional security monitoring with 7+ pages |
| **CyberGPT Copilot** | AI assistant for alert investigation & reporting |
| **Threat Intelligence** | VirusTotal, AbuseIPDB, AlienVault OTX integration |
| **Explainable AI** | SHAP-based explanations for every detection |
| **Risk Engine** | Configurable weighted score fusion (0-100) |
| **Real-Time Alerts** | WebSocket-based live alert delivery |
| **Incident Management** | Full lifecycle with timeline & audit trail |
| **Simulation Mode** | 6 safe attack scenarios for demonstration |
| **Privacy-First** | Minimal data collection, user controls |
| **Policy Engine** | Configurable IF/THEN response rules |

## 📁 Project Structure

```
SecureAI-Shield/
├── backend/           # FastAPI + Python backend
│   ├── app/           # Application modules
│   │   ├── auth/      # JWT authentication & RBAC
│   │   ├── phishing/  # Rule engine + ML engine
│   │   ├── threat_intelligence/  # VT, AbuseIPDB, OTX
│   │   ├── risk/      # Risk scoring engine
│   │   ├── alerts/    # Alert management
│   │   ├── incidents/ # Incident lifecycle
│   │   ├── copilot/   # CyberGPT AI assistant
│   │   ├── simulation/# Attack simulation
│   │   ├── dashboard/ # SOC dashboard API
│   │   └── websocket/ # Real-time events
│   └── ml/            # ML training pipeline
├── frontend/          # React + Vite SOC dashboard
│   └── src/
│       ├── pages/     # Dashboard, Alerts, CyberGPT, etc.
│       ├── components/# Reusable UI components
│       ├── services/  # API client
│       └── store/     # Zustand state management
├── extension/         # Chrome Manifest V3 extension
├── docker-compose.yml # Full stack orchestration
└── .env.example       # Environment template
```

## 🔑 Pre-Configured Demo Accounts

The database automatically seeds 3 ready-to-use demo accounts on startup:

| Role | Username | Password | Email | Permissions |
|------|----------|----------|-------|-------------|
| **🛡️ SOC Analyst** | `analyst` | `analyst12345` | `analyst@secureai.shield` | Full SOC alerts, investigation, incident management, threat intel, copilot |
| **⚡ Administrator** | `admin` | `admin12345` | `admin@secureai.shield` | Complete system access, user management, policy configuration |
| **👤 Standard User** | `demo_user` | `demo12345` | `user@secureai.shield` | Standard browser protection profile |

> **Tip:** You can click the **1-Click Demo Account** buttons directly on the Login page for instant access!

---

## 🚀 Quick Start

### ⚡ 1-Click Launch (Windows)
Double-click [`start.bat`](file:///d:/Cyber/start.bat) (or run `start.bat` in your terminal). It will automatically:
1. Initialize `.env` if not already created
2. Compile the Chrome Extension (`extension/dist/`)
3. Launch the **FastAPI Backend Gateway** on port `8000`
4. Launch the **React SOC Dashboard** on port `5173`
5. Open both the dashboard and API documentation in your browser

To stop all services, run [`stop.bat`](file:///d:/Cyber/stop.bat).

---

### Option A: Docker Compose (Full Stack)
```bash
cp .env.example .env
docker compose up --build -d
```

### 3. Or Start Locally

**Backend:**
```bash
cd backend
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt
uvicorn app.main:app --reload
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```

### 4. Train ML Model (Optional)
```bash
cd backend
python ml/generate_synthetic_data.py
python ml/train_xgboost.py
```

### 5. Access
- **SOC Dashboard**: http://localhost:5173
- **API Docs**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

## 🔐 Environment Variables

See [`.env.example`](.env.example) for all required variables:
- `DATABASE_URL` — PostgreSQL connection
- `JWT_SECRET` — Secret for JWT token signing
- `VIRUSTOTAL_API_KEY` — VirusTotal API key
- `ABUSEIPDB_API_KEY` — AbuseIPDB API key
- `OTX_API_KEY` — AlienVault OTX key
- `LLM_API_KEY` — OpenAI/Ollama key for CyberGPT

## 🧪 Simulation Mode

The platform includes a built-in simulation mode with 6 scenarios:
1. **Phishing Website** — Fake login page detection
2. **Malicious IP** — Known bad IP connection
3. **Credential Theft** — Form submission interception
4. **Suspicious Download** — Malware download blocking
5. **Abnormal Login** — Unusual auth pattern detection
6. **Insider Anomaly** — Data exfiltration behavior

All simulations generate synthetic events that flow through the complete detection pipeline.

## 🛡️ Security Considerations

- All API endpoints require JWT authentication
- Role-based access: ADMIN, SOC_ANALYST, USER
- Rate limiting on all public endpoints
- Input validation on every request
- No secrets in source code
- Audit logging for all sensitive actions
- Privacy-first data collection
- Defensive-only — no offensive capabilities

## 📊 Technology Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.12, FastAPI, SQLAlchemy, Pydantic |
| Frontend | React 18, TypeScript, Vite, Recharts, Zustand |
| ML/AI | XGBoost, scikit-learn, SHAP, Isolation Forest |
| LLM | OpenAI GPT-4 / Ollama (swappable) |
| Databases | PostgreSQL, MongoDB, Redis, ChromaDB |
| Real-time | WebSockets |
| DevOps | Docker, Docker Compose |

## 📜 License

This project is for educational and research purposes.
