# SecureAI Shield — Deployment Guide

## 1. Quick Launch with Docker Compose

Ensure Docker and Docker Compose are installed, then run:

```bash
# 1. Clone repository
git clone <repository_url>
cd SecureAI-Shield

# 2. Configure environment
cp .env.example .env

# 3. Launch full stack
docker compose up --build -d
```

### Services Provisioned:
- **SOC Frontend Dashboard:** `http://localhost:5173`
- **FastAPI Backend Gateway:** `http://localhost:8000`
- **PostgreSQL 16:** `localhost:5432`
- **Redis 7:** `localhost:6379`
- **MongoDB 7:** `localhost:27017`
- **ChromaDB Vector Engine:** `http://localhost:8001`

---

## 2. Local Manual Development

### Backend
```bash
cd backend
python -m venv venv
# Windows: venv\Scripts\activate | Unix: source venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### SOC Dashboard
```bash
cd frontend
npm install
npm run dev
```

### Browser Extension
```bash
cd extension
npm install
npm run build
# Load unpacked from 'extension/dist' in chrome://extensions
```
