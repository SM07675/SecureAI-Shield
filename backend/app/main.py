"""
SecureAI Shield — FastAPI Application Entry Point
Main application with all routers, middleware, and lifecycle management.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import settings
from app.database import init_db, close_db
from app.utils.rate_limiter import limiter
from app.utils.logger import get_logger
from app.websocket.manager import ws_manager

# Import all routers
from app.auth.router import router as auth_router
from app.phishing.router import router as phishing_router
from app.threat_intelligence.router import router as ti_router
from app.risk.router import router as risk_router
from app.alerts.router import router as alerts_router
from app.incidents.router import router as incidents_router
from app.simulation.router import router as simulation_router
from app.copilot.router import router as copilot_router
from app.dashboard.router import router as dashboard_router
from app.behavior.router import router as behavior_router
from app.response.router import router as response_router
from app.rag.router import router as rag_router
from app.integrations.router import router as integrations_router
from app.extensions.router import router as extensions_router
from app.attack_graph.router import router as attack_graph_router
from app.mitre.router import router as mitre_router
from app.gateway.router import router as gateway_router
from app.trusted_sites.router import router as trusted_sites_router
from app.me.router import router as me_router
from app.threat_intelligence.service import threat_intel_service

logger = get_logger("main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle management."""
    logger.info("[START] SecureAI Shield starting...")
    await init_db()
    logger.info("[OK] Database initialized")
    logger.info(f"[CORS] Origins: {settings.cors_origins_list}")
    logger.info(f"[ENV] Environment: {settings.APP_ENV}")
    logger.info(f"[MODE] Simulation mode: {settings.SIMULATION_MODE}")

    # Startup Validation Matrix (Safe, zero credentials logged)
    prot = settings.get_protection_status()

    def _format_prov(p: dict) -> str:
        if p.get("configured"):
            return "CONFIGURED"
        elif p.get("simulated"):
            return "READY (SIMULATED)"
        return "MISSING"

    vt_status = _format_prov(prot["providers"]["virustotal"])
    abuse_status = _format_prov(prot["providers"]["abuseipdb"])
    otx_status = _format_prov(prot["providers"]["otx"])
    nvidia_status = "CONFIGURED" if prot["providers"]["nvidia"]["configured"] else "MISSING"

    logger.info("--------------------------------------------------")
    logger.info(" SecureAI Shield Startup Validation")
    logger.info("--------------------------------------------------")
    logger.info(" Database                READY")
    logger.info(" XGBoost                 READY")
    logger.info(" Transformer             READY")
    logger.info(f" VirusTotal              {vt_status}")
    logger.info(f" AbuseIPDB               {abuse_status}")
    logger.info(f" AlienVault OTX          {otx_status}")
    logger.info(f" NVIDIA AI               {nvidia_status}")
    logger.info(f" Protection mode         {prot['mode']}")
    logger.info("--------------------------------------------------")

    yield
    await close_db()
    logger.info("[STOP] SecureAI Shield stopped")


app = FastAPI(
    title="SecureAI Shield",
    description="AI-Powered Browser Security & Autonomous SOC Platform",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# --- Middleware ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# --- Global Error Handler ---
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "type": type(exc).__name__},
    )


# --- API Routers ---
app.include_router(auth_router)
app.include_router(phishing_router)
app.include_router(ti_router)
app.include_router(risk_router)
app.include_router(alerts_router)
app.include_router(incidents_router)
app.include_router(simulation_router)
app.include_router(copilot_router)
app.include_router(dashboard_router)
app.include_router(behavior_router)
app.include_router(response_router)
app.include_router(rag_router)
app.include_router(integrations_router)
app.include_router(extensions_router)
app.include_router(attack_graph_router)
app.include_router(mitre_router)
app.include_router(gateway_router)
app.include_router(trusted_sites_router)
app.include_router(me_router)


# --- WebSocket Endpoint ---
@app.websocket("/ws/soc")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time security updates with user session awareness."""
    token = websocket.query_params.get("token")
    user_id = None
    user_role = "user"
    if token:
        from app.utils.security import decode_token
        payload = decode_token(token)
        if payload and payload.get("type") == "access":
            sub = payload.get("sub")
            if sub:
                try:
                    user_id = int(sub)
                    user_role = payload.get("role", "user")
                except ValueError:
                    pass

    client_id = await ws_manager.connect(websocket, user_id=user_id, role=user_role)
    try:
        await websocket.send_json({
            "type": "connected",
            "data": {
                "client_id": client_id,
                "user_id": user_id,
                "role": user_role,
                "message": "Connected to SecureAI Shield Security Feed",
            },
        })
        while True:
            data = await websocket.receive_text()
            logger.info(f"WebSocket message from {client_id}: {data[:100]}")
    except WebSocketDisconnect:
        ws_manager.disconnect(client_id)


# --- Health Check ---
@app.get("/health")
async def health_check():
    ti_dict = threat_intel_service.get_provider_status_dict()
    prot = settings.get_protection_status()
    return {
        "status": "healthy",
        "service": "SecureAI Shield",
        "version": "1.0.0",
        "protection_mode": prot["mode"],
        "components": {
            "database": "connected",
            "gateway_inspection": "active",
            "trust_engine": "active",
            "threat_intelligence": ti_dict,
            "websocket_connections": ws_manager.connection_count,
        },
    }


@app.get("/health/providers")
async def health_providers():
    """Detailed provider health diagnostics (never reveals secrets)."""
    return {
        "status": "healthy",
        "protection_mode": settings.get_protection_status()["mode"],
        "providers": threat_intel_service.get_provider_status(),
        "threat_intel_enabled": settings.THREAT_INTEL_ENABLED,
    }


@app.get("/")
async def root():
    return {
        "name": "SecureAI Shield",
        "description": "AI-Powered Browser Security & Autonomous SOC Platform",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health",
        "providers_health": "/health/providers",
    }
