"""
SecureAI Shield — Database Session Management
Async SQLAlchemy engine with resilient PostgreSQL -> SQLite auto-fallback and demo seeding.
"""

from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import select
from app.config import settings
from app.utils.logger import get_logger

logger = get_logger("database")

def create_engine_and_session(db_url: str):
    if "sqlite" in db_url:
        eng = create_async_engine(
            db_url,
            echo=False,
            connect_args={"check_same_thread": False},
        )
    else:
        eng = create_async_engine(
            db_url,
            echo=settings.APP_DEBUG,
            pool_size=10,
            max_overflow=5,
            pool_pre_ping=True,
        )
    session_fac = async_sessionmaker(
        eng,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    return eng, session_fac


engine, async_session_factory = create_engine_and_session(settings.DATABASE_URL)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy models."""
    pass


async def get_db() -> AsyncSession:
    """Dependency that provides a database session."""
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def seed_demo_accounts():
    """Seed initial demo accounts, browser extensions, and baseline SOC incidents."""
    from app.models.user import User, UserRole
    from app.models.browser_extension import BrowserExtension
    from app.models.incident import Incident, IncidentStatus
    from app.models.alert import Alert, AlertSeverity, AlertStatus
    from app.models.security_event import SecurityEvent
    from app.utils.security import hash_password

    demo_users = [
        {
            "username": "admin",
            "email": "admin@secureai.shield",
            "password": "admin12345",
            "full_name": "Security Administrator",
            "role": UserRole.ADMIN,
        },
        {
            "username": "analyst",
            "email": "analyst@secureai.shield",
            "password": "analyst12345",
            "full_name": "SOC Lead Analyst",
            "role": UserRole.SOC_ANALYST,
        },
        {
            "username": "demo_user",
            "email": "user@secureai.shield",
            "password": "demo12345",
            "full_name": "Alex Miller (Employee)",
            "role": UserRole.USER,
        },
    ]

    demo_extensions = [
        {
            "extension_id": "ext-mal-pdf-reader-88",
            "name": "PDF QuickReader Pro",
            "version": "2.4.1",
            "publisher": "Unknown Publisher (DevID: 98124)",
            "description": "Fast PDF viewer and document editor with cloud integration.",
            "permissions": ["<all_urls>", "webRequest", "webRequestBlocking", "cookies", "tabs", "storage"],
            "risk_score": 92.0,
            "risk_factors": [
                "Unrestricted page read/write (<all_urls>)",
                "Full cookie extraction access",
                "Traffic interception via webRequestBlocking",
                "Domain resolution to known C2 infrastructure (185.220.101.42)"
            ],
            "is_blocked": False,
            "is_quarantined": False,
            "accessed_domains": ["secure-paypal-verify.xyz", "update-check.online", "auth-portal-secure.info"],
            "user_ids": [3],
            "threat_intel_matches": ["ThreatFeed-OTX-Malicious-Extension-Cluster", "VirusTotal-C2-Beacon"],
        },
        {
            "extension_id": "ext-secure-vault-01",
            "name": "SecureAI Password Vault",
            "version": "1.0.4",
            "publisher": "SecureAI Shield Enterprise",
            "description": "Official enterprise password manager and autofill agent.",
            "permissions": ["activeTab", "storage"],
            "risk_score": 5.0,
            "risk_factors": ["Minimal scoped permissions"],
            "is_blocked": False,
            "is_quarantined": False,
            "accessed_domains": ["enterprise.secureai.shield"],
            "user_ids": [1, 2, 3],
            "threat_intel_matches": [],
        },
        {
            "extension_id": "ext-adblock-plus-lite",
            "name": "AdGuard Ultra Lite",
            "version": "4.1.0",
            "publisher": "AdGuard Security Ltd.",
            "description": "Blocks trackers, banners, and malicious popups.",
            "permissions": ["webRequest", "storage", "declarativeNetRequest"],
            "risk_score": 28.0,
            "risk_factors": ["Broad network request inspection", "High update frequency"],
            "is_blocked": False,
            "is_quarantined": False,
            "accessed_domains": ["adguard-filters.net"],
            "user_ids": [2, 3],
            "threat_intel_matches": [],
        }
    ]

    async with async_session_factory() as session:
        try:
            # 1. Users
            for u in demo_users:
                existing = await session.execute(select(User).where(User.username == u["username"]))
                if not existing.scalar_one_or_none():
                    user = User(
                        username=u["username"],
                        email=u["email"],
                        hashed_password=hash_password(u["password"]),
                        full_name=u["full_name"],
                        role=u["role"],
                        is_active=True,
                        is_verified=True,
                    )
                    session.add(user)
                    logger.info(f"Seeded demo account: {u['username']} ({u['role'].value})")

            # 2. Extensions
            for ext in demo_extensions:
                existing_ext = await session.execute(
                    select(BrowserExtension).where(BrowserExtension.extension_id == ext["extension_id"])
                )
                if not existing_ext.scalar_one_or_none():
                    extension_obj = BrowserExtension(**ext)
                    session.add(extension_obj)
                    logger.info(f"Seeded extension: {ext['name']} (score={ext['risk_score']})")

            # 3. Seed initial incident if none exist
            existing_inc = await session.execute(select(Incident).limit(1))
            if not existing_inc.scalar_one_or_none():
                sample_inc = Incident(
                    title="Malicious Browser Extension Phishing & C2 Exfiltration Campaign",
                    severity="critical",
                    status=IncidentStatus.INVESTIGATING,
                    description="High-severity multi-stage attack involving 'PDF QuickReader Pro' extension extracting credentials on fraudulent PayPal lookalike portal (secure-paypal-verify.xyz) resolving to known C2 IP 185.220.101.42.",
                    affected_user_id=3,
                    assigned_analyst_id=2,
                    campaign_id="CAMP-2026-ALPHA-01",
                    mitre_techniques=[
                        {"id": "T1176", "name": "Browser Extensions", "tactic": "Persistence", "confidence": 0.95},
                        {"id": "T1566.002", "name": "Spearphishing Link", "tactic": "Initial Access", "confidence": 0.98},
                        {"id": "T1056.001", "name": "Keylogging / Credential Harvesting", "tactic": "Credential Access", "confidence": 0.96},
                        {"id": "T1071.001", "name": "Web Protocols C2", "tactic": "Command & Control", "confidence": 0.91},
                    ],
                    affected_extensions=["ext-mal-pdf-reader-88"],
                    affected_devices=["DEV-WIN11-042"],
                    containment_status="partially_contained",
                    mttd_seconds=108.0,
                    mttr_seconds=254.0,
                    risk_score=94.5,
                    detection_method="Autonomous SOC Correlation Pipeline (Multi-Layer Rules + ML + Threat Intel)",
                    indicators={
                        "domain": "secure-paypal-verify.xyz",
                        "ip": "185.220.101.42",
                        "extension_id": "ext-mal-pdf-reader-88",
                        "url": "https://secure-paypal-verify.xyz/login/verify?session=98214"
                    },
                    evidence={
                        "rule_engine": ["suspicious_domain", "credential_harvesting_form", "unscoped_extension_access"],
                        "ml_model": {"model": "XGBoost", "phishing_probability": 0.982},
                        "threat_intel": {"abuse_confidence_score": 96, "virustotal_positives": 14}
                    },
                    timeline=[
                        {"timestamp": "2026-08-28T05:40:12Z", "action": "Extension 'PDF QuickReader Pro' installed on DEV-WIN11-042", "user": "demo_user"},
                        {"timestamp": "2026-08-28T05:41:02Z", "action": "User directed to https://secure-paypal-verify.xyz via spearphishing", "user": "demo_user"},
                        {"timestamp": "2026-08-28T05:41:05Z", "action": "Credential harvesting form detected by DOM scanner", "user": "agent"},
                        {"timestamp": "2026-08-28T05:41:08Z", "action": "Threat Intel hit on IP 185.220.101.42 (Known Bulletproof Host)", "user": "system"},
                        {"timestamp": "2026-08-28T05:41:10Z", "action": "Alerts correlated into Campaign Incident #1", "user": "correlation_engine"},
                        {"timestamp": "2026-08-28T05:41:15Z", "action": "Autonomous browser navigation blocked", "user": "response_engine"},
                    ],
                    ai_analysis="**Attack Summary**: Adversary utilized rogue browser extension (PDF QuickReader Pro) and credential harvesting page hosted on bulletproof infrastructure.\n\n**Impact**: High risk of user credential compromise. Active navigation blocked by SecureAI Shield.\n\n**Recommended Response**: Quarantine extension, block IP 185.220.101.42, force credential reset for affected user.",
                    response_actions=[
                        {"action": "block_domain", "target": "secure-paypal-verify.xyz", "status": "executed", "timestamp": "2026-08-28T05:41:16Z"},
                        {"action": "disable_extension", "target": "ext-mal-pdf-reader-88", "status": "executed", "timestamp": "2026-08-28T05:41:17Z"},
                        {"action": "force_password_reset", "target": "demo_user", "status": "pending_approval", "timestamp": "2026-08-28T05:41:18Z"}
                    ]
                )
                session.add(sample_inc)
                await session.flush()

                # Seed sample alert
                sample_alert = Alert(
                    title="Critical Credential Harvester & C2 Communication Detected",
                    severity=AlertSeverity.CRITICAL,
                    status=AlertStatus.INVESTIGATING,
                    incident_id=sample_inc.id,
                    domain="secure-paypal-verify.xyz",
                    url="https://secure-paypal-verify.xyz/login/verify?session=98214",
                    ip_address="185.220.101.42",
                    risk_score=94.5,
                    ai_explanation="Form harvesting credentials with active telemetry stream to C2 node.",
                    evidence={"model_score": 0.982, "signals": ["password_form", "ip_c2"]},
                    user_id=3
                )
                session.add(sample_alert)

            await session.commit()
        except Exception as e:
            logger.error(f"Error seeding demo data: {e}")
            await session.rollback()


def _migrate_schema_sync(sync_conn):
    """Dynamically add missing columns to existing SQLite/Postgres tables."""
    from sqlalchemy import inspect, text
    inspector = inspect(sync_conn)
    tables = inspector.get_table_names()

    if "website_scans" in tables:
        existing_cols = {c["name"] for c in inspector.get_columns("website_scans")}
        needed_cols = [
            ("user_id", "INTEGER"),
            ("navigation_id", "VARCHAR(100)"),
            ("tab_id", "INTEGER"),
            ("browser_session_id", "VARCHAR(100)"),
            ("parent_url", "TEXT"),
            ("navigation_source", "VARCHAR(50)"),
            ("is_blocked", "BOOLEAN DEFAULT 0"),
            ("attack_category", "VARCHAR(100)"),
            ("attack_techniques", "JSON"),
            ("attack_target", "VARCHAR(255)"),
            ("attack_timeline", "JSON"),
            ("plain_explanation", "JSON"),
        ]
        for col_name, col_type in needed_cols:
            if col_name not in existing_cols:
                try:
                    sync_conn.execute(text(f"ALTER TABLE website_scans ADD COLUMN {col_name} {col_type}"))
                    logger.info(f"Database migrated: added {col_name} to website_scans")
                except Exception as ex:
                    logger.warning(f"Column add {col_name} error: {ex}")

    if "alerts" in tables:
        existing_cols = {c["name"] for c in inspector.get_columns("alerts")}
        needed_cols = [
            ("scan_id", "VARCHAR(64)"),
            ("alert_type", "VARCHAR(50)"),
            ("summary", "TEXT"),
            ("attack_type", "VARCHAR(50)"),
            ("read_at", "DATETIME"),
            ("action_taken", "VARCHAR(50)"),
        ]
        for col_name, col_type in needed_cols:
            if col_name not in existing_cols:
                try:
                    sync_conn.execute(text(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_type}"))
                    logger.info(f"Database migrated: added {col_name} to alerts")
                except Exception as ex:
                    logger.warning(f"Column add {col_name} error: {ex}")


async def init_db():
    """Create all tables and seed initial demo accounts with SQLite fallback if needed."""
    global engine, async_session_factory
    import app.models  # Ensure all model tables are registered in Base.metadata
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(_migrate_schema_sync)
        await seed_demo_accounts()
    except Exception as e:
        logger.warning(f"Failed to connect to primary database ({settings.DATABASE_URL}): {e}")
        logger.info("Falling back to local SQLite database (sqlite+aiosqlite:///./secureai_shield.db)...")
        fallback_url = "sqlite+aiosqlite:///./secureai_shield.db"
        engine, async_session_factory = create_engine_and_session(fallback_url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(_migrate_schema_sync)
        await seed_demo_accounts()
        logger.info("Local SQLite database initialized with demo accounts.")


async def close_db():
    """Dispose engine connections."""
    await engine.dispose()
