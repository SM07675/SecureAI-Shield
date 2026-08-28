"""
SecureAI Shield — Browser Extension Security Engine
Evaluates extension permissions, behavioral telemetry, domain destinations, and risk scores.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.models.browser_extension import BrowserExtension
from app.utils.logger import get_logger

logger = get_logger("extension_service")

# High-risk permission weights for transparent multi-signal scoring
PERMISSION_WEIGHTS = {
    "<all_urls>": 35.0,
    "*://*/*": 35.0,
    "http://*/*": 30.0,
    "https://*/*": 30.0,
    "webRequestBlocking": 25.0,
    "webRequest": 20.0,
    "cookies": 20.0,
    "nativeMessaging": 25.0,
    "debugger": 30.0,
    "management": 15.0,
    "privacy": 15.0,
    "proxy": 20.0,
    "declarativeNetRequest": 10.0,
    "tabs": 10.0,
    "webNavigation": 10.0,
    "storage": 5.0,
    "activeTab": 2.0,
}


class ExtensionSecurityService:
    """Service managing browser extension telemetry, risk evaluation, and containment."""

    def evaluate_risk(self, permissions: List[str], accessed_domains: List[str] = None, threat_hits: List[str] = None) -> Dict[str, Any]:
        """Calculate transparent multi-factor risk score (0-100)."""
        score = 0.0
        factors = []

        # 1. Permission analysis
        for perm in permissions:
            weight = PERMISSION_WEIGHTS.get(perm, 5.0)
            score += weight
            if weight >= 20.0:
                factors.append(f"Dangerous permission: '{perm}' (+{weight:.0f} pts)")

        # 2. Suspicious domain access
        if accessed_domains:
            for domain in accessed_domains:
                if any(tld in domain.lower() for tld in [".xyz", ".top", ".club", ".online", ".icu"]):
                    score += 15.0
                    factors.append(f"Communicates with suspicious TLD: '{domain}' (+15 pts)")
                if any(term in domain.lower() for term in ["verify", "login", "update", "secure"]):
                    score += 10.0
                    factors.append(f"Accesses domain with credential-harvesting patterns: '{domain}' (+10 pts)")

        # 3. Threat Intel correlation
        if threat_hits:
            score += 25.0 * len(threat_hits)
            factors.append(f"Threat Intelligence Feed Hits: {', '.join(threat_hits)} (+{25 * len(threat_hits)} pts)")

        normalized_score = min(100.0, max(0.0, round(score, 1)))
        return {
            "risk_score": normalized_score,
            "risk_factors": factors,
            "severity": "critical" if normalized_score >= 80 else "high" if normalized_score >= 60 else "medium" if normalized_score >= 35 else "low" if normalized_score > 10 else "safe"
        }

    async def ingest_telemetry(self, data: Dict[str, Any], db: AsyncSession) -> BrowserExtension:
        """Ingest extension installation or activity from the Chrome Agent."""
        ext_id = data.get("extension_id")
        result = await db.execute(select(BrowserExtension).where(BrowserExtension.extension_id == ext_id))
        extension = result.scalar_one_or_none()

        permissions = data.get("permissions", [])
        accessed_domain = data.get("accessed_domain")
        user_id = data.get("user_id")

        if not extension:
            risk_eval = self.evaluate_risk(permissions, [accessed_domain] if accessed_domain else [])
            extension = BrowserExtension(
                extension_id=ext_id,
                name=data.get("name", "Unknown Extension"),
                version=data.get("version", "1.0.0"),
                publisher=data.get("publisher", "Unverified Publisher"),
                description=data.get("description"),
                permissions=permissions,
                risk_score=risk_eval["risk_score"],
                risk_factors=risk_eval["risk_factors"],
                accessed_domains=[accessed_domain] if accessed_domain else [],
                user_ids=[user_id] if user_id else [],
            )
            db.add(extension)
        else:
            # Update accessed domains and user connections
            domains = list(set((extension.accessed_domains or []) + ([accessed_domain] if accessed_domain else [])))
            users = list(set((extension.user_ids or []) + ([user_id] if user_id else [])))
            extension.accessed_domains = domains
            extension.user_ids = users
            extension.last_seen_at = datetime.now(timezone.utc)
            
            # Recalculate risk
            risk_eval = self.evaluate_risk(extension.permissions or [], domains, extension.threat_intel_matches or [])
            extension.risk_score = risk_eval["risk_score"]
            extension.risk_factors = risk_eval["risk_factors"]

        await db.flush()
        await db.refresh(extension)
        logger.info(f"Ingested extension telemetry: {extension.name} (Risk: {extension.risk_score})")
        return extension

    async def set_quarantine_status(self, extension_id: str, quarantined: bool, db: AsyncSession) -> Optional[BrowserExtension]:
        """Quarantine or release an extension across all user browsers."""
        result = await db.execute(select(BrowserExtension).where(BrowserExtension.extension_id == extension_id))
        extension = result.scalar_one_or_none()
        if not extension:
            return None
        extension.is_quarantined = quarantined
        extension.is_blocked = quarantined
        await db.flush()
        logger.info(f"Extension {extension_id} quarantine status changed to: {quarantined}")
        return extension


extension_service = ExtensionSecurityService()
