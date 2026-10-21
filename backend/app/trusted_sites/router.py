"""
SecureAI Shield — Trusted Sites & Provider Management Router
Allows SOC analysts and administrators to view and configure trusted domains,
verified identity providers, and authentication policies.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional
from app.phishing.trust_engine import trust_engine, TrustLevel
from app.auth.dependencies import get_current_user
from app.models.user import User

router = APIRouter(prefix="/api/trusted-sites", tags=["Trusted Sites & Identity Providers"])


class CustomTrustedSiteCreate(BaseModel):
    domain: str = Field(..., description="Domain name (e.g. internal-sso.company.com)")
    trust_level: str = Field(default="ORGANIZATION_APPROVED", description="Trust level")
    reason: str = Field(default="Enterprise Approved Domain", description="Justification for whitelist")


@router.get("", summary="List all verified and organization-approved identity providers and domains")
async def list_trusted_sites():
    """Retrieve all verified providers and custom approved sites."""
    verified = [
        {
            "provider": entry.provider,
            "registered_domain": entry.registered_domain,
            "auth_subdomains": entry.auth_subdomains,
            "allowed_submission_domains": entry.allowed_submission_domains,
            "trust_level": entry.trust_level.value,
            "auth_types": entry.auth_types,
            "is_system_verified": True,
        }
        for entry in trust_engine.verified_providers.values()
    ]

    custom = [
        {
            "domain": domain,
            "trust_level": info["trust_level"].value if hasattr(info["trust_level"], "value") else str(info["trust_level"]),
            "reason": info.get("reason", "Admin Approved"),
            "is_system_verified": False,
        }
        for domain, info in trust_engine.custom_trusted_domains.items()
    ]

    return {
        "verified_identity_providers": verified,
        "custom_trusted_domains": custom,
        "total_verified": len(verified),
        "total_custom": len(custom),
    }


@router.post("", status_code=status.HTTP_201_CREATED, summary="Add custom trusted domain")
async def add_trusted_site(
    payload: CustomTrustedSiteCreate,
    current_user: User = Depends(get_current_user),
):
    """Add a domain to the enterprise trusted sites registry."""
    level = TrustLevel.ORGANIZATION_APPROVED
    if payload.trust_level.upper() in TrustLevel.__members__:
        level = TrustLevel[payload.trust_level.upper()]

    trust_engine.add_custom_trusted_domain(
        domain=payload.domain,
        trust_level=level,
        reason=f"{payload.reason} (Added by {current_user.username})",
    )

    return {
        "status": "success",
        "message": f"Domain '{payload.domain}' registered as {level.value}",
        "domain": payload.domain,
        "trust_level": level.value,
    }


@router.delete("/{domain}", summary="Remove custom trusted domain")
async def delete_trusted_site(
    domain: str,
    current_user: User = Depends(get_current_user),
):
    """Remove a custom domain from trusted sites."""
    trust_engine.remove_custom_trusted_domain(domain)
    return {
        "status": "success",
        "message": f"Domain '{domain}' removed from custom trusted list",
    }


@router.get("/evaluate", summary="Evaluate trust and authentication context for a URL")
async def evaluate_url_trust(url: str = Query(..., description="Target URL to evaluate")):
    """Inspect how TrustEngine classifies a given URL."""
    trust_eval = trust_engine.evaluate_navigation(url)
    return {
        "url": trust_eval.url,
        "hostname": trust_eval.hostname,
        "registered_domain": trust_eval.registered_domain,
        "trust_level": trust_eval.trust_level.value,
        "is_authenticated_provider": trust_eval.is_authenticated_provider,
        "provider_name": trust_eval.provider_name,
        "is_auth_context": trust_eval.is_auth_context,
        "auth_flow_type": trust_eval.auth_flow_type,
        "expected_form_submission": trust_eval.expected_form_submission,
        "cross_origin_violation": trust_eval.cross_origin_violation,
        "risk_modifier": trust_eval.risk_modifier,
        "summary_reason": trust_eval.summary_reason,
    }
