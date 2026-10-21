"""
SecureAI Shield — Trust & Reputation Engine + Authentication Context Detector
Differentiates legitimate authentication flows from credential harvesting / phishing.
Executes BEFORE strong credential-leak conclusions are made.
"""

import re
import urllib.parse
from enum import Enum
from typing import Dict, Any, List, Optional, Set, Tuple
from dataclasses import dataclass
from app.phishing.domain_identity import domain_identity_engine, DomainIdentity
from app.utils.logger import get_logger

logger = get_logger("trust_engine")


class TrustLevel(str, Enum):
    UNKNOWN = "UNKNOWN"
    OBSERVED = "OBSERVED"
    TRUSTED = "TRUSTED"
    VERIFIED = "VERIFIED"
    ORGANIZATION_APPROVED = "ORGANIZATION_APPROVED"
    BLOCKED = "BLOCKED"


@dataclass
class TrustedProviderEntry:
    provider: str
    registered_domain: str
    auth_subdomains: List[str]
    allowed_submission_domains: List[str]
    trust_level: TrustLevel
    auth_types: List[str]  # e.g., ["oauth2", "oidc", "saml", "password"]
    enabled: bool = True


# Preconfigured registry of verified global authentication providers
VERIFIED_PROVIDERS: Dict[str, TrustedProviderEntry] = {
    "google.com": TrustedProviderEntry(
        provider="Google Identity",
        registered_domain="google.com",
        auth_subdomains=["accounts", "myaccount", "workspace"],
        allowed_submission_domains=["google.com", "accounts.google.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "password"],
    ),
    "microsoft.com": TrustedProviderEntry(
        provider="Microsoft Identity",
        registered_domain="microsoft.com",
        auth_subdomains=["login", "account", "signup"],
        allowed_submission_domains=["microsoft.com", "microsoftonline.com", "live.com", "office.com", "azure.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "saml", "password"],
    ),
    "microsoftonline.com": TrustedProviderEntry(
        provider="Microsoft Online / Azure AD",
        registered_domain="microsoftonline.com",
        auth_subdomains=["login"],
        allowed_submission_domains=["microsoftonline.com", "microsoft.com", "live.com", "office.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "saml", "password"],
    ),
    "live.com": TrustedProviderEntry(
        provider="Microsoft Live",
        registered_domain="live.com",
        auth_subdomains=["login"],
        allowed_submission_domains=["live.com", "microsoft.com", "microsoftonline.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "password"],
    ),
    "office.com": TrustedProviderEntry(
        provider="Microsoft 365",
        registered_domain="office.com",
        auth_subdomains=["login", "www"],
        allowed_submission_domains=["office.com", "microsoft.com", "microsoftonline.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "password"],
    ),
    "b2clogin.com": TrustedProviderEntry(
        provider="Azure AD B2C",
        registered_domain="b2clogin.com",
        auth_subdomains=[""],
        allowed_submission_domains=["b2clogin.com", "microsoft.com", "microsoftonline.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "password"],
    ),
    "apple.com": TrustedProviderEntry(
        provider="Apple ID",
        registered_domain="apple.com",
        auth_subdomains=["appleid", "idmsa"],
        allowed_submission_domains=["apple.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "password"],
    ),
    "github.com": TrustedProviderEntry(
        provider="GitHub",
        registered_domain="github.com",
        auth_subdomains=["", "auth"],
        allowed_submission_domains=["github.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "password"],
    ),
    "amazon.com": TrustedProviderEntry(
        provider="Amazon",
        registered_domain="amazon.com",
        auth_subdomains=["", "signin", "sellercentral"],
        allowed_submission_domains=["amazon.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "password"],
    ),
    "okta.com": TrustedProviderEntry(
        provider="Okta Identity Platform",
        registered_domain="okta.com",
        auth_subdomains=["login", "auth"],
        allowed_submission_domains=["okta.com", "oktapreview.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["saml", "oidc", "oauth2", "password"],
    ),
    "auth0.com": TrustedProviderEntry(
        provider="Auth0",
        registered_domain="auth0.com",
        auth_subdomains=["auth", "login"],
        allowed_submission_domains=["auth0.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "password"],
    ),
    "onelogin.com": TrustedProviderEntry(
        provider="OneLogin",
        registered_domain="onelogin.com",
        auth_subdomains=["", "app"],
        allowed_submission_domains=["onelogin.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["saml", "oidc", "oauth2", "password"],
    ),
    "pingidentity.com": TrustedProviderEntry(
        provider="Ping Identity",
        registered_domain="pingidentity.com",
        auth_subdomains=["auth", "sso"],
        allowed_submission_domains=["pingidentity.com", "pingone.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["saml", "oidc", "oauth2", "password"],
    ),
    "duosecurity.com": TrustedProviderEntry(
        provider="Duo Security",
        registered_domain="duosecurity.com",
        auth_subdomains=["api", "login"],
        allowed_submission_domains=["duosecurity.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["saml", "oidc", "password"],
    ),
    "paypal.com": TrustedProviderEntry(
        provider="PayPal",
        registered_domain="paypal.com",
        auth_subdomains=["www", "auth"],
        allowed_submission_domains=["paypal.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "password"],
    ),
    "cloudflare.com": TrustedProviderEntry(
        provider="Cloudflare Access",
        registered_domain="cloudflare.com",
        auth_subdomains=["dash", "cloudflareaccess"],
        allowed_submission_domains=["cloudflare.com", "cloudflareaccess.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["sso", "saml", "password"],
    ),
    "gitlab.com": TrustedProviderEntry(
        provider="GitLab",
        registered_domain="gitlab.com",
        auth_subdomains=["", "auth"],
        allowed_submission_domains=["gitlab.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "password"],
    ),
    "atlassian.com": TrustedProviderEntry(
        provider="Atlassian Identity",
        registered_domain="atlassian.com",
        auth_subdomains=["id", "auth"],
        allowed_submission_domains=["atlassian.com", "bitbucket.org"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "oidc", "saml", "password"],
    ),
    "bitbucket.org": TrustedProviderEntry(
        provider="Bitbucket",
        registered_domain="bitbucket.org",
        auth_subdomains=["", "id"],
        allowed_submission_domains=["bitbucket.org", "atlassian.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "password"],
    ),
    "salesforce.com": TrustedProviderEntry(
        provider="Salesforce",
        registered_domain="salesforce.com",
        auth_subdomains=["login"],
        allowed_submission_domains=["salesforce.com", "force.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "saml", "password"],
    ),
    "slack.com": TrustedProviderEntry(
        provider="Slack",
        registered_domain="slack.com",
        auth_subdomains=["", "app"],
        allowed_submission_domains=["slack.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "saml", "password"],
    ),
    "zoom.us": TrustedProviderEntry(
        provider="Zoom",
        registered_domain="zoom.us",
        auth_subdomains=["", "zoom"],
        allowed_submission_domains=["zoom.us", "zoom.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "saml", "password"],
    ),
    "dropbox.com": TrustedProviderEntry(
        provider="Dropbox",
        registered_domain="dropbox.com",
        auth_subdomains=["", "www"],
        allowed_submission_domains=["dropbox.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "saml", "password"],
    ),
    "box.com": TrustedProviderEntry(
        provider="Box",
        registered_domain="box.com",
        auth_subdomains=["", "account", "ent"],
        allowed_submission_domains=["box.com"],
        trust_level=TrustLevel.VERIFIED,
        auth_types=["oauth2", "saml", "password"],
    ),
}

# Common top legitimate web services (Trusted Level)
POPULAR_TRUSTED_DOMAINS: Set[str] = {
    "wikipedia.org", "wikimedia.org", "mozilla.org", "stackoverflow.com",
    "stackexchange.com", "github.io", "medium.com", "nytimes.com",
    "bbc.co.uk", "cnn.com", "reuters.com", "linkedin.com", "twitter.com",
    "x.com", "slack.com", "zoom.us", "dropbox.com", "spotify.com",
    "docker.com", "npmjs.com", "pypi.org", "python.org", "w3.org",
    "atlassian.net", "notion.so", "figma.com", "canva.com", "linear.app",
    "githubusercontent.com", "googleusercontent.com", "cloudflare.com",
    "sentry.io", "datadoghq.com", "force.com", "zoom.com",
}


@dataclass
class TrustEvaluation:
    url: str
    hostname: str
    registered_domain: str
    trust_level: TrustLevel
    is_authenticated_provider: bool
    provider_name: Optional[str]
    is_auth_context: bool
    auth_flow_type: Optional[str]
    expected_form_submission: bool
    cross_origin_violation: bool
    risk_modifier: float  # Negative value reduces risk; positive value elevates risk
    summary_reason: str
    identity: DomainIdentity


class AuthenticationContextDetector:
    """Detects legitimate login, SSO, OAuth, and SAML contexts."""

    # Common auth path patterns
    AUTH_PATH_PATTERNS = [
        r"/login", r"/signin", r"/sign-in", r"/auth", r"/authorize",
        r"/oauth", r"/saml", r"/sso", r"/session/new", r"/v2/signin",
        r"/accounts/login", r"/idp/SSO", r"/cas/login", r"/users/sign_in",
        r"/identity/login", r"/oauth2", r"/common/oauth2",
    ]

    # OAuth / OIDC query parameters
    OAUTH_QUERY_PARAMS = {
        "client_id", "redirect_uri", "response_type", "scope", "state",
        "code_challenge", "nonce", "authuser", "prompt", "code",
    }
    SAML_QUERY_PARAMS = {"SAMLRequest", "RelayState", "SigAlg", "Signature", "saml2"}

    # Known enterprise SSO platforms where tenant subdomains are normal
    KNOWN_SSO_PLATFORMS = {
        "okta.com", "oktapreview.com", "auth0.com", "onelogin.com",
        "pingidentity.com", "pingone.com", "b2clogin.com", "cloudflareaccess.com",
        "duosecurity.com",
    }

    @classmethod
    def detect_auth_context(cls, identity: DomainIdentity) -> Tuple[bool, Optional[str]]:
        """
        Check if the navigation corresponds to a recognized authentication flow.
        Returns: (is_auth_context, flow_type)
        """
        path = identity.path.lower()
        query = identity.query
        reg_domain = identity.registered_domain

        # 0. Check if domain is a known enterprise identity/SSO provider platform
        if reg_domain in cls.KNOWN_SSO_PLATFORMS:
            return True, "enterprise_sso_portal"

        # 1. Check OAuth 2.0 / OpenID Connect query parameters
        if query:
            try:
                parsed_params = set(urllib.parse.parse_qs(query).keys())
                if len(cls.OAUTH_QUERY_PARAMS.intersection(parsed_params)) >= 2:
                    return True, "oauth2_oidc"
                if len(cls.SAML_QUERY_PARAMS.intersection(parsed_params)) >= 1:
                    return True, "saml"
            except Exception:
                pass

        # 2. Check path pattern
        for pat in cls.AUTH_PATH_PATTERNS:
            if re.search(pat, path):
                return True, "standard_login"

        # 3. Check auth subdomains (e.g., login.example.com, auth.example.com, sso.example.com)
        if identity.subdomain:
            sub_parts = identity.subdomain.split(".")
            if any(p in {"login", "signin", "auth", "sso", "identity", "accounts", "idp", "myaccount"} for p in sub_parts):
                return True, "subdomain_auth_portal"

        return False, None


class TrustEngine:
    """Central Trust & Reputation Engine."""

    def __init__(self):
        self.verified_providers = VERIFIED_PROVIDERS.copy()
        self.custom_trusted_domains: Dict[str, Dict[str, Any]] = {}
        self.custom_blocked_domains: Set[str] = set()

    def add_custom_trusted_domain(
        self,
        domain: str,
        trust_level: TrustLevel = TrustLevel.ORGANIZATION_APPROVED,
        reason: str = "User Approved",
    ):
        """Add user or enterprise approved domain."""
        reg_domain, _, _ = domain_identity_engine.extract_registered_domain(domain)
        self.custom_trusted_domains[reg_domain.lower()] = {
            "trust_level": trust_level,
            "reason": reason,
        }

    def remove_custom_trusted_domain(self, domain: str):
        reg_domain, _, _ = domain_identity_engine.extract_registered_domain(domain)
        self.custom_trusted_domains.pop(reg_domain.lower(), None)

    def evaluate_navigation(
        self,
        url: str,
        form_actions: Optional[List[str]] = None,
        has_password_field: bool = False,
    ) -> TrustEvaluation:
        """
        Comprehensive trust and authentication context evaluation.
        Runs BEFORE risk scores and credential exfiltration conclusions.
        """
        identity = domain_identity_engine.analyze_domain(url)
        reg_domain = identity.registered_domain
        host = identity.hostname.lower()

        # 1. Check if domain is blocked
        if reg_domain in self.custom_blocked_domains or host in self.custom_blocked_domains:
            return TrustEvaluation(
                url=url,
                hostname=host,
                registered_domain=reg_domain,
                trust_level=TrustLevel.BLOCKED,
                is_authenticated_provider=False,
                provider_name=None,
                is_auth_context=False,
                auth_flow_type=None,
                expected_form_submission=False,
                cross_origin_violation=False,
                risk_modifier=60.0,
                summary_reason="Domain is explicitly blocked by enterprise policy",
                identity=identity,
            )

        # 2. Check for Brand Impersonation (e.g. spoofing Google, Microsoft, PayPal)
        if identity.impersonated_brand:
            return TrustEvaluation(
                url=url,
                hostname=host,
                registered_domain=reg_domain,
                trust_level=TrustLevel.UNKNOWN,
                is_authenticated_provider=False,
                provider_name=None,
                is_auth_context=True,
                auth_flow_type="spoofed_login",
                expected_form_submission=False,
                cross_origin_violation=True,
                risk_modifier=50.0,
                summary_reason=identity.impersonation_evidence or "Deceptive brand impersonation detected",
                identity=identity,
            )

        # 3. Detect Authentication Context
        is_auth_context, auth_flow = AuthenticationContextDetector.detect_auth_context(identity)

        # 4. Check Organization / User Approved Domains
        if reg_domain in self.custom_trusted_domains:
            cust = self.custom_trusted_domains[reg_domain]
            t_level = cust["trust_level"]
            return TrustEvaluation(
                url=url,
                hostname=host,
                registered_domain=reg_domain,
                trust_level=t_level,
                is_authenticated_provider=True,
                provider_name=f"Approved ({reg_domain})",
                is_auth_context=is_auth_context,
                auth_flow_type=auth_flow or "approved_site",
                expected_form_submission=True,
                cross_origin_violation=False,
                risk_modifier=-30.0,
                summary_reason=f"Approved site: {cust.get('reason', 'User whitelist')}",
                identity=identity,
            )

        # 5. Check Verified Authentication Providers Registry
        provider_entry = self.verified_providers.get(reg_domain)
        if provider_entry and provider_entry.enabled:
            # Check form destinations if provided
            cross_origin_violation = False
            if form_actions:
                for action in form_actions:
                    try:
                        act_host = urllib.parse.urlparse(action).hostname or ""
                        act_reg, _, _ = domain_identity_engine.extract_registered_domain(act_host)
                        allowed = set(provider_entry.allowed_submission_domains)
                        allowed.add(reg_domain)
                        # Also allow submissions to any other verified provider (federated OAuth)
                        if act_reg and act_reg not in allowed and act_reg not in self.verified_providers:
                            cross_origin_violation = True
                            break
                    except Exception:
                        pass

            if cross_origin_violation:
                return TrustEvaluation(
                    url=url,
                    hostname=host,
                    registered_domain=reg_domain,
                    trust_level=TrustLevel.VERIFIED,
                    is_authenticated_provider=True,
                    provider_name=provider_entry.provider,
                    is_auth_context=is_auth_context,
                    auth_flow_type=auth_flow,
                    expected_form_submission=False,
                    cross_origin_violation=True,
                    risk_modifier=25.0,
                    summary_reason=f"Verified provider '{provider_entry.provider}' submitting data to unexpected domain",
                    identity=identity,
                )

            # Legitimate authentication flow on verified provider!
            risk_reduction = -35.0 if has_password_field else -25.0
            return TrustEvaluation(
                url=url,
                hostname=host,
                registered_domain=reg_domain,
                trust_level=TrustLevel.VERIFIED,
                is_authenticated_provider=True,
                provider_name=provider_entry.provider,
                is_auth_context=is_auth_context or True,
                auth_flow_type=auth_flow or "verified_provider_login",
                expected_form_submission=True,
                cross_origin_violation=False,
                risk_modifier=risk_reduction,
                summary_reason=f"Verified Identity Provider: {provider_entry.provider} (Authentication Expected)",
                identity=identity,
            )

        # 6. Check Popular Trusted Domains
        if reg_domain in POPULAR_TRUSTED_DOMAINS:
            return TrustEvaluation(
                url=url,
                hostname=host,
                registered_domain=reg_domain,
                trust_level=TrustLevel.TRUSTED,
                is_authenticated_provider=False,
                provider_name=reg_domain,
                is_auth_context=is_auth_context,
                auth_flow_type=auth_flow,
                expected_form_submission=True,
                cross_origin_violation=False,
                risk_modifier=-20.0,
                summary_reason=f"Known reputable domain: {reg_domain}",
                identity=identity,
            )

        # 7. Default: Unknown Domain
        # Check if form submission destination is cross-origin
        cross_origin = False
        is_federated_auth = False
        if form_actions:
            for action in form_actions:
                try:
                    act_host = urllib.parse.urlparse(action).hostname or ""
                    act_reg, _, _ = domain_identity_engine.extract_registered_domain(act_host)
                    if act_reg and act_reg != reg_domain:
                        # Check if the destination is a known authentic identity provider (e.g. Sign in with Google / Okta)
                        if act_reg in self.verified_providers:
                            is_federated_auth = True
                        else:
                            cross_origin = True
                            break
                except Exception:
                    pass

        risk_mod = 0.0
        if cross_origin and has_password_field:
            risk_mod = 35.0
            reason = "Unknown domain with cross-origin credential submission"
        elif is_federated_auth:
            risk_mod = -10.0
            reason = "Federated authentication flow to verified provider"
        elif is_auth_context and has_password_field:
            # Login page on unknown domain with same-origin submission:
            # NOT credential theft! It is an expected login form. Zero penalty.
            risk_mod = 0.0
            reason = "Standard login form on unverified destination (Same-origin authentication)"
        else:
            reason = "Domain reputation not yet verified"

        return TrustEvaluation(
            url=url,
            hostname=host,
            registered_domain=reg_domain,
            trust_level=TrustLevel.UNKNOWN,
            is_authenticated_provider=is_federated_auth,
            provider_name=None,
            is_auth_context=is_auth_context,
            auth_flow_type=auth_flow or ("federated_login" if is_federated_auth else None),
            expected_form_submission=not cross_origin,
            cross_origin_violation=cross_origin,
            risk_modifier=risk_mod,
            summary_reason=reason,
            identity=identity,
        )


trust_engine = TrustEngine()
