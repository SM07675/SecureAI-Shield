"""
SecureAI Shield — Domain Identity Engine
Robust domain normalization, eTLD+1 registered domain extraction,
homoglyph / Punycode detection, and brand impersonation analysis.
"""

import re
import urllib.parse
from typing import Dict, Any, Optional, Tuple, Set
from dataclasses import dataclass
from app.utils.logger import get_logger

logger = get_logger("domain_identity")

# Common 2-level public suffixes
TWO_LEVEL_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.sg", "edu.sg", "gov.sg",
    "co.za", "org.za", "gov.za",
    "com.mx", "org.mx", "gob.mx",
}

# Major protected brands and their authorized registered domains
AUTHENTICATION_BRANDS: Dict[str, Set[str]] = {
    "google": {"google.com", "google.co.uk", "google.ca", "google.com.au", "youtube.com", "blogger.com"},
    "gmail": {"google.com", "gmail.com"},
    "youtube": {"youtube.com", "google.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "azure.com", "msn.com"},
    "live": {"live.com", "microsoft.com", "microsoftonline.com"},
    "office": {"office.com", "microsoft.com", "microsoftonline.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "aws.amazon.com"},
    "aws": {"amazon.com", "aws.amazon.com"},
    "github": {"github.com", "github.io"},
    "gitlab": {"gitlab.com"},
    "meta": {"meta.com", "facebook.com", "instagram.com", "whatsapp.com"},
    "facebook": {"facebook.com", "meta.com"},
    "instagram": {"instagram.com", "meta.com"},
    "whatsapp": {"whatsapp.com", "meta.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "netflix": {"netflix.com"},
    "spotify": {"spotify.com"},
    "dropbox": {"dropbox.com"},
    "salesforce": {"salesforce.com", "force.com"},
    "okta": {"okta.com", "oktapreview.com"},
    "auth0": {"auth0.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citi": {"citi.com", "citibank.com"},
    "citibank": {"citi.com", "citibank.com"},
    "stripe": {"stripe.com"},
    "zoom": {"zoom.us", "zoom.com"},
    "slack": {"slack.com"},
    "linkedin": {"linkedin.com"},
    "twitter": {"twitter.com", "x.com"},
    "x": {"x.com", "twitter.com"},
    "cloudflare": {"cloudflare.com"},
}

# Common homoglyph substitutions (Latin lookalikes in Cyrillic, Greek, etc.)
HOMOGLYPH_MAP = {
    'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'ѕ': 's', 'х': 'x', 'у': 'y',
    'і': 'i', 'ј': 'j', 'ӏ': 'l', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
    'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
    'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
    '0': 'o', '1': 'l', '@': 'a', 'vv': 'w',
}


@dataclass
class DomainIdentity:
    raw_url: str
    scheme: str
    hostname: str
    normalized_hostname: str
    registered_domain: str
    subdomain: str
    tld: str
    port: Optional[int]
    path: str
    query: str
    is_ip: bool
    is_punycode: bool
    unicode_hostname: str
    has_homoglyphs: bool
    has_zero_width: bool
    impersonated_brand: Optional[str] = None
    impersonation_evidence: Optional[str] = None


class DomainIdentityEngine:
    """Parses, normalizes, and inspects domains with registered-domain awareness."""

    @staticmethod
    def extract_registered_domain(hostname: str) -> Tuple[str, str, str]:
        """
        Extract (registered_domain, subdomain, tld) from hostname.
        Handles multi-level suffixes like .co.uk.
        """
        if not hostname:
            return "", "", ""

        # Normalize lowercase and strip trailing dot
        clean_host = hostname.lower().rstrip(".")

        # Handle IP addresses
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", clean_host):
            return clean_host, "", ""

        parts = clean_host.split(".")
        if len(parts) <= 1:
            return clean_host, "", ""

        # Check for 2-level TLD match
        if len(parts) >= 3:
            last_two = f"{parts[-2]}.{parts[-1]}"
            if last_two in TWO_LEVEL_TLDS:
                reg_domain = f"{parts[-3]}.{last_two}"
                subdomain = ".".join(parts[:-3])
                return reg_domain, subdomain, last_two

        # Standard 1-level TLD
        reg_domain = f"{parts[-2]}.{parts[-1]}"
        subdomain = ".".join(parts[:-2])
        tld = parts[-1]
        return reg_domain, subdomain, tld

    @classmethod
    def analyze_domain(cls, url: str) -> DomainIdentity:
        """Deconstruct and evaluate identity security signals for a URL."""
        try:
            parsed = urllib.parse.urlparse(url)
        except Exception:
            parsed = urllib.parse.urlparse("http://malformed-url.invalid")

        raw_host = parsed.hostname or ""
        scheme = parsed.scheme.lower() if parsed.scheme else "https"
        port = parsed.port
        path = parsed.path or "/"
        query = parsed.query or ""

        # Check for zero-width characters in raw host/url
        has_zero_width = bool(re.search(r"[\u200B-\u200D\uFEFF]", url))

        # Punycode and Unicode conversion
        is_punycode = "xn--" in raw_host.lower()
        unicode_host = raw_host
        if is_punycode:
            try:
                unicode_host = raw_host.encode("ascii").decode("idna")
            except Exception:
                unicode_host = raw_host

        # Homoglyph detection
        has_homoglyphs = False
        for char in unicode_host:
            if ord(char) > 127 and char in HOMOGLYPH_MAP:
                has_homoglyphs = True
                break

        # Extract registered domain
        reg_domain, subdomain, tld = cls.extract_registered_domain(raw_host)
        is_ip = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", raw_host))

        # Brand impersonation check
        impersonated_brand, imp_evidence = cls.detect_brand_impersonation(
            raw_host=raw_host,
            registered_domain=reg_domain,
            subdomain=subdomain,
            path=path,
        )

        return DomainIdentity(
            raw_url=url,
            scheme=scheme,
            hostname=raw_host,
            normalized_hostname=raw_host.lower(),
            registered_domain=reg_domain.lower(),
            subdomain=subdomain.lower(),
            tld=tld.lower(),
            port=port,
            path=path,
            query=query,
            is_ip=is_ip,
            is_punycode=is_punycode,
            unicode_hostname=unicode_host,
            has_homoglyphs=has_homoglyphs,
            has_zero_width=has_zero_width,
            impersonated_brand=impersonated_brand,
            impersonation_evidence=imp_evidence,
        )

    @classmethod
    def detect_brand_impersonation(
        cls, raw_host: str, registered_domain: str, subdomain: str, path: str
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Check if an unregistered or lookalike domain is impersonating a known brand.
        """
        host_lower = raw_host.lower()
        reg_lower = registered_domain.lower()

        for brand, authorized_domains in AUTHENTICATION_BRANDS.items():
            # If the registered domain is in the brand's authorized domains, this is LEGITIMATE
            if reg_lower in authorized_domains or any(reg_lower.endswith(f".{d}") for d in authorized_domains):
                continue

            # Check if brand name appears in registered domain (e.g. 'paypal-security.xyz' or 'verify-microsoft.top')
            if brand in reg_lower:
                if len(brand) <= 3 and reg_lower not in {f"{brand}.com", f"{brand}.net"}:
                    continue
                evidence = (
                    f"Brand '{brand}' detected in untrusted registered domain '{reg_lower}' "
                    f"(expected authorized domains: {', '.join(sorted(list(authorized_domains))[:3])})"
                )
                return brand, evidence

            # Check if brand name appears in subdomain of an unrelated domain
            # e.g., 'accounts-google.security-update.xyz' or 'accounts.google.com.attacker.com'
            if subdomain:
                sub_tokens = set(re.split(r"[-_.]", subdomain.lower()))
                if brand in sub_tokens or f"{brand}-" in subdomain.lower() or f"-{brand}" in subdomain.lower():
                    evidence = (
                        f"Brand '{brand}' used as deceptive subdomain on unrelated domain '{reg_lower}'"
                    )
                    return brand, evidence

        return None, None


domain_identity_engine = DomainIdentityEngine()
