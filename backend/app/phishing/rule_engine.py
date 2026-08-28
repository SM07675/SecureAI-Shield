"""
SecureAI Shield — Phishing Rule Engine
Multi-signal rule-based detection for phishing and suspicious websites.
"""

import re
from urllib.parse import urlparse, parse_qs
from typing import List, Dict, Any
from app.utils.logger import get_logger

logger = get_logger("rule_engine")

# Known suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".work", ".click", ".link", ".info",
    ".site", ".online", ".icu", ".buzz", ".gq", ".ml", ".cf",
    ".tk", ".ga", ".cam", ".rest", ".beauty", ".hair",
}

# Keywords commonly found in phishing URLs
PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "confirm", "banking", "paypal", "microsoft",
    "apple", "google", "facebook", "instagram", "netflix", "amazon",
    "wallet", "crypto", "password", "credential", "authenticate",
    "suspended", "locked", "unusual", "alert", "security",
}

# Major brands targeted by phishing (for impersonation detection)
IMPERSONATION_TARGETS = {
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "netflix": "netflix.com",
    "paypal": "paypal.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
}


class DetectionSignal:
    """A single detection signal from the rule engine."""

    def __init__(self, signal: str, severity: str, confidence: float, description: str):
        self.signal = signal
        self.severity = severity  # low, medium, high, critical
        self.confidence = min(max(confidence, 0.0), 1.0)
        self.description = description

    def to_dict(self) -> dict:
        return {
            "signal": self.signal,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
        }


class RuleEngine:
    """Multi-signal rule-based phishing and security threat detection."""

    def analyze(self, url: str, page_data: Dict[str, Any] = None) -> List[DetectionSignal]:
        """Run all detection rules on a URL and optional page data."""
        signals = []
        page_data = page_data or {}

        try:
            parsed = urlparse(url)
        except Exception:
            signals.append(DetectionSignal(
                "malformed_url", "high", 0.85, "URL cannot be parsed"
            ))
            return signals

        # URL-based rules
        signals.extend(self._check_ip_based_url(parsed))
        signals.extend(self._check_suspicious_tld(parsed))
        signals.extend(self._check_url_length(url))
        signals.extend(self._check_excessive_subdomains(parsed))
        signals.extend(self._check_punycode(parsed))
        signals.extend(self._check_url_obfuscation(url, parsed))
        signals.extend(self._check_suspicious_keywords(url))
        signals.extend(self._check_at_symbol(url))
        signals.extend(self._check_domain_impersonation(parsed))
        signals.extend(self._check_https(parsed))

        # Page-data rules (from content script analysis)
        if page_data:
            signals.extend(self._check_credential_forms(page_data))
            signals.extend(self._check_suspicious_iframes(page_data))
            signals.extend(self._check_external_form_action(page_data, parsed))
            signals.extend(self._check_excessive_external_resources(page_data))
            signals.extend(self._check_suspicious_redirects(page_data))

        logger.info(f"Rule engine analyzed {url}: {len(signals)} signals detected")
        return signals

    def calculate_rule_score(self, signals: List[DetectionSignal]) -> float:
        """Calculate a composite rule score from all signals (0-100)."""
        if not signals:
            return 0.0

        severity_weights = {"low": 10, "medium": 20, "high": 35, "critical": 50}
        total = sum(
            severity_weights.get(s.severity, 10) * s.confidence
            for s in signals
        )
        return min(total, 100.0)

    # --- URL-based detection rules ---

    def _check_ip_based_url(self, parsed) -> List[DetectionSignal]:
        """Detect URLs using raw IP addresses instead of domains."""
        ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
        hostname = parsed.hostname or ""
        if ip_pattern.match(hostname):
            return [DetectionSignal(
                "ip_based_url", "high", 0.88,
                f"URL uses raw IP address ({hostname}) instead of domain name"
            )]
        return []

    def _check_suspicious_tld(self, parsed) -> List[DetectionSignal]:
        """Check for TLDs commonly associated with phishing."""
        hostname = parsed.hostname or ""
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                return [DetectionSignal(
                    "suspicious_tld", "medium", 0.65,
                    f"Domain uses suspicious TLD: {tld}"
                )]
        return []

    def _check_url_length(self, url: str) -> List[DetectionSignal]:
        """Flag abnormally long URLs (often used in phishing)."""
        if len(url) > 200:
            return [DetectionSignal(
                "excessive_url_length", "medium", 0.60,
                f"URL is unusually long ({len(url)} characters)"
            )]
        if len(url) > 100:
            return [DetectionSignal(
                "long_url", "low", 0.35,
                f"URL is moderately long ({len(url)} characters)"
            )]
        return []

    def _check_excessive_subdomains(self, parsed) -> List[DetectionSignal]:
        """Detect excessive subdomain nesting."""
        hostname = parsed.hostname or ""
        dot_count = hostname.count(".")
        if dot_count >= 4:
            return [DetectionSignal(
                "excessive_subdomains", "high", 0.80,
                f"Domain has {dot_count} subdomain levels"
            )]
        if dot_count >= 3:
            return [DetectionSignal(
                "multiple_subdomains", "medium", 0.55,
                f"Domain has {dot_count} subdomain levels"
            )]
        return []

    def _check_punycode(self, parsed) -> List[DetectionSignal]:
        """Detect internationalized domain names (punycode/homoglyph attacks)."""
        hostname = parsed.hostname or ""
        if "xn--" in hostname:
            return [DetectionSignal(
                "punycode_domain", "high", 0.82,
                "Domain uses punycode encoding (possible homoglyph attack)"
            )]
        return []

    def _check_url_obfuscation(self, url: str, parsed) -> List[DetectionSignal]:
        """Detect URL obfuscation techniques."""
        signals = []
        # Double slashes in path
        if "//" in (parsed.path or "")[1:]:
            signals.append(DetectionSignal(
                "url_obfuscation", "medium", 0.60,
                "URL contains double slashes in path"
            ))
        # Hex encoding
        hex_count = len(re.findall(r"%[0-9a-fA-F]{2}", url))
        if hex_count > 5:
            signals.append(DetectionSignal(
                "excessive_encoding", "medium", 0.65,
                f"URL contains excessive percent-encoding ({hex_count} occurrences)"
            ))
        # URL shortener detection
        shorteners = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
        hostname = parsed.hostname or ""
        if hostname in shorteners:
            signals.append(DetectionSignal(
                "url_shortener", "medium", 0.50,
                f"URL uses shortener service: {hostname}"
            ))
        return signals

    def _check_suspicious_keywords(self, url: str) -> List[DetectionSignal]:
        """Check for phishing-related keywords in the URL."""
        url_lower = url.lower()
        found = [kw for kw in PHISHING_KEYWORDS if kw in url_lower]
        if len(found) >= 3:
            return [DetectionSignal(
                "suspicious_keywords", "high", 0.78,
                f"URL contains multiple suspicious keywords: {', '.join(found[:5])}"
            )]
        if len(found) >= 1:
            return [DetectionSignal(
                "suspicious_keyword", "low", 0.35,
                f"URL contains suspicious keyword(s): {', '.join(found)}"
            )]
        return []

    def _check_at_symbol(self, url: str) -> List[DetectionSignal]:
        """Detect @ symbol in URL (used to deceive about destination)."""
        if "@" in url:
            return [DetectionSignal(
                "at_symbol_in_url", "high", 0.85,
                "URL contains @ symbol (possible destination deception)"
            )]
        return []

    def _check_domain_impersonation(self, parsed) -> List[DetectionSignal]:
        """Detect domain impersonation of major brands."""
        hostname = parsed.hostname or ""
        for brand, legit_domain in IMPERSONATION_TARGETS.items():
            if brand in hostname and hostname != legit_domain and not hostname.endswith(f".{legit_domain}"):
                return [DetectionSignal(
                    "domain_impersonation", "critical", 0.90,
                    f"Domain appears to impersonate {brand} (legitimate: {legit_domain})"
                )]
        return []

    def _check_https(self, parsed) -> List[DetectionSignal]:
        """Flag non-HTTPS connections for sites collecting data."""
        if parsed.scheme == "http":
            return [DetectionSignal(
                "no_https", "low", 0.30,
                "Website does not use HTTPS encryption"
            )]
        return []

    # --- Page-content detection rules ---

    def _check_credential_forms(self, page_data: dict) -> List[DetectionSignal]:
        """Detect credential harvesting forms."""
        signals = []
        password_fields = page_data.get("password_fields", 0)
        form_count = page_data.get("form_count", 0)

        if password_fields > 0:
            signals.append(DetectionSignal(
                "credential_harvesting", "high", 0.85,
                f"Page contains {password_fields} password field(s)"
            ))
        if form_count > 3:
            signals.append(DetectionSignal(
                "excessive_forms", "medium", 0.50,
                f"Page contains {form_count} forms"
            ))
        return signals

    def _check_suspicious_iframes(self, page_data: dict) -> List[DetectionSignal]:
        """Detect suspicious iframe usage."""
        iframe_count = page_data.get("iframe_count", 0)
        hidden_iframes = page_data.get("hidden_iframes", 0)

        signals = []
        if hidden_iframes > 0:
            signals.append(DetectionSignal(
                "hidden_iframe", "high", 0.80,
                f"Page contains {hidden_iframes} hidden iframe(s)"
            ))
        if iframe_count > 5:
            signals.append(DetectionSignal(
                "excessive_iframes", "medium", 0.55,
                f"Page contains {iframe_count} iframes"
            ))
        return signals

    def _check_external_form_action(self, page_data: dict, parsed) -> List[DetectionSignal]:
        """Detect forms submitting to external domains."""
        external_forms = page_data.get("external_form_actions", [])
        if external_forms:
            return [DetectionSignal(
                "external_form_submission", "high", 0.82,
                f"Form(s) submit data to external domain(s): {', '.join(external_forms[:3])}"
            )]
        return []

    def _check_excessive_external_resources(self, page_data: dict) -> List[DetectionSignal]:
        """Detect pages loading excessive external resources."""
        ext_domains = page_data.get("external_domain_count", 0)
        if ext_domains > 20:
            return [DetectionSignal(
                "excessive_external_resources", "medium", 0.55,
                f"Page loads resources from {ext_domains} external domains"
            )]
        return []

    def _check_suspicious_redirects(self, page_data: dict) -> List[DetectionSignal]:
        """Detect suspicious redirect chains."""
        redirect_count = page_data.get("redirect_count", 0)
        if redirect_count > 3:
            return [DetectionSignal(
                "excessive_redirects", "high", 0.75,
                f"Page performed {redirect_count} redirects"
            )]
        return []
