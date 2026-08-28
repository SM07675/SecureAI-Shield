"""
SecureAI Shield — Feature Pipeline
Extracts numerical features from URLs and page data for ML models.
"""

import re
import math
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List
import numpy as np


# Feature names in fixed order for model input
FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_ampersands",
    "num_at_symbols",
    "num_special_chars",
    "digit_ratio",
    "letter_ratio",
    "uppercase_ratio",
    "has_ip_address",
    "has_https",
    "has_port",
    "num_subdomains",
    "tld_length",
    "is_suspicious_tld",
    "has_punycode",
    "num_phishing_keywords",
    "entropy",
    "has_double_slash_redirect",
    "has_at_symbol",
    "path_depth",
    "num_params",
    "has_suspicious_extension",
    "domain_digit_ratio",
    "url_shortened",
]


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 4)


SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "work", "click", "link", "info",
    "site", "online", "icu", "buzz", "gq", "ml", "cf",
    "tk", "ga", "cam", "rest",
}

PHISHING_KEYWORDS = {
    "login", "signin", "verify", "account", "update", "confirm",
    "banking", "paypal", "secure", "password", "credential",
    "suspended", "locked", "alert", "unusual", "authenticate",
}

SUSPICIOUS_EXTENSIONS = {".exe", ".zip", ".rar", ".scr", ".bat", ".cmd", ".ps1", ".js", ".vbs"}

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}


def extract_features(url: str, page_data: Dict[str, Any] = None) -> Dict[str, float]:
    """
    Extract all features from a URL and optional page data.
    Returns a dictionary of feature_name -> value.
    """
    features = {}
    page_data = page_data or {}

    try:
        parsed = urlparse(url)
    except Exception:
        return {name: 0.0 for name in FEATURE_NAMES}

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()

    # Length features
    features["url_length"] = len(url)
    features["hostname_length"] = len(hostname)
    features["path_length"] = len(path)
    features["query_length"] = len(query)

    # Character count features
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    features["num_underscores"] = url.count("_")
    features["num_slashes"] = url.count("/")
    features["num_question_marks"] = url.count("?")
    features["num_equals"] = url.count("=")
    features["num_ampersands"] = url.count("&")
    features["num_at_symbols"] = url.count("@")
    features["num_special_chars"] = len(re.findall(r"[^a-zA-Z0-9./-]", url))

    # Ratio features
    url_len = max(len(url), 1)
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    uppers = sum(c.isupper() for c in url)

    features["digit_ratio"] = round(digits / url_len, 4)
    features["letter_ratio"] = round(letters / url_len, 4)
    features["uppercase_ratio"] = round(uppers / max(letters, 1), 4)

    # Boolean/detection features
    ip_pattern = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
    features["has_ip_address"] = 1.0 if ip_pattern.search(hostname) else 0.0
    features["has_https"] = 1.0 if parsed.scheme == "https" else 0.0
    features["has_port"] = 1.0 if parsed.port and parsed.port not in (80, 443) else 0.0

    # Subdomain analysis
    parts = hostname.split(".")
    features["num_subdomains"] = max(len(parts) - 2, 0)

    # TLD analysis
    tld = parts[-1] if parts else ""
    features["tld_length"] = len(tld)
    features["is_suspicious_tld"] = 1.0 if tld in SUSPICIOUS_TLDS else 0.0

    # Punycode
    features["has_punycode"] = 1.0 if "xn--" in hostname else 0.0

    # Keyword analysis
    found_keywords = sum(1 for kw in PHISHING_KEYWORDS if kw in url_lower)
    features["num_phishing_keywords"] = found_keywords

    # Entropy
    features["entropy"] = calculate_entropy(url)

    # URL tricks
    features["has_double_slash_redirect"] = 1.0 if "//" in path[1:] else 0.0
    features["has_at_symbol"] = 1.0 if "@" in url else 0.0

    # Path depth
    features["path_depth"] = len([p for p in path.split("/") if p])

    # Query parameters
    features["num_params"] = len(parse_qs(query))

    # Suspicious file extension
    features["has_suspicious_extension"] = 1.0 if any(
        path.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS
    ) else 0.0

    # Domain digit ratio
    domain_len = max(len(hostname), 1)
    domain_digits = sum(c.isdigit() for c in hostname)
    features["domain_digit_ratio"] = round(domain_digits / domain_len, 4)

    # URL shortener
    features["url_shortened"] = 1.0 if hostname in URL_SHORTENERS else 0.0

    return features


def features_to_array(features: Dict[str, float]) -> np.ndarray:
    """Convert feature dict to numpy array in the correct order for model input."""
    return np.array([[features.get(name, 0.0) for name in FEATURE_NAMES]])


def get_feature_names() -> List[str]:
    """Return the ordered list of feature names."""
    return FEATURE_NAMES.copy()
