"""
SecureAI Shield — Synthetic Phishing Dataset Generator
Generates labeled URL data for training the XGBoost classifier.
"""

import random
import string
import csv
import os
from typing import List, Tuple


# Legitimate domain patterns
LEGIT_TLDS = [".com", ".org", ".net", ".edu", ".gov", ".io", ".co"]
LEGIT_WORDS = [
    "google", "amazon", "microsoft", "apple", "github", "stackoverflow",
    "wikipedia", "youtube", "twitter", "linkedin", "facebook", "reddit",
    "medium", "netflix", "spotify", "slack", "zoom", "dropbox",
    "adobe", "salesforce", "oracle", "ibm", "intel", "nvidia",
    "python", "nodejs", "react", "angular", "django", "flask",
]
LEGIT_PATHS = [
    "/", "/about", "/contact", "/products", "/services", "/blog",
    "/docs", "/api", "/help", "/faq", "/pricing", "/login",
    "/dashboard", "/settings", "/profile", "/search",
]

# Phishing patterns
PHISH_TLDS = [".xyz", ".top", ".club", ".work", ".click", ".link", ".info", ".site", ".online", ".icu", ".buzz"]
PHISH_KEYWORDS = [
    "secure", "verify", "update", "confirm", "login", "signin",
    "account", "banking", "paypal", "password", "credential",
    "suspended", "locked", "alert", "security", "authenticate",
]
PHISH_BRANDS = ["paypal", "microsoft", "apple", "amazon", "google", "netflix", "chase", "wellsfargo"]


def generate_legit_url() -> str:
    """Generate a realistic legitimate URL."""
    scheme = random.choice(["https://", "https://www."])
    domain = random.choice(LEGIT_WORDS)
    tld = random.choice(LEGIT_TLDS)
    path = random.choice(LEGIT_PATHS)

    url = f"{scheme}{domain}{tld}{path}"

    # Sometimes add query params
    if random.random() < 0.3:
        param = random.choice(["q", "id", "page", "ref", "source"])
        value = ''.join(random.choices(string.ascii_lowercase, k=random.randint(3, 10)))
        url += f"?{param}={value}"

    return url


def generate_phishing_url() -> str:
    """Generate a realistic phishing URL."""
    strategy = random.choice([
        "brand_impersonation", "suspicious_tld", "ip_based",
        "long_subdomain", "keyword_stuffing", "obfuscation",
    ])

    if strategy == "brand_impersonation":
        brand = random.choice(PHISH_BRANDS)
        separator = random.choice(["-", ".", ""])
        suffix = random.choice(PHISH_KEYWORDS)
        tld = random.choice(PHISH_TLDS)
        path = random.choice(["/login", "/verify", "/secure", "/account/update", "/signin"])
        return f"https://{brand}{separator}{suffix}{tld}{path}"

    elif strategy == "suspicious_tld":
        word = ''.join(random.choices(string.ascii_lowercase, k=random.randint(5, 12)))
        tld = random.choice(PHISH_TLDS)
        path = f"/{random.choice(PHISH_KEYWORDS)}"
        return f"https://{word}{tld}{path}"

    elif strategy == "ip_based":
        ip = f"{random.randint(1,255)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(0,255)}"
        port = random.choice(["", ":8080", ":8443", ":3000"])
        path = f"/{random.choice(PHISH_KEYWORDS)}"
        return f"http://{ip}{port}{path}"

    elif strategy == "long_subdomain":
        brand = random.choice(PHISH_BRANDS)
        subs = ".".join(
            ''.join(random.choices(string.ascii_lowercase, k=random.randint(3, 8)))
            for _ in range(random.randint(3, 5))
        )
        tld = random.choice(PHISH_TLDS)
        return f"https://{brand}.{subs}{tld}/login"

    elif strategy == "keyword_stuffing":
        keywords = random.sample(PHISH_KEYWORDS, k=random.randint(2, 4))
        domain = "-".join(keywords)
        tld = random.choice(PHISH_TLDS)
        return f"https://{domain}{tld}/verify"

    else:  # obfuscation
        brand = random.choice(PHISH_BRANDS)
        encoded = "".join(f"%{ord(c):02x}" if random.random() < 0.3 else c for c in brand)
        tld = random.choice(PHISH_TLDS)
        return f"https://{encoded}{tld}/secure/login?ref={''.join(random.choices(string.ascii_letters, k=20))}"


def generate_dataset(n_samples: int = 10000, phishing_ratio: float = 0.4) -> List[Tuple[str, int]]:
    """Generate a balanced dataset of URLs with labels."""
    n_phishing = int(n_samples * phishing_ratio)
    n_legit = n_samples - n_phishing

    dataset = []
    for _ in range(n_legit):
        dataset.append((generate_legit_url(), 0))  # 0 = safe
    for _ in range(n_phishing):
        dataset.append((generate_phishing_url(), 1))  # 1 = phishing

    random.shuffle(dataset)
    return dataset


def save_dataset(dataset: List[Tuple[str, int]], filepath: str):
    """Save dataset to CSV."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(dataset)
    print(f"Dataset saved: {filepath} ({len(dataset)} samples)")


if __name__ == "__main__":
    # Generate datasets
    train_data = generate_dataset(8000, phishing_ratio=0.4)
    val_data = generate_dataset(1000, phishing_ratio=0.4)
    test_data = generate_dataset(1000, phishing_ratio=0.4)

    base_dir = os.path.join(os.path.dirname(__file__), "data")
    save_dataset(train_data, os.path.join(base_dir, "train.csv"))
    save_dataset(val_data, os.path.join(base_dir, "validation.csv"))
    save_dataset(test_data, os.path.join(base_dir, "test.csv"))

    print(f"\nGenerated:")
    print(f"  Train: {len(train_data)} samples")
    print(f"  Validation: {len(val_data)} samples")
    print(f"  Test: {len(test_data)} samples")
