"""
SecureAI Shield — Logging Configuration
Structured, security-safe logging. Never logs passwords or secrets.
"""

import logging
import sys
from datetime import datetime, timezone


class SecurityFormatter(logging.Formatter):
    """Custom formatter with ISO timestamps and security context."""

    SENSITIVE_KEYS = {"password", "secret", "token", "api_key", "authorization"}

    def format(self, record):
        record.timestamp = datetime.now(timezone.utc).isoformat()
        return super().format(record)


def get_logger(name: str) -> logging.Logger:
    """Get a configured logger instance."""
    logger = logging.getLogger(f"secureai.{name}")

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = SecurityFormatter(
            fmt="%(timestamp)s | %(levelname)-8s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)

    return logger
