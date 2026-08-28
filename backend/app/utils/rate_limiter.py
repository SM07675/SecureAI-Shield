"""
SecureAI Shield — Rate Limiter
SlowAPI-based rate limiting for API protection.
"""

from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
