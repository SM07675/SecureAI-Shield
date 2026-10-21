"""
SecureAI Shield — Configuration
Uses Pydantic BaseSettings for environment-driven configuration.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
from typing import List, Dict, Any
import json
from pathlib import Path

# Locate root directory .env or backend .env
_backend_dir = Path(__file__).resolve().parent.parent
_root_dir = _backend_dir.parent
_env_files = tuple(str(p) for p in [_root_dir / ".env", _backend_dir / ".env", Path(".env")] if p.exists())


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "SecureAI Shield"
    APP_ENV: str = "development"
    APP_DEBUG: bool = True
    APP_HOST: str = "0.0.0.0"
    APP_PORT: int = 8000

    # Database (Default: SQLite for instant local dev, or PostgreSQL in Docker / Prod)
    DATABASE_URL: str = "sqlite+aiosqlite:///./secureai_shield.db"
    MONGODB_URL: str = "mongodb://localhost:27017/secureai_shield"
    REDIS_URL: str = "redis://localhost:6379/0"
    CHROMADB_HOST: str = "localhost"
    CHROMADB_PORT: int = 8001

    # Authentication
    JWT_SECRET: str = "CHANGE_ME_TO_A_RANDOM_64_CHAR_STRING"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Threat Intelligence Keys & Switches
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    OTX_API_KEY: str = ""
    THREAT_INTEL_ENABLED: bool = True

    # Provider Timeouts (seconds)
    VT_TIMEOUT: float = 3.5
    ABUSEIPDB_TIMEOUT: float = 3.0
    OTX_TIMEOUT: float = 3.5
    NVIDIA_TIMEOUT: float = 12.0

    # Differential Cache TTL (seconds)
    CACHE_TTL_POSITIVE: int = 86400   # 24 hours for confirmed malicious evidence
    CACHE_TTL_NEGATIVE: int = 600     # 10 minutes for clean / no-data results

    # Circuit Breaker Configuration
    CIRCUIT_BREAKER_MAX_FAILURES: int = 3
    CIRCUIT_BREAKER_COOLDOWN_SEC: float = 60.0

    # LLM Configuration
    NVIDIA_API_KEY: str = ""
    LLM_PROVIDER: str = "nvidia"
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "meta/llama-3.2-11b-vision-instruct"
    LLM_BASE_URL: str = "https://integrate.api.nvidia.com/v1"

    # CORS
    FRONTEND_URL: str = "http://localhost:5173"
    CORS_ORIGINS: str = '["http://localhost:5173","http://localhost:3000"]'

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 60
    RATE_LIMIT_BURST: int = 10

    # Simulation
    SIMULATION_MODE: bool = True

    model_config = SettingsConfigDict(
        env_file=_env_files,
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    @property
    def cors_origins_list(self) -> List[str]:
        try:
            return json.loads(self.CORS_ORIGINS)
        except (json.JSONDecodeError, TypeError):
            return [self.FRONTEND_URL]

    def get_protection_status(self) -> Dict[str, Any]:
        """Returns safe provider readiness and protection mode without exposing secrets."""
        vt_configured = bool(self.VIRUSTOTAL_API_KEY)
        abuse_configured = bool(self.ABUSEIPDB_API_KEY)
        otx_configured = bool(self.OTX_API_KEY)
        nvidia_configured = bool(self.NVIDIA_API_KEY or self.LLM_API_KEY)

        configured_count = sum([vt_configured, abuse_configured, otx_configured])
        
        if configured_count == 3 and nvidia_configured:
            mode = "FULL"
        elif self.SIMULATION_MODE and nvidia_configured:
            mode = "FULL (SIMULATED)"
        elif configured_count > 0:
            mode = "PARTIAL"
        else:
            mode = "PARTIAL"

        return {
            "mode": mode,
            "simulation_mode": self.SIMULATION_MODE,
            "providers": {
                "virustotal": {
                    "configured": vt_configured,
                    "simulated": not vt_configured and self.SIMULATION_MODE,
                    "timeout": self.VT_TIMEOUT,
                },
                "abuseipdb": {
                    "configured": abuse_configured,
                    "simulated": not abuse_configured and self.SIMULATION_MODE,
                    "timeout": self.ABUSEIPDB_TIMEOUT,
                },
                "otx": {
                    "configured": otx_configured,
                    "simulated": not otx_configured and self.SIMULATION_MODE,
                    "timeout": self.OTX_TIMEOUT,
                },
                "nvidia": {
                    "configured": nvidia_configured,
                    "simulated": False,
                    "timeout": self.NVIDIA_TIMEOUT,
                },
            },
            "threat_intel_enabled": self.THREAT_INTEL_ENABLED,
            "cache_ttl_positive": self.CACHE_TTL_POSITIVE,
            "cache_ttl_negative": self.CACHE_TTL_NEGATIVE,
        }


settings = Settings()

