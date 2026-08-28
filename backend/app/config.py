"""
SecureAI Shield — Configuration
Uses Pydantic BaseSettings for environment-driven configuration.
"""

from pydantic_settings import BaseSettings
from pydantic import Field
from typing import List
import json


from pathlib import Path

# Locate root directory .env or backend .env
_backend_dir = Path(__file__).resolve().parent.parent
_root_dir = _backend_dir.parent
_env_files = [
    _root_dir / ".env",
    _backend_dir / ".env",
    Path(".env"),
]
_active_env_file = next((str(p) for p in _env_files if p.exists()), ".env")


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

    # Threat Intelligence
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    OTX_API_KEY: str = ""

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

    @property
    def cors_origins_list(self) -> List[str]:
        try:
            return json.loads(self.CORS_ORIGINS)
        except (json.JSONDecodeError, TypeError):
            return [self.FRONTEND_URL]

    class Config:
        env_file = _active_env_file
        env_file_encoding = "utf-8"
        case_sensitive = True
        extra = "ignore"


settings = Settings()
