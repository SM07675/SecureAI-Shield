"""
SecureAI Shield — Browser Extension Security Model
Tracks installed extensions, permissions, domain accesses, and behavioral risk scores.
"""

from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, Boolean, DateTime, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class BrowserExtension(Base):
    __tablename__ = "browser_extensions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    extension_id: Mapped[str] = mapped_column(String(100), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[str] = mapped_column(String(50), default="1.0.0", nullable=False)
    publisher: Mapped[str | None] = mapped_column(String(200), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    permissions: Mapped[list | None] = mapped_column(JSON, default=list, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False, index=True)
    risk_factors: Mapped[list | None] = mapped_column(JSON, default=list, nullable=True)
    is_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    is_quarantined: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    accessed_domains: Mapped[list | None] = mapped_column(JSON, default=list, nullable=True)
    user_ids: Mapped[list | None] = mapped_column(JSON, default=list, nullable=True)
    threat_intel_matches: Mapped[list | None] = mapped_column(JSON, default=list, nullable=True)
    installed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    def __repr__(self) -> str:
        return f"<BrowserExtension(id={self.id}, name='{self.name}', score={self.risk_score})>"
