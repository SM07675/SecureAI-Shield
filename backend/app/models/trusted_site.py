"""
SecureAI Shield — Trusted & Blocked Sites Persistence Models
User-isolated models for whitelisting and blacklisting domains.
Supports temporary, session, and permanent trust levels.
"""

from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class TrustedSite(Base):
    __tablename__ = "trusted_sites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    trust_level: Mapped[str] = mapped_column(String(50), default="USER_APPROVED", nullable=False)
    trust_type: Mapped[str] = mapped_column(String(20), default="permanent", nullable=False)  # permanent, session, temporary
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reason: Mapped[str] = mapped_column(String(500), default="User Approved Domain", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    # Relationships
    user = relationship("User", back_populates="trusted_sites")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "domain": self.domain,
            "trust_level": self.trust_level,
            "trust_type": self.trust_type,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "reason": self.reason,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "is_system_verified": False,
        }


class BlockedSite(Base):
    __tablename__ = "blocked_sites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    reason: Mapped[str] = mapped_column(String(500), default="Security Threat Detected", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    attack_category: Mapped[str | None] = mapped_column(String(50), nullable=True)
    scan_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    # Relationships
    user = relationship("User", back_populates="blocked_sites")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "domain": self.domain,
            "reason": self.reason,
            "risk_score": self.risk_score,
            "attack_category": self.attack_category,
            "scan_id": self.scan_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
