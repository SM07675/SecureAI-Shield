"""Incident model for security incident management."""

import enum
from datetime import datetime, timezone
from sqlalchemy import String, Integer, DateTime, ForeignKey, Text, JSON, Enum
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class IncidentStatus(str, enum.Enum):
    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus), default=IncidentStatus.NEW, nullable=False, index=True
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    affected_user_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    affected_device_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("devices.id"), nullable=True)
    assigned_analyst_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    campaign_id: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    mitre_techniques: Mapped[list | None] = mapped_column(JSON, nullable=True)
    affected_extensions: Mapped[list | None] = mapped_column(JSON, nullable=True)
    affected_devices: Mapped[list | None] = mapped_column(JSON, nullable=True)
    containment_status: Mapped[str] = mapped_column(String(50), default="uncontained", nullable=False)
    mttd_seconds: Mapped[float | None] = mapped_column(nullable=True)
    mttr_seconds: Mapped[float | None] = mapped_column(nullable=True)
    indicators: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    timeline: Mapped[list | None] = mapped_column(JSON, nullable=True)
    ai_analysis: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_actions: Mapped[list | None] = mapped_column(JSON, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[float | None] = mapped_column(nullable=True)
    detection_method: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    alerts = relationship("Alert", back_populates="incident", lazy="selectin")

    def __repr__(self) -> str:
        return f"<Incident(id={self.id}, status='{self.status}', title='{self.title[:50]}')>"
