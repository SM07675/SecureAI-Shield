"""Alert model for security alerts."""

import enum
from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, DateTime, ForeignKey, Text, JSON, Enum
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class AlertSeverity(str, enum.Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(str, enum.Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    severity: Mapped[AlertSeverity] = mapped_column(Enum(AlertSeverity), nullable=False, index=True)
    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus), default=AlertStatus.NEW, nullable=False, index=True
    )
    event_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("security_events.id"), nullable=True)
    scan_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    user_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    alert_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    attack_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    detection_method: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action_taken: Mapped[str | None] = mapped_column(String(50), nullable=True)
    evidence: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain: Mapped[str | None] = mapped_column(String(500), nullable=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    incident_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("incidents.id"), nullable=True)
    feedback: Mapped[str | None] = mapped_column(String(50), nullable=True)  # TRUE_POSITIVE / FALSE_POSITIVE
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationships
    user = relationship("User", back_populates="alerts")
    incident = relationship("Incident", back_populates="alerts")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "user_id": self.user_id,
            "title": self.title,
            "type": self.alert_type or "PHISHING",
            "alert_type": self.alert_type or "PHISHING",
            "summary": self.summary,
            "severity": self.severity.value if hasattr(self.severity, "value") else str(self.severity),
            "status": self.status.value if hasattr(self.status, "value") else str(self.status),
            "risk_score": self.risk_score,
            "attack_type": self.attack_type,
            "action_taken": self.action_taken,
            "detection_method": self.detection_method,
            "domain": self.domain,
            "url": self.url,
            "ip_address": self.ip_address,
            "evidence": self.evidence,
            "ai_explanation": self.ai_explanation,
            "incident_id": self.incident_id,
            "feedback": self.feedback,
            "read_at": self.read_at.isoformat() if self.read_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

    def __repr__(self) -> str:
        return f"<Alert(id={self.id}, severity='{self.severity}', title='{self.title[:50]}')>"
