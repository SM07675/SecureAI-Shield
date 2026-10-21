"""
SecureAI Shield — Detector Execution Persistence Model
Tracks every security detector's lifecycle state, measured execution latency,
normalized scores, point contributions, and error summaries for every scan.
"""

from datetime import datetime, timezone
import enum
from sqlalchemy import String, Integer, Float, DateTime, Text, ForeignKey, Enum
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class DetectorStatus(str, enum.Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    RATE_LIMITED = "RATE_LIMITED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    DISABLED = "DISABLED"
    NOT_REQUIRED = "NOT_REQUIRED"
    CACHED = "CACHED"


class DetectorExecution(Base):
    __tablename__ = "detector_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("website_scans.scan_id"), index=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), index=True, nullable=True)

    detector_name: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    detector_category: Mapped[str] = mapped_column(String(50), nullable=False)  # URL, ML, Deep Learning, Threat Intel, DOM, JS, Network

    status: Mapped[DetectorStatus] = mapped_column(
        Enum(DetectorStatus), default=DetectorStatus.PENDING, nullable=False, index=True
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    raw_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    normalized_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    score_contribution: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    result_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)

    model_version: Mapped[str | None] = mapped_column(String(50), nullable=True)
    provider_name: Mapped[str | None] = mapped_column(String(100), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    # Relationships
    scan = relationship("WebsiteScan", back_populates="detector_executions")
    user = relationship("User")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "user_id": self.user_id,
            "detector_name": self.detector_name,
            "detector_category": self.detector_category,
            "status": self.status.value if hasattr(self.status, "value") else str(self.status),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "latency_ms": round(self.latency_ms, 2),
            "raw_score": round(self.raw_score, 2),
            "normalized_score": round(self.normalized_score, 2),
            "confidence": round(self.confidence, 2),
            "score_contribution": round(self.score_contribution, 2),
            "result_summary": self.result_summary,
            "error_code": self.error_code,
            "model_version": self.model_version,
            "provider_name": self.provider_name,
        }

    def __repr__(self) -> str:
        return f"<DetectorExecution(scan_id='{self.scan_id}', detector='{self.detector_name}', status='{self.status}')>"
