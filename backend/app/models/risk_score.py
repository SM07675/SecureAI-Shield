"""Risk score model for composite risk calculations."""

from datetime import datetime, timezone
from sqlalchemy import Integer, Float, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("security_events.id"), nullable=True)
    final_score: Mapped[float] = mapped_column(Float, nullable=False)
    ml_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rule_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    ti_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    behavior_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    website_behavior_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reputation_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    weights: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    contributing_factors: Mapped[list | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    def __repr__(self) -> str:
        return f"<RiskScore(id={self.id}, final_score={self.final_score})>"
