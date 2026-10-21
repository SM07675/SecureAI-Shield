"""
SecureAI Shield — Website Scan Persistence Model
Stores full telemetry, normalized detector latencies, arithmetic score breakdowns,
and threat intelligence indicators for every scanned destination.
"""

from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, DateTime, Text, JSON, ForeignKey, Boolean
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class WebsiteScan(Base):
    __tablename__ = "website_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), index=True, nullable=True)
    navigation_id: Mapped[str | None] = mapped_column(String(100), index=True, nullable=True)
    tab_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    browser_session_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    parent_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    navigation_source: Mapped[str | None] = mapped_column(String(50), nullable=True)  # typed, link, bookmark, redirect, spa
    
    url: Mapped[str] = mapped_column(Text, nullable=False)
    sanitized_url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str] = mapped_column(String(500), index=True, nullable=False)
    registered_domain: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    scheme: Mapped[str] = mapped_column(String(20), default="https", nullable=False)
    
    scan_type: Mapped[str] = mapped_column(String(50), default="pre_navigation_isolated", nullable=False)
    # Lifecycle: QUEUED, STARTED, FAST_SCANNING, DEEP_SCANNING, RISK_CALCULATION, COMPLETED, FAILED, PARTIAL, CANCELLED, SUPERSEDED
    scan_status: Mapped[str] = mapped_column(String(50), default="completed", nullable=False)
    
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="safe", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    decision: Mapped[str] = mapped_column(String(50), default="ALLOW", nullable=False)
    action: Mapped[str] = mapped_column(String(50), default="ALLOW", nullable=False)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_blocked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    
    # Attack classification & explainability
    attack_category: Mapped[str | None] = mapped_column(String(50), nullable=True)
    attack_techniques: Mapped[list | None] = mapped_column(JSON, nullable=True)
    attack_target: Mapped[str | None] = mapped_column(String(100), nullable=True)
    attack_timeline: Mapped[list | None] = mapped_column(JSON, nullable=True)
    plain_explanation: Mapped[list | None] = mapped_column(JSON, nullable=True)
    
    scan_duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    
    # Granular components & telemetry
    score_breakdown: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    detector_results: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    threat_intel_results: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    captured_data: Mapped[list | None] = mapped_column(JSON, nullable=True)
    data_destinations: Mapped[list | None] = mapped_column(JSON, nullable=True)
    redirect_chain: Mapped[list | None] = mapped_column(JSON, nullable=True)
    model_versions: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False, index=True
    )

    # Relationships
    user = relationship("User", back_populates="scans")
    detector_executions = relationship("DetectorExecution", back_populates="scan", cascade="all, delete-orphan", lazy="selectin")

    @property
    def status(self) -> str:
        return self.scan_status

    def to_dict(self) -> dict:
        execs = self.__dict__.get("detector_executions") or []
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "user_id": self.user_id,
            "navigation_id": self.navigation_id,
            "tab_id": self.tab_id,
            "browser_session_id": self.browser_session_id,
            "parent_url": self.parent_url,
            "navigation_source": self.navigation_source,
            "url": self.url,
            "sanitized_url": self.sanitized_url,
            "domain": self.domain,
            "registered_domain": self.registered_domain,
            "scheme": self.scheme,
            "scan_type": self.scan_type,
            "scan_status": self.scan_status,
            "status": self.scan_status,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "confidence": self.confidence,
            "decision": self.decision,
            "action": self.action,
            "recommendation": self.recommendation,
            "is_blocked": self.is_blocked,
            "attack_category": self.attack_category,
            "attack_techniques": self.attack_techniques,
            "attack_target": self.attack_target,
            "attack_timeline": self.attack_timeline,
            "plain_explanation": self.plain_explanation,
            "scan_duration_ms": self.scan_duration_ms,
            "score_breakdown": self.score_breakdown,
            "arithmetic_breakdown": (self.detector_results or {}).get("arithmetic_breakdown", []),
            "risk_breakdown": (self.detector_results or {}).get("arithmetic_breakdown", []),
            "detector_results": self.detector_results,
            "detector_executions": [d.to_dict() for d in execs],
            "threat_intel_results": self.threat_intel_results,
            "captured_data": self.captured_data,
            "data_destinations": self.data_destinations,
            "redirect_chain": self.redirect_chain,
            "model_versions": self.model_versions,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return f"<WebsiteScan(scan_id='{self.scan_id}', user_id={self.user_id}, domain='{self.domain}', score={self.risk_score})>"
