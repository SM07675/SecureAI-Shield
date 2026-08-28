"""
SecureAI Shield — Phishing Detection Schemas
Request/response models for phishing analysis endpoints.
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any


class URLAnalysisRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)
    page_data: Optional[Dict[str, Any]] = None
    user_id: Optional[int] = None
    device_id: Optional[int] = None


class DetectionSignalResponse(BaseModel):
    signal: str
    severity: str
    confidence: float
    description: str


class MLPredictionResponse(BaseModel):
    classification: str
    phishing_probability: float
    safe_probability: float
    model_version: str
    model_name: str


class FeatureImportanceItem(BaseModel):
    feature: str
    importance: float


class URLAnalysisResponse(BaseModel):
    url: str
    risk_score: float
    severity: str
    is_phishing: bool
    rule_signals: List[DetectionSignalResponse]
    ml_prediction: MLPredictionResponse
    feature_importance: List[FeatureImportanceItem]
    threat_intelligence: Optional[Dict[str, Any]] = None
    recommendations: List[str]
    evidence: Dict[str, Any]


class BatchURLRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1, max_length=50)


class ModelInfoResponse(BaseModel):
    models: Dict[str, Dict[str, str]]
