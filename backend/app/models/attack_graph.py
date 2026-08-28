"""
SecureAI Shield — Attack Graph Schemas & Models
Interactive Attack Graph representation across the entire attack lifecycle:
User -> Device -> Browser -> Extension -> URL -> Domain -> IP -> IOC -> Process/Event -> Credential -> Incident -> Containment
"""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class AttackGraphNode(BaseModel):
    id: str
    label: str
    entity_type: str = Field(
        ...,
        description="user, device, browser, extension, url, domain, ip, ioc, credential, process, incident, containment"
    )
    severity: str = "safe"  # safe, low, medium, high, critical
    title: Optional[str] = None
    subtitle: Optional[str] = None
    timestamp: Optional[str] = None
    details: Optional[Dict[str, Any]] = None
    risk_score: Optional[float] = None
    position: Optional[Dict[str, float]] = None


class AttackGraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    relation_type: str = "connects_to"
    animated: bool = False
    style: Optional[Dict[str, Any]] = None
    timestamp: Optional[str] = None
    severity: Optional[str] = None


class AttackGraphData(BaseModel):
    incident_id: Optional[str | int] = None
    campaign_id: Optional[str] = None
    nodes: List[AttackGraphNode]
    edges: List[AttackGraphEdge]
    attack_chain_steps: Optional[List[Dict[str, Any]]] = None
    summary: Optional[str] = None
    root_cause: Optional[str] = None
    containment_status: Optional[str] = None
    mitre_techniques: Optional[List[Dict[str, Any]]] = None
