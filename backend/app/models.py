from sqlalchemy import Column, Integer, String, DateTime, JSON, ForeignKey, Enum, Text
from sqlalchemy.orm import relationship
from datetime import datetime
import enum

from .db import Base

# Import knowledge graph models
from .models.kg import (
    Vuln, TTP, Mitigation, TestTemplate, FeedSource, 
    AttackPath, MitigationChange, AuditEvent
)


class AssetType(str, enum.Enum):
    web = "web"
    api = "api"
    mobile = "mobile"
    llm = "llm"


class ExecutionOutcome(str, enum.Enum):
    passed = "pass"
    failed = "fail"
    error = "error"


class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(String, index=True, nullable=True)
    type = Column(String, nullable=False)
    env = Column(String, nullable=False)
    target_url = Column(String, nullable=True)
    labels = Column(JSON, nullable=True)
    auth = Column(JSON, nullable=True)
    openapi_url = Column(String, nullable=True)
    oas_hash = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Consent(Base):
    __tablename__ = "consents"
    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    scope = Column(JSON, nullable=False)
    requester = Column(String, nullable=False)
    approver = Column(String, nullable=False)
    valid_from = Column(DateTime, nullable=False)
    valid_to = Column(DateTime, nullable=False)
    legal_ref = Column(String, nullable=True)
    evidence_ref = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class ExecutionRun(Base):
    __tablename__ = "execution_runs"
    id = Column(Integer, primary_key=True, index=True)
    template_id = Column(String, nullable=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    start_ts = Column(DateTime, default=datetime.utcnow)
    end_ts = Column(DateTime, nullable=True)
    outcome = Column(String, default="error")
    severity = Column(String, nullable=True)
    evidence_refs = Column(JSON, nullable=True)


class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, index=True)
    run_id = Column(Integer, ForeignKey("execution_runs.id"), nullable=False)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    vuln_ref = Column(String, nullable=True)
    description = Column(Text, nullable=False)
    severity = Column(String, nullable=False)
    evidence_ref = Column(String, nullable=True)
    risk_score = Column(Integer, nullable=True)

