from sqlalchemy import Column, Integer, String, DateTime, JSON, Text, Float, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
import enum

from ..db import Base


class SeverityLevel(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Vuln(Base):
    """Knowledge Graph: Vulnerability entity"""
    __tablename__ = "kg_vulns"
    
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, unique=True, index=True, nullable=True)
    cwe_id = Column(String, index=True, nullable=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String, nullable=True)
    severity = Column(String, nullable=True)
    published_date = Column(DateTime, nullable=True)
    modified_date = Column(DateTime, nullable=True)
    references = Column(JSON, nullable=True)  # List of URLs
    mitigations = Column(JSON, nullable=True)  # List of mitigation strategies
    attck_techniques = Column(JSON, nullable=True)  # MITRE ATT&CK technique IDs
    atlas_ids = Column(JSON, nullable=True)  # MITRE ATLAS technique IDs
    owasp_categories = Column(JSON, nullable=True)  # OWASP Top 10 categories
    asvs_controls = Column(JSON, nullable=True)  # ASVS control IDs
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    test_templates = relationship("TestTemplate", back_populates="vuln")


class TTP(Base):
    """Knowledge Graph: Tactics, Techniques, and Procedures"""
    __tablename__ = "kg_ttps"
    
    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String, unique=True, index=True)  # e.g., T1055, ATLAS-001
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    tactic = Column(String, nullable=True)  # e.g., "Persistence", "Defense Evasion"
    platform = Column(JSON, nullable=True)  # ["Windows", "Linux", "macOS"]
    data_sources = Column(JSON, nullable=True)
    detection_rules = Column(JSON, nullable=True)
    mitigations = Column(JSON, nullable=True)
    references = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Mitigation(Base):
    """Knowledge Graph: Mitigation strategies"""
    __tablename__ = "kg_mitigations"
    
    id = Column(Integer, primary_key=True, index=True)
    mitigation_id = Column(String, unique=True, index=True)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    category = Column(String, nullable=True)  # "Preventive", "Detective", "Corrective"
    implementation_type = Column(String, nullable=True)  # "WAF", "API", "Cloud", "Code"
    configuration = Column(JSON, nullable=True)  # Specific config templates
    effectiveness_score = Column(Float, nullable=True)  # 0.0 to 1.0
    references = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TestTemplate(Base):
    """Test templates generated from knowledge graph"""
    __tablename__ = "test_templates"
    
    id = Column(Integer, primary_key=True, index=True)
    template_id = Column(String, unique=True, index=True)
    surface = Column(String, nullable=False)  # "web", "api", "mobile", "llm"
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    preconditions = Column(JSON, nullable=True)  # Required conditions
    steps = Column(JSON, nullable=False)  # Test execution steps
    payload_strategies = Column(JSON, nullable=True)  # Different payload approaches
    expected_signals = Column(JSON, nullable=True)  # What to look for
    safety_constraints = Column(JSON, nullable=True)  # Rate limits, scope restrictions
    mappings = Column(JSON, nullable=True)  # OWASP, ASVS, ATT&CK, ATLAS mappings
    vuln_id = Column(Integer, ForeignKey("kg_vulns.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    vuln = relationship("Vuln", back_populates="test_templates")


class FeedSource(Base):
    """Track threat feed sources and ingestion status"""
    __tablename__ = "feed_sources"
    
    id = Column(Integer, primary_key=True, index=True)
    source_name = Column(String, unique=True, index=True)  # "CVE", "CISA_KEV", "ATT&CK"
    source_url = Column(String, nullable=False)
    source_type = Column(String, nullable=False)  # "vulnerability", "technique", "advisory"
    last_ingested = Column(DateTime, nullable=True)
    last_modified = Column(DateTime, nullable=True)
    ingestion_frequency = Column(String, nullable=True)  # "daily", "weekly", "on_demand"
    is_active = Column(Boolean, default=True)
    config = Column(JSON, nullable=True)  # Source-specific configuration
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AttackPath(Base):
    """Attack path correlation and visualization"""
    __tablename__ = "attack_paths"
    
    id = Column(Integer, primary_key=True, index=True)
    path_id = Column(String, unique=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=False)
    nodes = Column(JSON, nullable=False)  # Attack path nodes
    edges = Column(JSON, nullable=False)  # Attack path edges
    score = Column(Float, nullable=False)  # Risk score
    recommended_mitigations = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class MitigationChange(Base):
    """Track mitigation deployments and rollbacks"""
    __tablename__ = "mitigation_changes"
    
    id = Column(Integer, primary_key=True, index=True)
    change_id = Column(String, unique=True, index=True)
    type = Column(String, nullable=False)  # "WAF_RULE", "API_RULE", "IDP_POLICY", "CLOUD_CFG", "PR"
    target = Column(String, nullable=False)  # Target system/endpoint
    diff = Column(JSON, nullable=False)  # Configuration changes
    approvers = Column(JSON, nullable=True)  # List of approvers
    rollout = Column(JSON, nullable=True)  # Staged rollout configuration
    rollback_plan = Column(JSON, nullable=True)
    verification_run_id = Column(Integer, ForeignKey("execution_runs.id"), nullable=True)
    status = Column(String, default="pending")  # "pending", "approved", "deployed", "verified", "rolled_back"
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class AuditEvent(Base):
    """Comprehensive audit logging"""
    __tablename__ = "audit_events"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    actor = Column(String, nullable=False)  # User or system
    action = Column(String, nullable=False)  # Action performed
    resource = Column(String, nullable=False)  # Resource affected
    tenant = Column(String, nullable=True)  # Tenant context
    result = Column(String, nullable=False)  # "success", "failure", "error"
    metadata = Column(JSON, nullable=True)  # Additional context
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
