import json
import logging
from typing import Dict, List, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime

from ..models.kg import Mitigation, MitigationChange, TestTemplate
from ..models import Finding, Asset

logger = logging.getLogger(__name__)


class MitigationEngine:
    """Automated mitigation synthesis and deployment"""
    
    def __init__(self, db: Session):
        self.db = db
    
    def generate_mitigation(self, finding: Finding, asset: Asset) -> Optional[MitigationChange]:
        """Generate mitigation for a specific finding"""
        try:
            if not finding.vuln_ref:
                return None
            
            # Get mitigation strategies from knowledge graph
            mitigations = self.db.query(Mitigation).filter(
                Mitigation.mitigation_id.contains(finding.vuln_ref)
            ).all()
            
            if not mitigations:
                # Generate generic mitigation based on finding type
                return self._generate_generic_mitigation(finding, asset)
            
            # Use the first available mitigation
            mitigation = mitigations[0]
            
            # Generate specific mitigation change
            if finding.vuln_ref.startswith("OWASP_A01"):
                return self._generate_access_control_mitigation(finding, asset, mitigation)
            elif finding.vuln_ref.startswith("OWASP_A03"):
                return self._generate_injection_mitigation(finding, asset, mitigation)
            elif finding.vuln_ref.startswith("OWASP_A05"):
                return self._generate_misconfiguration_mitigation(finding, asset, mitigation)
            else:
                return self._generate_generic_mitigation(finding, asset)
        
        except Exception as e:
            logger.error(f"Error generating mitigation for finding {finding.id}: {e}")
            return None
    
    def _generate_access_control_mitigation(self, finding: Finding, asset: Asset, mitigation: Mitigation) -> MitigationChange:
        """Generate access control mitigation"""
        change_id = f"AC_{finding.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        if asset.type == "web":
            # WAF rule for directory traversal
            waf_rule = {
                "action": "block",
                "conditions": [
                    {
                        "field": "uri",
                        "operator": "contains",
                        "value": "../"
                    },
                    {
                        "field": "uri",
                        "operator": "contains",
                        "value": "..\\"
                    }
                ],
                "description": f"Block directory traversal attempts - {finding.description}"
            }
            
            return MitigationChange(
                change_id=change_id,
                type="WAF_RULE",
                target=f"waf_{asset.id}",
                diff=waf_rule,
                approvers=[],
                rollout={
                    "stages": [
                        {"percentage": 10, "duration": "5m"},
                        {"percentage": 50, "duration": "10m"},
                        {"percentage": 100, "duration": "0m"}
                    ],
                    "canary": 10
                },
                rollback_plan={
                    "action": "disable_rule",
                    "rule_id": change_id
                },
                status="pending"
            )
        
        elif asset.type == "api":
            # API gateway rule
            api_rule = {
                "action": "reject",
                "conditions": [
                    {
                        "field": "path",
                        "operator": "contains",
                        "value": "../"
                    }
                ],
                "response": {
                    "status": 400,
                    "body": "Invalid path detected"
                }
            }
            
            return MitigationChange(
                change_id=change_id,
                type="API_RULE",
                target=f"api_gateway_{asset.id}",
                diff=api_rule,
                approvers=[],
                rollout={
                    "stages": [
                        {"percentage": 100, "duration": "0m"}
                    ],
                    "canary": 0
                },
                rollback_plan={
                    "action": "remove_rule",
                    "rule_id": change_id
                },
                status="pending"
            )
        
        return self._generate_generic_mitigation(finding, asset)
    
    def _generate_injection_mitigation(self, finding: Finding, asset: Asset, mitigation: Mitigation) -> MitigationChange:
        """Generate injection mitigation"""
        change_id = f"INJ_{finding.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        if asset.type == "web":
            # WAF rule for SQL injection
            waf_rule = {
                "action": "block",
                "conditions": [
                    {
                        "field": "body",
                        "operator": "contains",
                        "value": "' OR '1'='1"
                    },
                    {
                        "field": "body",
                        "operator": "contains",
                        "value": "UNION SELECT"
                    },
                    {
                        "field": "body",
                        "operator": "contains",
                        "value": "DROP TABLE"
                    }
                ],
                "description": f"Block SQL injection attempts - {finding.description}"
            }
            
            return MitigationChange(
                change_id=change_id,
                type="WAF_RULE",
                target=f"waf_{asset.id}",
                diff=waf_rule,
                approvers=[],
                rollout={
                    "stages": [
                        {"percentage": 10, "duration": "5m"},
                        {"percentage": 50, "duration": "10m"},
                        {"percentage": 100, "duration": "0m"}
                    ],
                    "canary": 10
                },
                rollback_plan={
                    "action": "disable_rule",
                    "rule_id": change_id
                },
                status="pending"
            )
        
        elif asset.type == "api":
            # API input validation
            validation_rule = {
                "action": "validate",
                "fields": [
                    {
                        "name": "all",
                        "type": "string",
                        "max_length": 1000,
                        "pattern": "^[^'\"<>]*$"
                    }
                ],
                "error_response": {
                    "status": 400,
                    "body": "Invalid input detected"
                }
            }
            
            return MitigationChange(
                change_id=change_id,
                type="API_RULE",
                target=f"api_gateway_{asset.id}",
                diff=validation_rule,
                approvers=[],
                rollout={
                    "stages": [
                        {"percentage": 100, "duration": "0m"}
                    ],
                    "canary": 0
                },
                rollback_plan={
                    "action": "remove_validation",
                    "rule_id": change_id
                },
                status="pending"
            )
        
        return self._generate_generic_mitigation(finding, asset)
    
    def _generate_misconfiguration_mitigation(self, finding: Finding, asset: Asset, mitigation: Mitigation) -> MitigationChange:
        """Generate misconfiguration mitigation"""
        change_id = f"MISC_{finding.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        # Generic server configuration fix
        config_rule = {
            "action": "configure",
            "settings": {
                "remove_server_header": True,
                "remove_x_powered_by": True,
                "disable_directory_listing": True,
                "hide_error_details": True
            },
            "description": f"Fix information disclosure - {finding.description}"
        }
        
        return MitigationChange(
            change_id=change_id,
            type="CLOUD_CFG",
            target=f"server_{asset.id}",
            diff=config_rule,
            approvers=[],
            rollout={
                "stages": [
                    {"percentage": 100, "duration": "0m"}
                ],
                "canary": 0
            },
            rollback_plan={
                "action": "revert_config",
                "config_id": change_id
            },
            status="pending"
        )
    
    def _generate_generic_mitigation(self, finding: Finding, asset: Asset) -> MitigationChange:
        """Generate generic mitigation"""
        change_id = f"GEN_{finding.id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        generic_rule = {
            "action": "monitor",
            "description": f"Monitor for {finding.description}",
            "alert_threshold": 5,
            "time_window": "5m"
        }
        
        return MitigationChange(
            change_id=change_id,
            type="MONITORING",
            target=f"monitor_{asset.id}",
            diff=generic_rule,
            approvers=[],
            rollout={
                "stages": [
                    {"percentage": 100, "duration": "0m"}
                ],
                "canary": 0
            },
            rollback_plan={
                "action": "disable_monitoring",
                "monitor_id": change_id
            },
            status="pending"
        )
    
    def deploy_mitigation(self, mitigation_change: MitigationChange) -> bool:
        """Deploy a mitigation change"""
        try:
            # Simulate deployment based on type
            if mitigation_change.type == "WAF_RULE":
                return self._deploy_waf_rule(mitigation_change)
            elif mitigation_change.type == "API_RULE":
                return self._deploy_api_rule(mitigation_change)
            elif mitigation_change.type == "CLOUD_CFG":
                return self._deploy_cloud_config(mitigation_change)
            elif mitigation_change.type == "MONITORING":
                return self._deploy_monitoring(mitigation_change)
            else:
                logger.warning(f"Unknown mitigation type: {mitigation_change.type}")
                return False
        
        except Exception as e:
            logger.error(f"Error deploying mitigation {mitigation_change.change_id}: {e}")
            return False
    
    def _deploy_waf_rule(self, mitigation_change: MitigationChange) -> bool:
        """Deploy WAF rule"""
        logger.info(f"Deploying WAF rule: {mitigation_change.change_id}")
        # Simulate WAF rule deployment
        mitigation_change.status = "deployed"
        mitigation_change.updated_at = datetime.utcnow()
        self.db.commit()
        return True
    
    def _deploy_api_rule(self, mitigation_change: MitigationChange) -> bool:
        """Deploy API gateway rule"""
        logger.info(f"Deploying API rule: {mitigation_change.change_id}")
        # Simulate API rule deployment
        mitigation_change.status = "deployed"
        mitigation_change.updated_at = datetime.utcnow()
        self.db.commit()
        return True
    
    def _deploy_cloud_config(self, mitigation_change: MitigationChange) -> bool:
        """Deploy cloud configuration"""
        logger.info(f"Deploying cloud config: {mitigation_change.change_id}")
        # Simulate cloud config deployment
        mitigation_change.status = "deployed"
        mitigation_change.updated_at = datetime.utcnow()
        self.db.commit()
        return True
    
    def _deploy_monitoring(self, mitigation_change: MitigationChange) -> bool:
        """Deploy monitoring rule"""
        logger.info(f"Deploying monitoring: {mitigation_change.change_id}")
        # Simulate monitoring deployment
        mitigation_change.status = "deployed"
        mitigation_change.updated_at = datetime.utcnow()
        self.db.commit()
        return True
    
    def rollback_mitigation(self, mitigation_change: MitigationChange) -> bool:
        """Rollback a mitigation change"""
        try:
            logger.info(f"Rolling back mitigation: {mitigation_change.change_id}")
            # Simulate rollback
            mitigation_change.status = "rolled_back"
            mitigation_change.updated_at = datetime.utcnow()
            self.db.commit()
            return True
        
        except Exception as e:
            logger.error(f"Error rolling back mitigation {mitigation_change.change_id}: {e}")
            return False
    
    def verify_mitigation(self, mitigation_change: MitigationChange) -> bool:
        """Verify mitigation effectiveness"""
        try:
            # Simulate verification by running a quick test
            logger.info(f"Verifying mitigation: {mitigation_change.change_id}")
            
            # In a real implementation, this would run targeted tests
            # to verify the mitigation is working
            
            mitigation_change.status = "verified"
            mitigation_change.updated_at = datetime.utcnow()
            self.db.commit()
            return True
        
        except Exception as e:
            logger.error(f"Error verifying mitigation {mitigation_change.change_id}: {e}")
            return False


def generate_mitigation_for_finding(db: Session, finding_id: int) -> Optional[MitigationChange]:
    """Standalone function to generate mitigation for a finding"""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        return None
    
    asset = db.query(Asset).filter(Asset.id == finding.asset_id).first()
    if not asset:
        return None
    
    engine = MitigationEngine(db)
    mitigation = engine.generate_mitigation(finding, asset)
    
    if mitigation:
        db.add(mitigation)
        db.commit()
        db.refresh(mitigation)
    
    return mitigation
