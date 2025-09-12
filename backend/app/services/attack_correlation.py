import json
import logging
from typing import Dict, List, Any, Optional, Tuple
from sqlalchemy.orm import Session
from datetime import datetime
from collections import defaultdict

from ..models.kg import AttackPath, Vuln, TTP, Mitigation
from ..models import Finding, Asset, ExecutionRun

logger = logging.getLogger(__name__)


class AttackCorrelationEngine:
    """Attack path correlation and risk scoring engine"""
    
    def __init__(self, db: Session):
        self.db = db
    
    def correlate_attack_paths(self, asset_id: int) -> List[AttackPath]:
        """Correlate findings into attack paths for an asset"""
        try:
            # Get all findings for the asset
            findings = self.db.query(Finding).filter(Finding.asset_id == asset_id).all()
            
            if not findings:
                return []
            
            # Group findings by vulnerability type and severity
            vuln_groups = self._group_findings_by_vulnerability(findings)
            
            # Build attack paths
            attack_paths = []
            for vuln_type, vuln_findings in vuln_groups.items():
                attack_path = self._build_attack_path(asset_id, vuln_type, vuln_findings)
                if attack_path:
                    attack_paths.append(attack_path)
            
            # Calculate risk scores and prioritize
            attack_paths = self._calculate_risk_scores(attack_paths)
            attack_paths.sort(key=lambda x: x.score, reverse=True)
            
            # Save attack paths to database
            for path in attack_paths:
                self._save_attack_path(path)
            
            return attack_paths
        
        except Exception as e:
            logger.error(f"Error correlating attack paths for asset {asset_id}: {e}")
            return []
    
    def _group_findings_by_vulnerability(self, findings: List[Finding]) -> Dict[str, List[Finding]]:
        """Group findings by vulnerability type"""
        groups = defaultdict(list)
        
        for finding in findings:
            if finding.vuln_ref:
                # Group by vulnerability reference
                groups[finding.vuln_ref].append(finding)
            else:
                # Group by severity for findings without vuln_ref
                groups[f"severity_{finding.severity}"].append(finding)
        
        return dict(groups)
    
    def _build_attack_path(self, asset_id: int, vuln_type: str, findings: List[Finding]) -> Optional[AttackPath]:
        """Build an attack path from grouped findings"""
        try:
            # Get vulnerability details from knowledge graph
            vuln_details = self._get_vulnerability_details(vuln_type)
            
            # Build attack path nodes
            nodes = []
            edges = []
            
            # Add asset as starting node
            asset = self.db.query(Asset).filter(Asset.id == asset_id).first()
            if asset:
                nodes.append({
                    "id": f"asset_{asset_id}",
                    "type": "asset",
                    "label": f"{asset.type.upper()} Asset",
                    "data": {
                        "asset_id": asset_id,
                        "type": asset.type,
                        "url": asset.target_url,
                        "env": asset.env
                    }
                })
            
            # Add vulnerability nodes
            for i, finding in enumerate(findings):
                node_id = f"vuln_{finding.id}"
                nodes.append({
                    "id": node_id,
                    "type": "vulnerability",
                    "label": f"{finding.severity.upper()} Vulnerability",
                    "data": {
                        "finding_id": finding.id,
                        "severity": finding.severity,
                        "description": finding.description,
                        "vuln_ref": finding.vuln_ref,
                        "risk_score": finding.risk_score
                    }
                })
                
                # Add edge from asset to vulnerability
                edges.append({
                    "id": f"edge_{asset_id}_{finding.id}",
                    "source": f"asset_{asset_id}",
                    "target": node_id,
                    "label": "exploits",
                    "data": {
                        "exploitability": self._calculate_exploitability(finding),
                        "impact": self._calculate_impact(finding)
                    }
                })
            
            # Add potential attack progression nodes
            progression_nodes = self._get_attack_progression(vuln_type, findings)
            nodes.extend(progression_nodes["nodes"])
            edges.extend(progression_nodes["edges"])
            
            # Generate unique path ID
            path_id = f"path_{asset_id}_{vuln_type}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            
            # Calculate initial risk score
            risk_score = self._calculate_path_risk_score(findings, vuln_details)
            
            # Get recommended mitigations
            recommended_mitigations = self._get_recommended_mitigations(vuln_type, findings)
            
            return AttackPath(
                path_id=path_id,
                asset_id=asset_id,
                nodes=nodes,
                edges=edges,
                score=risk_score,
                recommended_mitigations=recommended_mitigations
            )
        
        except Exception as e:
            logger.error(f"Error building attack path for {vuln_type}: {e}")
            return None
    
    def _get_vulnerability_details(self, vuln_type: str) -> Optional[Dict[str, Any]]:
        """Get vulnerability details from knowledge graph"""
        try:
            if vuln_type.startswith("OWASP_"):
                vuln = self.db.query(Vuln).filter(Vuln.cve_id.contains(vuln_type)).first()
                if vuln:
                    return {
                        "cve_id": vuln.cve_id,
                        "cwe_id": vuln.cwe_id,
                        "title": vuln.title,
                        "description": vuln.description,
                        "cvss_score": vuln.cvss_score,
                        "severity": vuln.severity,
                        "attck_techniques": vuln.attck_techniques,
                        "atlas_ids": vuln.atlas_ids,
                        "owasp_categories": vuln.owasp_categories
                    }
            
            return None
        
        except Exception as e:
            logger.error(f"Error getting vulnerability details for {vuln_type}: {e}")
            return None
    
    def _calculate_exploitability(self, finding: Finding) -> float:
        """Calculate exploitability score for a finding"""
        # Base exploitability on severity and risk score
        severity_scores = {
            "critical": 0.9,
            "high": 0.7,
            "medium": 0.5,
            "low": 0.3,
            "info": 0.1
        }
        
        base_score = severity_scores.get(finding.severity, 0.5)
        
        # Adjust based on risk score if available
        if finding.risk_score:
            risk_factor = min(finding.risk_score / 10.0, 1.0)
            return (base_score + risk_factor) / 2.0
        
        return base_score
    
    def _calculate_impact(self, finding: Finding) -> float:
        """Calculate impact score for a finding"""
        # Base impact on severity
        severity_scores = {
            "critical": 0.9,
            "high": 0.7,
            "medium": 0.5,
            "low": 0.3,
            "info": 0.1
        }
        
        return severity_scores.get(finding.severity, 0.5)
    
    def _get_attack_progression(self, vuln_type: str, findings: List[Finding]) -> Dict[str, List[Dict[str, Any]]]:
        """Get potential attack progression scenarios"""
        nodes = []
        edges = []
        
        # Define attack progression based on vulnerability type
        if vuln_type.startswith("OWASP_A01"):  # Broken Access Control
            nodes.extend([
                {
                    "id": "lateral_movement",
                    "type": "attack_step",
                    "label": "Lateral Movement",
                    "data": {
                        "description": "Move to other systems or accounts",
                        "probability": 0.6
                    }
                },
                {
                    "id": "privilege_escalation",
                    "type": "attack_step",
                    "label": "Privilege Escalation",
                    "data": {
                        "description": "Gain higher privileges",
                        "probability": 0.4
                    }
                }
            ])
            
            # Add edges from vulnerabilities to attack steps
            for finding in findings:
                if finding.severity in ["high", "critical"]:
                    edges.extend([
                        {
                            "id": f"edge_{finding.id}_lateral",
                            "source": f"vuln_{finding.id}",
                            "target": "lateral_movement",
                            "label": "enables",
                            "data": {"probability": 0.6}
                        },
                        {
                            "id": f"edge_{finding.id}_priv",
                            "source": f"vuln_{finding.id}",
                            "target": "privilege_escalation",
                            "label": "enables",
                            "data": {"probability": 0.4}
                        }
                    ])
        
        elif vuln_type.startswith("OWASP_A03"):  # Injection
            nodes.extend([
                {
                    "id": "data_extraction",
                    "type": "attack_step",
                    "label": "Data Extraction",
                    "data": {
                        "description": "Extract sensitive data from database",
                        "probability": 0.8
                    }
                },
                {
                    "id": "system_compromise",
                    "type": "attack_step",
                    "label": "System Compromise",
                    "data": {
                        "description": "Compromise the underlying system",
                        "probability": 0.3
                    }
                }
            ])
            
            for finding in findings:
                if finding.severity in ["high", "critical"]:
                    edges.extend([
                        {
                            "id": f"edge_{finding.id}_data",
                            "source": f"vuln_{finding.id}",
                            "target": "data_extraction",
                            "label": "enables",
                            "data": {"probability": 0.8}
                        },
                        {
                            "id": f"edge_{finding.id}_system",
                            "source": f"vuln_{finding.id}",
                            "target": "system_compromise",
                            "label": "enables",
                            "data": {"probability": 0.3}
                        }
                    ])
        
        return {"nodes": nodes, "edges": edges}
    
    def _calculate_path_risk_score(self, findings: List[Finding], vuln_details: Optional[Dict[str, Any]]) -> float:
        """Calculate overall risk score for an attack path"""
        if not findings:
            return 0.0
        
        # Base score from findings
        severity_scores = {
            "critical": 9.0,
            "high": 7.0,
            "medium": 5.0,
            "low": 3.0,
            "info": 1.0
        }
        
        # Calculate weighted average of finding severities
        total_score = 0.0
        total_weight = 0.0
        
        for finding in findings:
            base_score = severity_scores.get(finding.severity, 5.0)
            weight = 1.0
            
            # Adjust weight based on risk score if available
            if finding.risk_score:
                weight = finding.risk_score / 10.0
            
            total_score += base_score * weight
            total_weight += weight
        
        if total_weight == 0:
            return 0.0
        
        base_risk = total_score / total_weight
        
        # Adjust based on vulnerability details
        if vuln_details and vuln_details.get("cvss_score"):
            cvss_score = vuln_details["cvss_score"]
            base_risk = (base_risk + cvss_score) / 2.0
        
        # Factor in number of findings (more findings = higher risk)
        finding_count_factor = min(len(findings) / 5.0, 1.0)  # Cap at 1.0
        base_risk = base_risk * (1.0 + finding_count_factor * 0.2)
        
        return min(base_risk, 10.0)  # Cap at 10.0
    
    def _get_recommended_mitigations(self, vuln_type: str, findings: List[Finding]) -> List[Dict[str, Any]]:
        """Get recommended mitigations for the attack path"""
        mitigations = []
        
        try:
            # Get mitigations from knowledge graph
            if vuln_type.startswith("OWASP_"):
                kg_mitigations = self.db.query(Mitigation).filter(
                    Mitigation.mitigation_id.contains(vuln_type)
                ).all()
                
                for mitigation in kg_mitigations:
                    mitigations.append({
                        "mitigation_id": mitigation.mitigation_id,
                        "name": mitigation.name,
                        "description": mitigation.description,
                        "category": mitigation.category,
                        "implementation_type": mitigation.implementation_type,
                        "effectiveness_score": mitigation.effectiveness_score,
                        "priority": "high" if mitigation.effectiveness_score and mitigation.effectiveness_score > 0.7 else "medium"
                    })
            
            # Add generic mitigations if no specific ones found
            if not mitigations:
                mitigations.extend([
                    {
                        "mitigation_id": "generic_monitoring",
                        "name": "Enhanced Monitoring",
                        "description": "Implement comprehensive monitoring and alerting",
                        "category": "Detective",
                        "implementation_type": "Monitoring",
                        "effectiveness_score": 0.6,
                        "priority": "medium"
                    },
                    {
                        "mitigation_id": "generic_patching",
                        "name": "Security Patching",
                        "description": "Apply security patches and updates",
                        "category": "Preventive",
                        "implementation_type": "System",
                        "effectiveness_score": 0.8,
                        "priority": "high"
                    }
                ])
        
        except Exception as e:
            logger.error(f"Error getting recommended mitigations: {e}")
        
        return mitigations
    
    def _calculate_risk_scores(self, attack_paths: List[AttackPath]) -> List[AttackPath]:
        """Calculate and update risk scores for attack paths"""
        for path in attack_paths:
            # Risk score is already calculated in _build_attack_path
            # This method can be extended for additional risk calculations
            pass
        
        return attack_paths
    
    def _save_attack_path(self, attack_path: AttackPath):
        """Save attack path to database"""
        try:
            # Check if path already exists
            existing = self.db.query(AttackPath).filter(AttackPath.path_id == attack_path.path_id).first()
            if existing:
                # Update existing path
                existing.nodes = attack_path.nodes
                existing.edges = attack_path.edges
                existing.score = attack_path.score
                existing.recommended_mitigations = attack_path.recommended_mitigations
                existing.updated_at = datetime.utcnow()
            else:
                # Add new path
                self.db.add(attack_path)
            
            self.db.commit()
        
        except Exception as e:
            logger.error(f"Error saving attack path {attack_path.path_id}: {e}")
            self.db.rollback()
    
    def get_attack_paths_for_asset(self, asset_id: int) -> List[AttackPath]:
        """Get all attack paths for an asset"""
        try:
            return self.db.query(AttackPath).filter(AttackPath.asset_id == asset_id).all()
        except Exception as e:
            logger.error(f"Error getting attack paths for asset {asset_id}: {e}")
            return []
    
    def get_attack_path_summary(self, asset_id: int) -> Dict[str, Any]:
        """Get attack path summary for an asset"""
        try:
            paths = self.get_attack_paths_for_asset(asset_id)
            
            if not paths:
                return {
                    "total_paths": 0,
                    "high_risk_paths": 0,
                    "medium_risk_paths": 0,
                    "low_risk_paths": 0,
                    "average_risk_score": 0.0,
                    "total_vulnerabilities": 0,
                    "recommended_mitigations": []
                }
            
            # Calculate summary statistics
            high_risk = len([p for p in paths if p.score >= 7.0])
            medium_risk = len([p for p in paths if 4.0 <= p.score < 7.0])
            low_risk = len([p for p in paths if p.score < 4.0])
            
            average_risk = sum(p.score for p in paths) / len(paths)
            
            # Count total vulnerabilities
            total_vulns = sum(len(p.nodes) for p in paths)
            
            # Get unique recommended mitigations
            all_mitigations = []
            for path in paths:
                if path.recommended_mitigations:
                    all_mitigations.extend(path.recommended_mitigations)
            
            # Remove duplicates
            unique_mitigations = []
            seen_ids = set()
            for mitigation in all_mitigations:
                if mitigation["mitigation_id"] not in seen_ids:
                    unique_mitigations.append(mitigation)
                    seen_ids.add(mitigation["mitigation_id"])
            
            return {
                "total_paths": len(paths),
                "high_risk_paths": high_risk,
                "medium_risk_paths": medium_risk,
                "low_risk_paths": low_risk,
                "average_risk_score": round(average_risk, 2),
                "total_vulnerabilities": total_vulns,
                "recommended_mitigations": unique_mitigations[:10]  # Top 10
            }
        
        except Exception as e:
            logger.error(f"Error getting attack path summary for asset {asset_id}: {e}")
            return {}


def correlate_attack_paths_for_asset(db: Session, asset_id: int) -> List[AttackPath]:
    """Standalone function to correlate attack paths for an asset"""
    engine = AttackCorrelationEngine(db)
    return engine.correlate_attack_paths(asset_id)
