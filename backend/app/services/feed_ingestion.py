import asyncio
import httpx
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_

from ..models.kg import Vuln, TTP, Mitigation, FeedSource, AttackPath
from ..db import get_db

logger = logging.getLogger(__name__)


class ThreatFeedIngestion:
    """Ingest and normalize threat intelligence feeds"""
    
    def __init__(self, db: Session):
        self.db = db
        self.client = httpx.AsyncClient(timeout=30.0)
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.client.aclose()
    
    async def ingest_cve_feed(self, start_date: Optional[datetime] = None) -> int:
        """Ingest CVE data from NVD API"""
        if not start_date:
            start_date = datetime.utcnow() - timedelta(days=7)
        
        start_date_str = start_date.strftime("%Y-%m-%dT%H:%M:%S.000")
        
        try:
            # NVD API v2 endpoint
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0"
            params = {
                "pubStartDate": start_date_str,
                "resultsPerPage": 2000
            }
            
            response = await self.client.get(url, params=params)
            response.raise_for_status()
            data = response.json()
            
            ingested_count = 0
            for cve_item in data.get("vulnerabilities", []):
                cve_data = cve_item.get("cve", {})
                cve_id = cve_data.get("id")
                
                if not cve_id:
                    continue
                
                # Check if already exists
                existing = self.db.query(Vuln).filter(Vuln.cve_id == cve_id).first()
                if existing:
                    continue
                
                # Extract CVE details
                descriptions = cve_data.get("descriptions", [])
                description = ""
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        description = desc.get("value", "")
                        break
                
                # Extract CVSS scores
                cvss_score = None
                cvss_vector = None
                severity = "info"
                
                metrics = cve_data.get("metrics", {})
                if "cvssMetricV31" in metrics:
                    cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    severity = self._cvss_to_severity(cvss_score)
                elif "cvssMetricV30" in metrics:
                    cvss_data = metrics["cvssMetricV30"][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    severity = self._cvss_to_severity(cvss_score)
                elif "cvssMetricV2" in metrics:
                    cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    severity = self._cvss_to_severity(cvss_score)
                
                # Extract references
                references = []
                for ref in cve_data.get("references", []):
                    references.append({
                        "url": ref.get("url"),
                        "source": ref.get("source"),
                        "tags": ref.get("tags", [])
                    })
                
                # Extract CWE
                cwe_id = None
                weaknesses = cve_data.get("weaknesses", [])
                if weaknesses:
                    cwe_data = weaknesses[0].get("description", [])
                    if cwe_data:
                        cwe_id = cwe_data[0].get("value")
                
                # Create vulnerability record
                vuln = Vuln(
                    cve_id=cve_id,
                    cwe_id=cwe_id,
                    title=cve_data.get("id", ""),
                    description=description,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vector,
                    severity=severity,
                    published_date=self._parse_date(cve_data.get("published")),
                    modified_date=self._parse_date(cve_data.get("lastModified")),
                    references=references
                )
                
                self.db.add(vuln)
                ingested_count += 1
            
            self.db.commit()
            logger.info(f"Ingested {ingested_count} CVEs from NVD")
            return ingested_count
            
        except Exception as e:
            logger.error(f"Error ingesting CVE feed: {e}")
            self.db.rollback()
            return 0
    
    async def ingest_cisa_kev(self) -> int:
        """Ingest CISA Known Exploited Vulnerabilities"""
        try:
            url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            response = await self.client.get(url)
            response.raise_for_status()
            data = response.json()
            
            ingested_count = 0
            for kev_item in data.get("vulnerabilities", []):
                cve_id = kev_item.get("cveID")
                if not cve_id:
                    continue
                
                # Find existing CVE or create new one
                vuln = self.db.query(Vuln).filter(Vuln.cve_id == cve_id).first()
                if not vuln:
                    vuln = Vuln(
                        cve_id=cve_id,
                        title=cve_id,
                        description=kev_item.get("shortDescription", ""),
                        severity="high",  # KEV items are high priority
                        published_date=self._parse_date(kev_item.get("dateAdded")),
                        references=[{"url": kev_item.get("notes", ""), "source": "CISA"}]
                    )
                    self.db.add(vuln)
                else:
                    # Update existing with KEV flag
                    if not vuln.references:
                        vuln.references = []
                    vuln.references.append({"url": kev_item.get("notes", ""), "source": "CISA"})
                    vuln.severity = "high"  # Prioritize KEV items
                
                ingested_count += 1
            
            self.db.commit()
            logger.info(f"Ingested {ingested_count} CISA KEV items")
            return ingested_count
            
        except Exception as e:
            logger.error(f"Error ingesting CISA KEV: {e}")
            self.db.rollback()
            return 0
    
    async def ingest_mitre_attack(self) -> int:
        """Ingest MITRE ATT&CK techniques"""
        try:
            url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
            response = await self.client.get(url)
            response.raise_for_status()
            data = response.json()
            
            ingested_count = 0
            for obj in data.get("objects", []):
                if obj.get("type") != "attack-pattern":
                    continue
                
                technique_id = obj.get("external_references", [{}])[0].get("external_id")
                if not technique_id or not technique_id.startswith("T"):
                    continue
                
                # Check if already exists
                existing = self.db.query(TTP).filter(TTP.technique_id == technique_id).first()
                if existing:
                    continue
                
                # Extract technique details
                name = obj.get("name", "")
                description = obj.get("description", "")
                
                # Extract tactics
                tactics = []
                for kill_chain in obj.get("kill_chain_phases", []):
                    tactics.append(kill_chain.get("phase_name", ""))
                
                # Extract platforms
                platforms = obj.get("x_mitre_platforms", [])
                
                # Extract data sources
                data_sources = obj.get("x_mitre_data_sources", [])
                
                # Extract mitigations
                mitigations = []
                for mitigation_ref in obj.get("x_mitre_mitigations", []):
                    mitigations.append(mitigation_ref.get("mitigation", ""))
                
                # Extract references
                references = []
                for ref in obj.get("external_references", []):
                    references.append({
                        "url": ref.get("url"),
                        "source": ref.get("source_name"),
                        "external_id": ref.get("external_id")
                    })
                
                ttp = TTP(
                    technique_id=technique_id,
                    name=name,
                    description=description,
                    tactic=", ".join(tactics),
                    platform=platforms,
                    data_sources=data_sources,
                    mitigations=mitigations,
                    references=references
                )
                
                self.db.add(ttp)
                ingested_count += 1
            
            self.db.commit()
            logger.info(f"Ingested {ingested_count} MITRE ATT&CK techniques")
            return ingested_count
            
        except Exception as e:
            logger.error(f"Error ingesting MITRE ATT&CK: {e}")
            self.db.rollback()
            return 0
    
    async def ingest_owasp_top10(self) -> int:
        """Ingest OWASP Top 10 and ASVS data"""
        try:
            # OWASP Top 10 2021 data
            owasp_data = {
                "A01": {"name": "Broken Access Control", "description": "Access control enforces policy such that users cannot act outside of their intended permissions."},
                "A02": {"name": "Cryptographic Failures", "description": "Failures related to cryptography which often lead to sensitive data exposure or system compromise."},
                "A03": {"name": "Injection", "description": "Injection flaws allow attackers to relay malicious code through an application to another system."},
                "A04": {"name": "Insecure Design", "description": "Insecure design is a broad category representing different weaknesses, expressed as 'missing or ineffective control design'."},
                "A05": {"name": "Security Misconfiguration", "description": "Security misconfiguration is the most commonly seen issue and is often the result of insecure default configurations."},
                "A06": {"name": "Vulnerable and Outdated Components", "description": "Components with known vulnerabilities may undermine application defenses and enable various attacks."},
                "A07": {"name": "Identification and Authentication Failures", "description": "Confirmation of the user's identity, authentication, and session management is critical to protect against authentication-related attacks."},
                "A08": {"name": "Software and Data Integrity Failures", "description": "Software and data integrity failures relate to code and infrastructure that does not protect against integrity violations."},
                "A09": {"name": "Security Logging and Monitoring Failures", "description": "Insufficient logging and monitoring coupled with ineffective or missing integration with incident response."},
                "A10": {"name": "Server-Side Request Forgery", "description": "SSRF flaws occur whenever a web application is fetching a remote resource without validating the user-supplied URL."}
            }
            
            ingested_count = 0
            for category_id, category_data in owasp_data.items():
                # Create mitigation for each OWASP category
                mitigation = Mitigation(
                    mitigation_id=f"OWASP_{category_id}",
                    name=f"OWASP {category_id}: {category_data['name']}",
                    description=category_data['description'],
                    category="Preventive",
                    implementation_type="General",
                    effectiveness_score=0.8
                )
                
                self.db.add(mitigation)
                ingested_count += 1
            
            self.db.commit()
            logger.info(f"Ingested {ingested_count} OWASP Top 10 categories")
            return ingested_count
            
        except Exception as e:
            logger.error(f"Error ingesting OWASP Top 10: {e}")
            self.db.rollback()
            return 0
    
    async def run_full_ingestion(self) -> Dict[str, int]:
        """Run complete threat feed ingestion"""
        results = {}
        
        logger.info("Starting full threat feed ingestion")
        
        # Ingest all feeds
        results["cve"] = await self.ingest_cve_feed()
        results["cisa_kev"] = await self.ingest_cisa_kev()
        results["mitre_attack"] = await self.ingest_mitre_attack()
        results["owasp_top10"] = await self.ingest_owasp_top10()
        
        # Update feed source tracking
        await self._update_feed_sources(results)
        
        logger.info(f"Threat feed ingestion completed: {results}")
        return results
    
    async def _update_feed_sources(self, results: Dict[str, int]):
        """Update feed source tracking"""
        for source_name, count in results.items():
            feed_source = self.db.query(FeedSource).filter(FeedSource.source_name == source_name).first()
            if not feed_source:
                feed_source = FeedSource(
                    source_name=source_name,
                    source_url=self._get_source_url(source_name),
                    source_type="vulnerability" if source_name in ["cve", "cisa_kev"] else "technique",
                    ingestion_frequency="daily"
                )
                self.db.add(feed_source)
            
            feed_source.last_ingested = datetime.utcnow()
            feed_source.updated_at = datetime.utcnow()
        
        self.db.commit()
    
    def _get_source_url(self, source_name: str) -> str:
        """Get source URL for tracking"""
        urls = {
            "cve": "https://services.nvd.nist.gov/rest/json/cves/2.0",
            "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "mitre_attack": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
            "owasp_top10": "https://owasp.org/www-project-top-ten/"
        }
        return urls.get(source_name, "")
    
    def _cvss_to_severity(self, score: Optional[float]) -> str:
        """Convert CVSS score to severity level"""
        if score is None:
            return "info"
        elif score >= 9.0:
            return "critical"
        elif score >= 7.0:
            return "high"
        elif score >= 4.0:
            return "medium"
        elif score >= 0.1:
            return "low"
        else:
            return "info"
    
    def _parse_date(self, date_str: Optional[str]) -> Optional[datetime]:
        """Parse ISO date string"""
        if not date_str:
            return None
        try:
            return datetime.fromisoformat(date_str.replace('Z', '+00:00'))
        except:
            return None


async def run_threat_feed_ingestion():
    """Standalone function to run threat feed ingestion"""
    db = next(get_db())
    async with ThreatFeedIngestion(db) as ingestion:
        return await ingestion.run_full_ingestion()
