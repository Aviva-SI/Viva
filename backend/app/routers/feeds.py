from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from datetime import datetime

from ..db import get_db
from ..models.kg import Vuln, TTP, Mitigation, TestTemplate, FeedSource
from ..services.feed_ingestion import ThreatFeedIngestion
from ..services.test_generator import TestTemplateGenerator

router = APIRouter(prefix="/api/feeds", tags=["feeds"])


@router.post("/ingest")
async def ingest_threat_feeds(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Trigger threat feed ingestion"""
    try:
        # Run ingestion in background
        background_tasks.add_task(run_feed_ingestion, db)
        return {"message": "Threat feed ingestion started", "status": "running"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to start ingestion: {str(e)}")


@router.get("/ingest/status")
def get_ingestion_status(db: Session = Depends(get_db)):
    """Get threat feed ingestion status"""
    try:
        sources = db.query(FeedSource).all()
        status = {
            "sources": [
                {
                    "name": source.source_name,
                    "last_ingested": source.last_ingested,
                    "is_active": source.is_active,
                    "ingestion_frequency": source.ingestion_frequency
                }
                for source in sources
            ],
            "total_vulns": db.query(Vuln).count(),
            "total_ttps": db.query(TTP).count(),
            "total_mitigations": db.query(Mitigation).count(),
            "total_templates": db.query(TestTemplate).count()
        }
        return status
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get status: {str(e)}")


@router.get("/vulns")
def list_vulnerabilities(
    limit: int = 100,
    offset: int = 0,
    severity: str = None,
    db: Session = Depends(get_db)
):
    """List vulnerabilities from knowledge graph"""
    try:
        query = db.query(Vuln)
        
        if severity:
            query = query.filter(Vuln.severity == severity)
        
        vulns = query.offset(offset).limit(limit).all()
        
        return {
            "vulns": [
                {
                    "id": vuln.id,
                    "cve_id": vuln.cve_id,
                    "cwe_id": vuln.cwe_id,
                    "title": vuln.title,
                    "description": vuln.description,
                    "severity": vuln.severity,
                    "cvss_score": vuln.cvss_score,
                    "published_date": vuln.published_date,
                    "references": vuln.references
                }
                for vuln in vulns
            ],
            "total": query.count()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list vulnerabilities: {str(e)}")


@router.get("/ttps")
def list_ttps(
    limit: int = 100,
    offset: int = 0,
    tactic: str = None,
    db: Session = Depends(get_db)
):
    """List MITRE ATT&CK techniques"""
    try:
        query = db.query(TTP)
        
        if tactic:
            query = query.filter(TTP.tactic.contains(tactic))
        
        ttps = query.offset(offset).limit(limit).all()
        
        return {
            "ttps": [
                {
                    "id": ttp.id,
                    "technique_id": ttp.technique_id,
                    "name": ttp.name,
                    "description": ttp.description,
                    "tactic": ttp.tactic,
                    "platform": ttp.platform,
                    "mitigations": ttp.mitigations
                }
                for ttp in ttps
            ],
            "total": query.count()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list TTPs: {str(e)}")


@router.get("/templates")
def list_test_templates(
    surface: str = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """List test templates"""
    try:
        query = db.query(TestTemplate)
        
        if surface:
            query = query.filter(TestTemplate.surface == surface)
        
        templates = query.offset(offset).limit(limit).all()
        
        return {
            "templates": [
                {
                    "id": template.id,
                    "template_id": template.template_id,
                    "surface": template.surface,
                    "name": template.name,
                    "description": template.description,
                    "mappings": template.mappings
                }
                for template in templates
            ],
            "total": query.count()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list templates: {str(e)}")


@router.post("/templates/generate")
async def generate_test_templates(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Generate test templates from knowledge graph"""
    try:
        # Run template generation in background
        background_tasks.add_task(run_template_generation, db)
        return {"message": "Test template generation started", "status": "running"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to start template generation: {str(e)}")


async def run_feed_ingestion(db: Session):
    """Background task for threat feed ingestion"""
    try:
        async with ThreatFeedIngestion(db) as ingestion:
            results = await ingestion.run_full_ingestion()
            print(f"Feed ingestion completed: {results}")
    except Exception as e:
        print(f"Feed ingestion failed: {e}")


def run_template_generation(db: Session):
    """Background task for test template generation"""
    try:
        from ..services.test_generator import generate_test_templates
        results = generate_test_templates(db)
        print(f"Template generation completed: {results}")
    except Exception as e:
        print(f"Template generation failed: {e}")
