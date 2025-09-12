from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any

from ..db import get_db
from ..schemas import RunRequest, RunStatus
from ..services.simulations import assert_consent_valid, record_run_start, record_run_completion
from .. import models
from ..models.kg import TestTemplate
from ..services.web_scan import basic_http_checks
from ..services.dast_executor import execute_web_dast
from ..services.api_executor import execute_api_dast
from ..services.llm_executor import execute_llm_tests


router = APIRouter(prefix="/api/simulations", tags=["simulations"])


@router.post("/run", response_model=RunStatus)
async def run_simulation(req: RunRequest, db: Session = Depends(get_db)):
    # consent check per asset and surface path
    scope_path = f"surface:{req.surface}"
    assert_consent_valid(db, req.asset_id, scope_path=scope_path, method="EXECUTE")

    run = record_run_start(db, req.asset_id)
    findings: list[dict[str, Any]] = []
    
    try:
        asset = db.query(models.Asset).filter(models.Asset.id == req.asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        
        # Get relevant test templates for the surface
        templates = db.query(TestTemplate).filter(TestTemplate.surface == req.surface).all()
        
        if req.surface == "web":
            if templates:
                findings = await execute_web_dast(asset, templates)
            else:
                # Fallback to basic checks if no templates
                findings = await basic_http_checks(asset.target_url)
        
        elif req.surface == "api":
            if templates:
                findings = await execute_api_dast(asset, templates)
            else:
                # Basic API check
                findings = await basic_http_checks(asset.target_url)
        
        elif req.surface == "llm":
            if templates:
                findings = await execute_llm_tests(asset, templates)
            else:
                findings.append({
                    "severity": "info",
                    "description": "No LLM test templates available",
                    "vuln_ref": None
                })
        
        else:
            findings.append({
                "severity": "error",
                "description": f"Unsupported surface type: {req.surface}",
                "vuln_ref": None
            })
        
        outcome = "pass" if not findings else "fail"
        record_run_completion(db, run.id, outcome=outcome, findings=findings)
        return RunStatus(id=run.id, status="completed", findings=findings, evidence=[])
    
    except Exception as e:
        record_run_completion(db, run.id, outcome="error", findings=findings)
        return RunStatus(id=run.id, status="error", findings=findings, evidence=[])


@router.get("/{run_id}", response_model=RunStatus)
def get_run(run_id: int, db: Session = Depends(get_db)):
    from .. import models

    run = db.query(models.ExecutionRun).filter(models.ExecutionRun.id == run_id).first()
    if not run:
        return RunStatus(id=run_id, status="not_found", findings=[], evidence=[])
    findings = [
        {
            "id": f.id,
            "severity": f.severity,
            "description": f.description,
            "vuln_ref": f.vuln_ref,
            "evidence_ref": f.evidence_ref,
            "risk_score": f.risk_score,
        }
        for f in db.query(models.Finding).filter(models.Finding.run_id == run.id).all()
    ]
    status = "completed" if run.end_ts else "running"
    return RunStatus(id=run.id, status=status, findings=findings, evidence=run.evidence_refs or [])

