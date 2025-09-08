from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import Dict, Any

from ..db import get_db
from ..schemas import RunRequest, RunStatus
from ..services.simulations import assert_consent_valid, record_run_start, record_run_completion
from .. import models
from ..services.web_scan import basic_http_checks


router = APIRouter(prefix="/api/simulations", tags=["simulations"])


@router.post("/run", response_model=RunStatus)
async def run_simulation(req: RunRequest, db: Session = Depends(get_db)):
    # consent check per asset and surface path
    scope_path = f"surface:{req.surface}"
    assert_consent_valid(db, req.asset_id, scope_path=scope_path, method="EXECUTE")

    run = record_run_start(db, req.asset_id)
    # Execute minimal web checks for web surface
    findings: list[dict[str, Any]] = []
    try:
        asset = db.query(models.Asset).filter(models.Asset.id == req.asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        if req.surface == "web" and asset.target_url:
            findings = await basic_http_checks(asset.target_url)
        # TODO: add API/LLM surfaces next
        outcome = "pass" if not findings else "fail"
        record_run_completion(db, run.id, outcome=outcome, findings=findings)
        return RunStatus(id=run.id, status="completed", findings=findings, evidence=[])
    except Exception:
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

