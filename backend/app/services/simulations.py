from datetime import datetime
from sqlalchemy.orm import Session
from typing import Dict, Any, List
from fastapi import HTTPException

from .. import models


def assert_consent_valid(db: Session, asset_id: int, scope_path: str, method: str) -> models.Consent:
    now = datetime.utcnow()
    consents = (
        db.query(models.Consent)
        .filter(models.Consent.asset_id == asset_id)
        .all()
    )
    for consent in consents:
        if not (consent.valid_from <= now <= consent.valid_to):
            continue
        paths = consent.scope.get("paths", []) if consent.scope else []
        methods = consent.scope.get("methods", []) if consent.scope else []
        if (not paths or scope_path in paths) and (not methods or method.upper() in [m.upper() for m in methods]):
            return consent
    raise HTTPException(status_code=403, detail="No valid consent for this action")


def record_run_start(db: Session, asset_id: int) -> models.ExecutionRun:
    run = models.ExecutionRun(asset_id=asset_id, start_ts=datetime.utcnow(), outcome="error")
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def record_run_completion(db: Session, run_id: int, outcome: str, findings: List[Dict[str, Any]] | None = None):
    run = db.query(models.ExecutionRun).filter(models.ExecutionRun.id == run_id).first()
    if not run:
        return
    run.end_ts = datetime.utcnow()
    run.outcome = outcome
    db.add(run)
    db.commit()

    if findings:
        for f in findings:
            finding = models.Finding(
                run_id=run.id,
                asset_id=run.asset_id,
                vuln_ref=f.get("vuln_ref"),
                description=f.get("description", ""),
                severity=f.get("severity", "info"),
                evidence_ref=f.get("evidence_ref"),
                risk_score=f.get("risk_score"),
            )
            db.add(finding)
        db.commit()

