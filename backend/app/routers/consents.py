from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List
from datetime import datetime

from ..db import get_db
from .. import models
from ..schemas import ConsentCreate, ConsentOut


router = APIRouter(prefix="/api/consents", tags=["consents"])


@router.post("", response_model=ConsentOut)
def create_consent(payload: ConsentCreate, db: Session = Depends(get_db)):
    # Validate asset exists
    asset = db.query(models.Asset).filter(models.Asset.id == payload.asset_id).first()
    if not asset:
        raise HTTPException(status_code=400, detail="Asset not found")

    if payload.valid_from >= payload.valid_to:
        raise HTTPException(status_code=400, detail="valid_from must be before valid_to")

    consent = models.Consent(
        asset_id=payload.asset_id,
        scope=payload.scope,
        requester=payload.requester,
        approver=payload.approver,
        valid_from=payload.valid_from,
        valid_to=payload.valid_to,
        legal_ref=payload.legal_ref,
        evidence_ref=payload.evidence_ref,
    )
    db.add(consent)
    db.commit()
    db.refresh(consent)
    return consent


@router.get("", response_model=List[ConsentOut])
def list_consents(db: Session = Depends(get_db)):
    return db.query(models.Consent).order_by(models.Consent.id.desc()).all()

