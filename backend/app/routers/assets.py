from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List

from ..db import get_db, Base, engine
from .. import models
from ..schemas import AssetCreate, AssetOut


router = APIRouter(prefix="/api/assets", tags=["assets"])


@router.post("", response_model=AssetOut)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db)):
    asset = models.Asset(
        type=payload.type,
        env=payload.env,
        target_url=payload.target_url,
        labels=payload.labels,
        auth=payload.auth,
        openapi_url=payload.openapi_url,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@router.get("", response_model=List[AssetOut])
def list_assets(db: Session = Depends(get_db)):
    return db.query(models.Asset).order_by(models.Asset.id.desc()).all()

