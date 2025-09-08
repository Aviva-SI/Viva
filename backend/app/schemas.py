from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime


class AssetCreate(BaseModel):
    type: str
    env: str
    target_url: Optional[str] = None
    labels: Optional[List[str]] = None
    auth: Optional[Dict[str, Any]] = None
    openapi_url: Optional[str] = None


class AssetOut(BaseModel):
    id: int
    type: str
    env: str
    target_url: Optional[str] = None
    labels: Optional[List[str]] = None
    auth: Optional[Dict[str, Any]] = None
    openapi_url: Optional[str] = None
    oas_hash: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class ConsentCreate(BaseModel):
    asset_id: int
    scope: Dict[str, Any]
    requester: str
    approver: str
    valid_from: datetime
    valid_to: datetime
    legal_ref: Optional[str] = None
    evidence_ref: Optional[str] = None


class ConsentOut(BaseModel):
    id: int
    asset_id: int
    scope: Dict[str, Any]
    requester: str
    approver: str
    valid_from: datetime
    valid_to: datetime
    legal_ref: Optional[str] = None
    evidence_ref: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True


class RunRequest(BaseModel):
    asset_id: int
    surface: str
    templates: Optional[List[str]] = None
    intensity: Optional[str] = Field(default="baseline")


class RunStatus(BaseModel):
    id: int
    status: str
    findings: List[Dict[str, Any]] = []
    evidence: List[str] = []

