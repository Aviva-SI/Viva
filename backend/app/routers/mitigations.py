from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from datetime import datetime

from ..db import get_db
from ..models.kg import MitigationChange, Mitigation
from ..models import Finding
from ..services.mitigation_engine import MitigationEngine, generate_mitigation_for_finding

router = APIRouter(prefix="/api/mitigations", tags=["mitigations"])


@router.post("/generate/{finding_id}")
async def generate_mitigation(
    finding_id: int, 
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """Generate mitigation for a specific finding"""
    try:
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        
        # Generate mitigation in background
        background_tasks.add_task(run_mitigation_generation, db, finding_id)
        
        return {"message": "Mitigation generation started", "finding_id": finding_id}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate mitigation: {str(e)}")


@router.get("/changes")
def list_mitigation_changes(
    status: str = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """List mitigation changes"""
    try:
        query = db.query(MitigationChange)
        
        if status:
            query = query.filter(MitigationChange.status == status)
        
        changes = query.offset(offset).limit(limit).all()
        
        return {
            "changes": [
                {
                    "id": change.id,
                    "change_id": change.change_id,
                    "type": change.type,
                    "target": change.target,
                    "status": change.status,
                    "created_at": change.created_at,
                    "updated_at": change.updated_at,
                    "diff": change.diff,
                    "rollout": change.rollout,
                    "rollback_plan": change.rollback_plan
                }
                for change in changes
            ],
            "total": query.count()
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list mitigation changes: {str(e)}")


@router.post("/deploy/{change_id}")
async def deploy_mitigation(
    change_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """Deploy a mitigation change"""
    try:
        change = db.query(MitigationChange).filter(MitigationChange.change_id == change_id).first()
        if not change:
            raise HTTPException(status_code=404, detail="Mitigation change not found")
        
        if change.status != "pending":
            raise HTTPException(status_code=400, detail=f"Mitigation change is not pending (status: {change.status})")
        
        # Deploy in background
        background_tasks.add_task(run_mitigation_deployment, db, change_id)
        
        return {"message": "Mitigation deployment started", "change_id": change_id}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to deploy mitigation: {str(e)}")


@router.post("/rollback/{change_id}")
async def rollback_mitigation(
    change_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """Rollback a mitigation change"""
    try:
        change = db.query(MitigationChange).filter(MitigationChange.change_id == change_id).first()
        if not change:
            raise HTTPException(status_code=404, detail="Mitigation change not found")
        
        if change.status not in ["deployed", "verified"]:
            raise HTTPException(status_code=400, detail=f"Cannot rollback mitigation in status: {change.status}")
        
        # Rollback in background
        background_tasks.add_task(run_mitigation_rollback, db, change_id)
        
        return {"message": "Mitigation rollback started", "change_id": change_id}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to rollback mitigation: {str(e)}")


@router.post("/verify/{change_id}")
async def verify_mitigation(
    change_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """Verify mitigation effectiveness"""
    try:
        change = db.query(MitigationChange).filter(MitigationChange.change_id == change_id).first()
        if not change:
            raise HTTPException(status_code=404, detail="Mitigation change not found")
        
        if change.status != "deployed":
            raise HTTPException(status_code=400, detail=f"Cannot verify mitigation in status: {change.status}")
        
        # Verify in background
        background_tasks.add_task(run_mitigation_verification, db, change_id)
        
        return {"message": "Mitigation verification started", "change_id": change_id}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to verify mitigation: {str(e)}")


@router.get("/strategies")
def list_mitigation_strategies(
    category: str = None,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """List available mitigation strategies"""
    try:
        query = db.query(Mitigation)
        
        if category:
            query = query.filter(Mitigation.category == category)
        
        strategies = query.offset(offset).limit(limit).all()
        
        return {
            "strategies": [
                {
                    "id": strategy.id,
                    "mitigation_id": strategy.mitigation_id,
                    "name": strategy.name,
                    "description": strategy.description,
                    "category": strategy.category,
                    "implementation_type": strategy.implementation_type,
                    "effectiveness_score": strategy.effectiveness_score
                }
                for strategy in strategies
            ],
            "total": query.count()
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list mitigation strategies: {str(e)}")


async def run_mitigation_generation(db: Session, finding_id: int):
    """Background task for mitigation generation"""
    try:
        mitigation = generate_mitigation_for_finding(db, finding_id)
        if mitigation:
            print(f"Mitigation generated for finding {finding_id}: {mitigation.change_id}")
        else:
            print(f"Failed to generate mitigation for finding {finding_id}")
    except Exception as e:
        print(f"Mitigation generation failed for finding {finding_id}: {e}")


async def run_mitigation_deployment(db: Session, change_id: str):
    """Background task for mitigation deployment"""
    try:
        engine = MitigationEngine(db)
        change = db.query(MitigationChange).filter(MitigationChange.change_id == change_id).first()
        if change:
            success = engine.deploy_mitigation(change)
            if success:
                print(f"Mitigation deployed: {change_id}")
            else:
                print(f"Failed to deploy mitigation: {change_id}")
    except Exception as e:
        print(f"Mitigation deployment failed for {change_id}: {e}")


async def run_mitigation_rollback(db: Session, change_id: str):
    """Background task for mitigation rollback"""
    try:
        engine = MitigationEngine(db)
        change = db.query(MitigationChange).filter(MitigationChange.change_id == change_id).first()
        if change:
            success = engine.rollback_mitigation(change)
            if success:
                print(f"Mitigation rolled back: {change_id}")
            else:
                print(f"Failed to rollback mitigation: {change_id}")
    except Exception as e:
        print(f"Mitigation rollback failed for {change_id}: {e}")


async def run_mitigation_verification(db: Session, change_id: str):
    """Background task for mitigation verification"""
    try:
        engine = MitigationEngine(db)
        change = db.query(MitigationChange).filter(MitigationChange.change_id == change_id).first()
        if change:
            success = engine.verify_mitigation(change)
            if success:
                print(f"Mitigation verified: {change_id}")
            else:
                print(f"Failed to verify mitigation: {change_id}")
    except Exception as e:
        print(f"Mitigation verification failed for {change_id}: {e}")
