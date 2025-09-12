from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from datetime import datetime

from ..db import get_db
from ..models.kg import AttackPath
from ..models import Asset
from ..services.attack_correlation import AttackCorrelationEngine, correlate_attack_paths_for_asset

router = APIRouter(prefix="/api/attack-paths", tags=["attack-paths"])


@router.post("/correlate/{asset_id}")
async def correlate_attack_paths(
    asset_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """Correlate attack paths for a specific asset"""
    try:
        # Verify asset exists
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        
        # Run correlation in background
        background_tasks.add_task(run_attack_correlation, db, asset_id)
        
        return {"message": "Attack path correlation started", "asset_id": asset_id}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to start attack correlation: {str(e)}")


@router.get("/asset/{asset_id}")
def get_attack_paths_for_asset(asset_id: int, db: Session = Depends(get_db)):
    """Get attack paths for a specific asset"""
    try:
        engine = AttackCorrelationEngine(db)
        paths = engine.get_attack_paths_for_asset(asset_id)
        
        return {
            "asset_id": asset_id,
            "attack_paths": [
                {
                    "id": path.id,
                    "path_id": path.path_id,
                    "nodes": path.nodes,
                    "edges": path.edges,
                    "score": path.score,
                    "recommended_mitigations": path.recommended_mitigations,
                    "created_at": path.created_at,
                    "updated_at": path.updated_at
                }
                for path in paths
            ],
            "total": len(paths)
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get attack paths: {str(e)}")


@router.get("/asset/{asset_id}/summary")
def get_attack_path_summary(asset_id: int, db: Session = Depends(get_db)):
    """Get attack path summary for an asset"""
    try:
        engine = AttackCorrelationEngine(db)
        summary = engine.get_attack_path_summary(asset_id)
        
        return {
            "asset_id": asset_id,
            "summary": summary
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get attack path summary: {str(e)}")


@router.get("/{path_id}")
def get_attack_path(path_id: str, db: Session = Depends(get_db)):
    """Get a specific attack path by ID"""
    try:
        path = db.query(AttackPath).filter(AttackPath.path_id == path_id).first()
        if not path:
            raise HTTPException(status_code=404, detail="Attack path not found")
        
        return {
            "id": path.id,
            "path_id": path.path_id,
            "asset_id": path.asset_id,
            "nodes": path.nodes,
            "edges": path.edges,
            "score": path.score,
            "recommended_mitigations": path.recommended_mitigations,
            "created_at": path.created_at,
            "updated_at": path.updated_at
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get attack path: {str(e)}")


@router.get("")
def list_attack_paths(
    limit: int = 100,
    offset: int = 0,
    min_score: float = None,
    max_score: float = None,
    db: Session = Depends(get_db)
):
    """List all attack paths with optional filtering"""
    try:
        query = db.query(AttackPath)
        
        if min_score is not None:
            query = query.filter(AttackPath.score >= min_score)
        
        if max_score is not None:
            query = query.filter(AttackPath.score <= max_score)
        
        paths = query.offset(offset).limit(limit).all()
        
        return {
            "attack_paths": [
                {
                    "id": path.id,
                    "path_id": path.path_id,
                    "asset_id": path.asset_id,
                    "score": path.score,
                    "node_count": len(path.nodes) if path.nodes else 0,
                    "edge_count": len(path.edges) if path.edges else 0,
                    "mitigation_count": len(path.recommended_mitigations) if path.recommended_mitigations else 0,
                    "created_at": path.created_at,
                    "updated_at": path.updated_at
                }
                for path in paths
            ],
            "total": query.count()
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to list attack paths: {str(e)}")


@router.delete("/{path_id}")
def delete_attack_path(path_id: str, db: Session = Depends(get_db)):
    """Delete an attack path"""
    try:
        path = db.query(AttackPath).filter(AttackPath.path_id == path_id).first()
        if not path:
            raise HTTPException(status_code=404, detail="Attack path not found")
        
        db.delete(path)
        db.commit()
        
        return {"message": "Attack path deleted successfully", "path_id": path_id}
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to delete attack path: {str(e)}")


@router.post("/regenerate/{asset_id}")
async def regenerate_attack_paths(
    asset_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """Regenerate attack paths for an asset (delete existing and create new)"""
    try:
        # Verify asset exists
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        
        # Delete existing attack paths for the asset
        existing_paths = db.query(AttackPath).filter(AttackPath.asset_id == asset_id).all()
        for path in existing_paths:
            db.delete(path)
        db.commit()
        
        # Run correlation in background
        background_tasks.add_task(run_attack_correlation, db, asset_id)
        
        return {
            "message": "Attack path regeneration started", 
            "asset_id": asset_id,
            "deleted_paths": len(existing_paths)
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to regenerate attack paths: {str(e)}")


async def run_attack_correlation(db: Session, asset_id: int):
    """Background task for attack path correlation"""
    try:
        paths = correlate_attack_paths_for_asset(db, asset_id)
        print(f"Attack path correlation completed for asset {asset_id}: {len(paths)} paths generated")
    except Exception as e:
        print(f"Attack path correlation failed for asset {asset_id}: {e}")
