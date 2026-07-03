"""Compatibility job endpoints for product web UIs."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from ..database import ScanJob, get_session
from ..jobs import job_response, job_type
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"], dependencies=[Depends(require_service_token)])


@router.get("")
def list_jobs(job_type_filter: str | None = Query(default=None, alias="job_type")) -> list[dict[str, Any]]:
    with get_session() as session:
        rows = session.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(200).all()
        if job_type_filter:
            rows = [row for row in rows if job_type(row) == job_type_filter]
        return [job_response(row) for row in rows]


@router.get("/{job_id}")
def get_job(job_id: str) -> dict[str, Any]:
    with get_session() as session:
        row = session.query(ScanJob).filter_by(id=job_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Job not found")
        return job_response(row)
