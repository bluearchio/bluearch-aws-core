"""Scan job endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from threading import Lock

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from ..collectors import run_inventory_scan
from ..database import ScanJob, get_session
from ..schemas import ScanJobRequest, ScanJobResponse
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/scans", tags=["scans"], dependencies=[Depends(require_service_token)])
_cancel_requested: set[str] = set()
_running_jobs: set[str] = set()
_lock = Lock()


@router.post("", response_model=ScanJobResponse)
def create_scan_job(request: ScanJobRequest, background_tasks: BackgroundTasks):
    with get_session() as session:
        requested_regions = request.regions or ([request.region] if request.region else [])
        job = ScanJob(
            source=request.product,
            status="pending",
            services=request.services,
            regions=requested_regions,
            progress=0,
            progress_message="Scan queued",
            message="Scan queued",
            progress_data={"account_id": request.account_id} if request.account_id else {},
        )
        session.add(job)
        session.flush()
        job_id = job.id
        response = _scan_job_response(job)
    background_tasks.add_task(_run_scan_job, job_id, request)
    return response


@router.get("/jobs", response_model=list[ScanJobResponse])
def list_scan_jobs():
    with get_session() as session:
        return [_scan_job_response(row) for row in session.query(ScanJob).order_by(ScanJob.created_at.desc()).limit(100).all()]


@router.get("/jobs/{job_id}", response_model=ScanJobResponse)
def get_scan_job(job_id: str):
    with get_session() as session:
        row = session.query(ScanJob).filter_by(id=job_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return _scan_job_response(row)


@router.post("/jobs/{job_id}/cancel", response_model=ScanJobResponse)
def cancel_scan_job(job_id: str):
    with get_session() as session:
        row = session.query(ScanJob).filter_by(id=job_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Scan job not found")
        if row.status in {"pending", "running"}:
            row.status = "cancelling"
            row.progress_message = "Cancellation requested"
            with _lock:
                _cancel_requested.add(job_id)
        return _scan_job_response(row)


@router.get("/history")
def scan_history():
    with get_session() as session:
        return [
            _scan_job_response(row)
            for row in session.query(ScanJob)
            .filter(ScanJob.status.in_(["completed", "failed", "cancelled"]))
            .order_by(ScanJob.completed_at.desc())
            .limit(100)
            .all()
        ]


def _run_scan_job(job_id: str, request: ScanJobRequest) -> None:
    with _lock:
        _running_jobs.add(job_id)
        _cancel_requested.discard(job_id)
    _update_job(
        job_id,
        status="running",
        progress=1,
        progress_message="Starting inventory scan",
        message="Starting inventory scan",
        started_at=datetime.now(timezone.utc),
    )

    def _progress(progress: int, message: str, data: dict | None = None) -> None:
        _update_job(job_id, progress=progress, progress_message=message, progress_data=data or {})

    def _cancel_check() -> bool:
        with _lock:
            return job_id in _cancel_requested

    try:
        regions = request.regions or ([request.region] if request.region else None)
        result = run_inventory_scan(
            services=request.services or None,
            regions=regions,
            profile=request.profile,
            progress_callback=_progress,
            cancel_check=_cancel_check,
        )
        if _cancel_check():
            _update_job(
                job_id,
                status="cancelled",
                progress_message="Scan cancelled",
                message="Scan cancelled",
                completed_at=datetime.now(timezone.utc),
            )
            return
        _update_job(
            job_id,
            status="completed",
            progress=100,
            progress_message="Scan complete",
            message=f"Found {result.resources_found} resources",
            result={
                "resources_found": result.resources_found,
                "resources_written": result.resources_written,
                "services": result.services,
                "regions": result.regions,
                "errors": result.errors,
            },
            completed_at=datetime.now(timezone.utc),
        )
    except Exception as exc:  # noqa: BLE001 - persist job failures for the UI.
        status = "cancelled" if "cancelled" in str(exc).lower() else "failed"
        _update_job(
            job_id,
            status=status,
            progress_message=str(exc),
            message=str(exc),
            error=str(exc),
            completed_at=datetime.now(timezone.utc),
        )
    finally:
        with _lock:
            _running_jobs.discard(job_id)
            _cancel_requested.discard(job_id)


def _update_job(job_id: str, **updates) -> None:
    with get_session() as session:
        row = session.query(ScanJob).filter_by(id=job_id).first()
        if not row:
            return
        for key, value in updates.items():
            setattr(row, key, value)


def _normalize_scan_errors(errors) -> list[dict]:
    if not isinstance(errors, list):
        return []
    normalized: list[dict] = []
    for item in errors:
        if isinstance(item, dict):
            normalized.append(item)
        elif item is not None:
            normalized.append({"message": str(item)})
    return normalized


def _scan_job_response(row: ScanJob) -> ScanJobResponse:
    result = row.result if isinstance(row.result, dict) else {}
    regions = row.regions or []
    errors = _normalize_scan_errors(result.get("errors", []))
    return ScanJobResponse(
        id=row.id,
        product=row.source,
        source=row.source,
        job_type="scan",
        status=row.status,
        progress=row.progress or 0,
        message=row.message,
        progress_message=row.progress_message,
        progress_data=row.progress_data,
        requested_services=row.services or [],
        services=row.services or [],
        account_id=(row.progress_data or {}).get("account_id"),
        region=(regions or [None])[0],
        regions=regions,
        total_resources=result.get("resources_found", result.get("total_resources", 0)),
        resources_written=result.get("resources_written", 0),
        result=result,
        errors=errors,
        error=row.error,
        created_at=row.created_at,
        started_at=row.started_at,
        completed_at=row.completed_at,
    )
