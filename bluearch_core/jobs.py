"""Lightweight persisted background jobs for core runtime operations."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from fastapi import BackgroundTasks

from .database import ScanJob, get_session


class CoreJob:
    """Small progress adapter passed to synchronous background runners."""

    def __init__(self, job_id: str):
        self.id = job_id

    def update_progress(self, progress: int, message: str, data: dict[str, Any] | None = None) -> None:
        update_job(
            self.id,
            progress=progress,
            progress_message=message,
            message=message,
            progress_data=data,
        )


def submit_job(
    background_tasks: BackgroundTasks,
    *,
    job_type: str,
    message: str,
    source: str = "core",
    runner: Callable[[CoreJob], dict[str, Any] | None],
) -> dict[str, str]:
    """Persist a pending job and schedule its synchronous runner."""

    with get_session() as session:
        job = ScanJob(
            source=source,
            status="pending",
            progress=0,
            progress_message=message,
            message=message,
            progress_data={"job_type": job_type},
            services=[],
            regions=[],
        )
        session.add(job)
        session.flush()
        job_id = job.id

    background_tasks.add_task(run_job, job_id, runner)
    return {"job_id": job_id, "job_type": job_type, "status": "running", "message": message}


def run_job(job_id: str, runner: Callable[[CoreJob], dict[str, Any] | None]) -> None:
    started_at = datetime.now(timezone.utc)
    update_job(job_id, status="running", started_at=started_at)
    job = CoreJob(job_id)
    try:
        result = runner(job) or {}
        update_job(
            job_id,
            status="completed",
            progress=100,
            progress_message="Complete",
            message="Complete",
            result=result,
            completed_at=datetime.now(timezone.utc),
        )
    except Exception as exc:  # noqa: BLE001 - background jobs must persist failures.
        update_job(
            job_id,
            status="failed",
            progress_message=str(exc),
            message=str(exc),
            error=str(exc),
            completed_at=datetime.now(timezone.utc),
        )


def update_job(job_id: str, **updates: Any) -> None:
    with get_session() as session:
        row = session.query(ScanJob).filter_by(id=job_id).first()
        if not row:
            return
        if "progress_data" in updates and updates["progress_data"] is not None:
            current = row.progress_data if isinstance(row.progress_data, dict) else {}
            merged = dict(current)
            merged.update(updates["progress_data"])
            updates["progress_data"] = merged
        elif updates.get("progress_data") is None:
            updates.pop("progress_data", None)
        for key, value in updates.items():
            setattr(row, key, value)


def job_type(row: ScanJob) -> str:
    progress_data = row.progress_data if isinstance(row.progress_data, dict) else {}
    return str(progress_data.get("job_type") or "scan")


def job_response(row: ScanJob) -> dict[str, Any]:
    return {
        "id": row.id,
        "job_type": job_type(row),
        "source": row.source,
        "status": row.status,
        "progress": row.progress or 0,
        "progress_message": row.progress_message,
        "progress_data": row.progress_data or {},
        "result": row.result,
        "error": row.error,
        "created_at": row.created_at,
        "started_at": row.started_at,
        "completed_at": row.completed_at,
    }
