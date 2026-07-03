"""Core-owned event tracking status endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel

from ..database import EventSyncConfiguration, get_session
from ..event_sync import poll_event_queues
from ..infrastructure_deployer import sync_event_tracking_records
from ..jobs import submit_job
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/event-tracking", tags=["event-tracking"], dependencies=[Depends(require_service_token)])


class EventTrackingDeployRequest(BaseModel):
    targets: dict[str, list[str]] = {}


class EventTrackingRemoveRequest(BaseModel):
    targets: dict[str, list[str]] = {}


class EventTrackingServiceAction(BaseModel):
    action: str


class EventTrackingPollRequest(BaseModel):
    max_messages: int = 10
    wait_time_seconds: int = 0
    visibility_timeout: int = 60


@router.get("/status")
def status() -> dict[str, Any]:
    with get_session() as session:
        rows = session.query(EventSyncConfiguration).order_by(
            EventSyncConfiguration.account_id,
            EventSyncConfiguration.region,
        ).all()
        instances = [
            {
                "account_id": row.account_id,
                "region": row.region,
                "status": row.sync_status or "unknown",
                "queue_url": row.queue_url or "",
                "queue_arn": row.queue_arn or "",
                "stack_id": row.stack_id or "",
                "last_polled_at": row.last_polled_at,
                "last_event_at": row.last_event_at,
                "messages_processed": row.messages_processed or 0,
                "events_today": row.events_today or 0,
                "error_message": row.error_message,
            }
            for row in rows
        ]
    active = sum(1 for item in instances if item["status"] == "active")
    return {
        "stackset_exists": bool(instances),
        "stackset_status": "ACTIVE" if instances else "",
        "instances": instances,
        "service_running": active > 0,
        "service_paused": False,
        "total_queues": len(instances),
        "active_queues": active,
    }


@router.post("/deploy", dependencies=[Depends(require_service_token)])
def deploy(request: EventTrackingDeployRequest, background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="event_tracking_deploy",
        message="Activating event tracking from deployed infrastructure",
        runner=lambda job: _run_sync_job(job, request.targets),
    )


@router.post("/remove", dependencies=[Depends(require_service_token)])
def remove(request: EventTrackingRemoveRequest, background_tasks: BackgroundTasks):
    if not request.targets:
        raise HTTPException(status_code=400, detail="No targets specified")
    return submit_job(
        background_tasks,
        job_type="event_tracking_remove",
        message="Removing event tracking targets",
        runner=lambda job: _remove_targets(request.targets),
    )


@router.post("/remove-all", dependencies=[Depends(require_service_token)])
def remove_all(background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="event_tracking_remove_all",
        message="Removing all event tracking targets",
        runner=lambda job: _remove_all_targets(),
    )


@router.post("/service", dependencies=[Depends(require_service_token)])
def service_action(request: EventTrackingServiceAction):
    if request.action == "pause":
        with get_session() as session:
            rows = session.query(EventSyncConfiguration).filter(EventSyncConfiguration.sync_status == "active").all()
            for row in rows:
                row.sync_status = "paused"
        return {"status": "paused"}
    if request.action == "resume":
        with get_session() as session:
            rows = session.query(EventSyncConfiguration).filter(EventSyncConfiguration.sync_status == "paused").all()
            for row in rows:
                row.sync_status = "active"
        return {"status": "resumed"}
    if request.action in {"start", "stop"}:
        return {"status": f"{request.action}ed"}
    if request.action == "sync":
        return {"status": "synced", "records_updated": sync_event_tracking_records()}
    if request.action == "poll":
        return {"status": "polled", **poll_event_queues()}
    raise HTTPException(status_code=400, detail=f"Unknown action: {request.action}")


@router.post("/poll", dependencies=[Depends(require_service_token)])
def poll(request: EventTrackingPollRequest):
    return poll_event_queues(
        max_messages=request.max_messages,
        wait_time_seconds=request.wait_time_seconds,
        visibility_timeout=request.visibility_timeout,
    )


def _run_sync_job(_job, _targets: dict[str, list[str]]) -> dict[str, Any]:
    return {"success": True, "records_synced": sync_event_tracking_records()}


def _remove_targets(targets: dict[str, list[str]]) -> dict[str, Any]:
    removed = 0
    with get_session() as session:
        for account_id, regions in targets.items():
            for region in regions:
                row = session.query(EventSyncConfiguration).filter_by(account_id=account_id, region=region).first()
                if row:
                    session.delete(row)
                    removed += 1
    return {"success": True, "targets_removed": removed}


def _remove_all_targets() -> dict[str, Any]:
    with get_session() as session:
        removed = session.query(EventSyncConfiguration).delete()
    return {"success": True, "targets_removed": removed}
