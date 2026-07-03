"""Local notification endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..database import NotificationEvent, get_session
from ..notifications import refresh_detectors
from ..schemas import NotificationEventResponse
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"], dependencies=[Depends(require_service_token)])


@router.get("", response_model=list[NotificationEventResponse])
def list_notifications(limit: int = Query(20, ge=1, le=100), refresh: bool = False):
    if refresh:
        refresh_detectors()
    with get_session() as session:
        rows = session.query(NotificationEvent).order_by(NotificationEvent.created_at.desc()).limit(limit).all()
        return [
            NotificationEventResponse(
                id=row.id,
                source=row.source,
                event_key=row.event_key,
                severity=row.severity,
                title=row.title,
                message=row.message,
                payload=row.payload or {},
                notification_sent=bool(row.notification_sent),
                notification_error=row.notification_error,
                created_at=row.created_at,
                sent_at=row.sent_at,
            )
            for row in rows
        ]
