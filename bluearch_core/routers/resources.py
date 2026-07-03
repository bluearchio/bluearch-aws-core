"""Shared inventory endpoints."""

from __future__ import annotations

from sqlalchemy import func
from fastapi import APIRouter, Depends, HTTPException, Query

from ..database import Resource, get_session
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/resources", tags=["resources"], dependencies=[Depends(require_service_token)])


@router.get("")
def list_resources(
    service: str | None = None,
    service_name: str | None = None,
    region: str | None = None,
    account_id: str | None = None,
    resource_type: str | None = None,
    lifecycle_state: str | None = None,
    search: str | None = None,
    protected: bool | None = None,
    tagged: bool | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    page: int | None = Query(None, ge=1),
    page_size: int | None = Query(None, ge=1, le=1000),
):
    with get_session() as session:
        query = session.query(Resource)
        effective_service = service_name or service
        if effective_service:
            query = query.filter(Resource.service_name == effective_service)
        if region:
            query = query.filter(Resource.region == region)
        if account_id:
            query = query.filter(Resource.account_id == account_id)
        if resource_type:
            query = query.filter(Resource.resource_type == resource_type)
        if lifecycle_state:
            query = query.filter(Resource.lifecycle_state == lifecycle_state)
        if protected is not None:
            query = query.filter(Resource.protected == protected)
        if tagged is not None:
            if tagged:
                query = query.filter(Resource.current_tags.isnot(None))
            else:
                query = query.filter(Resource.current_tags.is_(None))
        if search:
            query = query.filter(
                Resource.resource_arn.ilike(f"%{search}%")
                | Resource.resource_id.ilike(f"%{search}%")
            )
        effective_limit = page_size or limit
        effective_offset = ((page - 1) * effective_limit) if page else offset
        total = query.count()
        rows = query.order_by(Resource.last_scanned_at.desc()).offset(effective_offset).limit(effective_limit).all()
        return {
            "total": total,
            "items": [_resource_dict(row) for row in rows],
            "limit": effective_limit,
            "offset": effective_offset,
            "page": page or (effective_offset // effective_limit) + 1,
            "page_size": effective_limit,
        }


@router.get("/summary")
def resource_summary():
    with get_session() as session:
        total = session.query(Resource).count()
        by_service = (
            session.query(Resource.service_name, func.count(Resource.id))
            .group_by(Resource.service_name)
            .order_by(func.count(Resource.id).desc())
            .all()
        )
        by_region = (
            session.query(Resource.region, func.count(Resource.id))
            .group_by(Resource.region)
            .order_by(func.count(Resource.id).desc())
            .all()
        )
        by_account = (
            session.query(Resource.account_id, func.count(Resource.id))
            .group_by(Resource.account_id)
            .order_by(func.count(Resource.id).desc())
            .all()
        )
        return {
            "total": total,
            "by_service": [{"service_name": key, "count": count} for key, count in by_service],
            "by_region": [{"region": key, "count": count} for key, count in by_region],
            "by_account": [{"account_id": key, "account_name": key, "count": count} for key, count in by_account],
        }


@router.get("/stats")
def resource_stats():
    with get_session() as session:
        base = session.query(Resource)
        return {
            "total_resources": base.with_entities(func.count(Resource.id)).scalar() or 0,
            "by_service": _count_map(session, Resource.service_name),
            "by_region": _count_map(session, Resource.region),
            "by_account": _count_map(session, Resource.account_id),
            "by_lifecycle_state": _count_map(session, Resource.lifecycle_state),
            "by_resource_type": _count_map(session, Resource.resource_type),
            "by_compliance_status": _count_map(session, Resource.compliance_status),
        }


@router.get("/by-arn")
def get_resource_by_arn(arn: str = Query(...)):
    with get_session() as session:
        row = session.query(Resource).filter(Resource.resource_arn == arn).first()
        if not row:
            raise HTTPException(status_code=404, detail="Resource not found")
        return _resource_dict(row)


@router.get("/{resource_id}")
def get_resource(resource_id: str):
    with get_session() as session:
        row = session.query(Resource).filter(Resource.id == resource_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Resource not found")
        return _resource_dict(row)


def _resource_dict(row: Resource) -> dict:
    return {
        "id": row.id,
        "resource_arn": row.resource_arn,
        "resource_type": row.resource_type,
        "service_name": row.service_name,
        "region": row.region,
        "account_id": row.account_id,
        "resource_id": row.resource_id,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "discovered_at": row.discovered_at,
        "updated_at": row.last_scanned_at,
        "current_tags": row.current_tags,
        "tags": row.current_tags,
        "metadata": row.metadata_json,
        "metadata_json": row.metadata_json,
        "attributes": row.metadata_json,
        "expires_at": row.expires_at,
        "lifecycle_state": row.lifecycle_state,
        "delete_after": row.delete_after,
        "protected": row.protected,
        "compliance_status": row.compliance_status,
        "last_scanned_at": row.last_scanned_at,
    }


def _count_map(session, column) -> dict:
    rows = session.query(column, func.count(Resource.id)).filter(column.isnot(None)).group_by(column).all()
    return {key or "unknown": count for key, count in rows}
