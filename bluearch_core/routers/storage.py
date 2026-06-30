"""Product storage APIs for migration away from direct SQLite access."""

from __future__ import annotations

import base64
import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import Boolean as SQLAlchemyBoolean
from sqlalchemy import DateTime as SQLAlchemyDateTime
from sqlalchemy import Integer as SQLAlchemyInteger
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from ..database import (
    Alarm,
    AlarmConfiguration,
    AlarmAuditLog,
    AlarmEvent,
    AccountContext,
    AccountStatus,
    AssumeRoleConfiguration,
    CacheMetadata,
    ChatConversation,
    ChatMessage,
    CloudWatchAlarm,
    CoreStorageRecord,
    CostAnomalyAlert,
    CostBaseline,
    CURConfiguration,
    EventSyncConfiguration,
    GovernanceExecutableMapping,
    GovernanceFinding,
    GovernanceMisconfigCatalogItem,
    GovernancePolicy,
    LifecycleDecision,
    LifecycleAuditLog,
    LifecycleNotification,
    LogFinding,
    LogScan,
    MisconfigFinding,
    MisconfigPolicy,
    NotificationEvent,
    PermissionCache,
    PermissionTier,
    Recommendation,
    RecommendationNote,
    RemediationLog,
    Resource,
    ResourceLifecyclePolicy,
    ResourceRelationship,
    ResourceMapping,
    ScanHistory,
    ScanJob,
    SystemExecution,
    TaggingAuditLog,
    TaggingExecution,
    TaggingRule,
    WorkerStatus,
    get_session,
)
from ..schemas import StorageRecordRequest, StorageRecordResponse
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/storage", tags=["storage"], dependencies=[Depends(require_service_token)])

MODEL_REGISTRY = {
    "core": {
        "account-status": AccountStatus,
        "account-context": AccountContext,
        "assume-role-configurations": AssumeRoleConfiguration,
        "event-sync-configuration": EventSyncConfiguration,
        "resources": Resource,
        "resource-relationships": ResourceRelationship,
        "scan-history": ScanHistory,
        "scan-jobs": ScanJob,
        "notification-events": NotificationEvent,
        "permission-cache": PermissionCache,
        "permission-tier": PermissionTier,
    },
    "bluearch": {
        "recommendations": Recommendation,
        "recommendation-notes": RecommendationNote,
        "alarm-configurations": AlarmConfiguration,
        "alarms": Alarm,
        "alarm-events": AlarmEvent,
        "remediation-logs": RemediationLog,
        "log-scans": LogScan,
        "log-findings": LogFinding,
        "misconfig-policies": MisconfigPolicy,
        "misconfig-findings": MisconfigFinding,
        "chat-conversations": ChatConversation,
        "chat-messages": ChatMessage,
        "system-executions": SystemExecution,
    },
    "tag-manager": {
        "chat-conversations": ChatConversation,
        "chat-messages": ChatMessage,
        "tagging-rules": TaggingRule,
        "tagging-executions": TaggingExecution,
        "tagging-audit-log": TaggingAuditLog,
        "cloudwatch-alarms": CloudWatchAlarm,
        "alarm-audit-log": AlarmAuditLog,
        "cur-configurations": CURConfiguration,
        "cost-baselines": CostBaseline,
        "cost-anomaly-alerts": CostAnomalyAlert,
        "resource-mappings": ResourceMapping,
        "cache-metadata": CacheMetadata,
        "worker-status": WorkerStatus,
        "resource-lifecycle-policies": ResourceLifecyclePolicy,
        "lifecycle-audit-log": LifecycleAuditLog,
        "lifecycle-notifications": LifecycleNotification,
        "lifecycle-decisions": LifecycleDecision,
        "system-executions": SystemExecution,
    },
    "governance": {
        "catalog": GovernanceMisconfigCatalogItem,
        "executable-mapping": GovernanceExecutableMapping,
        "policies": GovernancePolicy,
        "findings": GovernanceFinding,
    },
}


@router.get("/{namespace}/{collection}", response_model=list[StorageRecordResponse])
def list_records(
    namespace: str,
    collection: str,
    limit: int = Query(100, ge=1, le=10000),
    offset: int = Query(0, ge=0),
    filter: list[str] = Query(default=[]),
    order_by: str | None = Query(default=None),
    descending: bool = Query(default=True),
):
    with get_session() as session:
        model = _model_for(namespace, collection)
        if model is not None:
            query = session.query(model)
            for raw_filter in filter:
                query = _apply_typed_filter(query, model, raw_filter)
            order_column = _column_for(model, order_by) if order_by else _default_order_column(model)
            order_expr = order_column.desc() if descending else order_column.asc()
            rows = query.order_by(order_expr).offset(offset).limit(limit).all()
            return [_typed_response(namespace, collection, row) for row in rows]
        query = session.query(CoreStorageRecord).filter_by(namespace=namespace, collection=collection)
        rows = query.order_by(CoreStorageRecord.updated_at.desc()).offset(offset).limit(limit).all()
        return [_record_response(row) for row in rows]


@router.post("/{namespace}/{collection}", response_model=StorageRecordResponse)
def create_record(namespace: str, collection: str, request: StorageRecordRequest):
    model = _model_for(namespace, collection)
    if model is None:
        if not request.record_key:
            raise HTTPException(status_code=400, detail="record_key is required for generic storage records")
        return upsert_record(namespace, collection, request.record_key, request)

    with get_session() as session:
        values = _coerce_payload(model, request.payload)
        row = model(**values)
        session.add(row)
        _flush_or_bad_request(session)
        return _typed_response(namespace, collection, row)


@router.get("/{namespace}/{collection}/{record_key}", response_model=StorageRecordResponse)
def get_record(namespace: str, collection: str, record_key: str):
    with get_session() as session:
        model = _model_for(namespace, collection)
        if model is not None:
            row = _get_typed_row(session, model, record_key)
            if row is None:
                raise HTTPException(status_code=404, detail="Record not found")
            return _typed_response(namespace, collection, row)
        row = session.query(CoreStorageRecord).filter_by(namespace=namespace, collection=collection, record_key=record_key).first()
        if not row:
            raise HTTPException(status_code=404, detail="Record not found")
        return _record_response(row)


@router.put("/{namespace}/{collection}/{record_key}", response_model=StorageRecordResponse)
def upsert_record(namespace: str, collection: str, record_key: str, request: StorageRecordRequest):
    with get_session() as session:
        model = _model_for(namespace, collection)
        if model is not None:
            row = _get_typed_row(session, model, record_key)
            if row is None:
                row = model(**_primary_key_values(model, record_key))
                session.add(row)
            for key, value in _coerce_payload(model, request.payload).items():
                setattr(row, key, value)
            _flush_or_bad_request(session)
            return _typed_response(namespace, collection, row)
        row = session.query(CoreStorageRecord).filter_by(namespace=namespace, collection=collection, record_key=record_key).first()
        if row is None:
            row = CoreStorageRecord(namespace=namespace, collection=collection, record_key=record_key)
            session.add(row)
        row.payload = request.payload
        session.flush()
        return _record_response(row)


@router.delete("/{namespace}/{collection}/{record_key}")
def delete_record(namespace: str, collection: str, record_key: str):
    with get_session() as session:
        model = _model_for(namespace, collection)
        if model is not None:
            row = _get_typed_row(session, model, record_key)
            if not row:
                raise HTTPException(status_code=404, detail="Record not found")
            session.delete(row)
            return {"deleted": True}
        row = session.query(CoreStorageRecord).filter_by(namespace=namespace, collection=collection, record_key=record_key).first()
        if not row:
            raise HTTPException(status_code=404, detail="Record not found")
        session.delete(row)
        return {"deleted": True}


def _record_response(row: CoreStorageRecord) -> StorageRecordResponse:
    return StorageRecordResponse(
        id=row.id,
        namespace=row.namespace,
        collection=row.collection,
        record_key=row.record_key,
        payload=row.payload or {},
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _model_for(namespace: str, collection: str):
    return MODEL_REGISTRY.get(namespace, {}).get(collection)


def _primary_key_column(model):
    columns = inspect(model).primary_key
    if len(columns) != 1:
        raise HTTPException(status_code=500, detail=f"{model.__tablename__} does not have a single-column primary key")
    return columns[0]


def _primary_key_columns(model):
    return list(inspect(model).primary_key)


def _default_order_column(model):
    return _primary_key_columns(model)[0]


def _get_typed_row(session, model, record_key: str):
    pk_columns = _primary_key_columns(model)
    query = session.query(model)
    if len(pk_columns) == 1:
        pk_column = pk_columns[0]
        return query.filter(pk_column == _coerce_primary_key_value(pk_column, record_key)).first()
    values = _decode_composite_key(model, record_key)
    for column in pk_columns:
        query = query.filter(column == _coerce_column_value(column, values.get(column.key)))
    return query.first()


def _primary_key_values(model, record_key: str):
    pk_columns = _primary_key_columns(model)
    if len(pk_columns) == 1:
        pk_column = pk_columns[0]
        return {pk_column.key: _coerce_primary_key_value(pk_column, record_key)}
    return _decode_composite_key(model, record_key)


def _coerce_primary_key_value(pk_column, record_key: str):
    if isinstance(pk_column.type, SQLAlchemyInteger):
        try:
            return int(record_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Record key must be an integer") from exc
    return record_key


def _coerce_payload(model, payload: dict[str, Any]) -> dict[str, Any]:
    columns = {column.key: column for column in inspect(model).columns}
    columns.update({column.name: column for column in inspect(model).columns})
    values = {}
    for key, value in payload.items():
        column = columns.get(key)
        if column is None:
            continue
        values[column.key] = _coerce_column_value(column, value)
    return values


def _column_for(model, field: str | None):
    if not field:
        return None
    columns = {column.key: column for column in inspect(model).columns}
    columns.update({column.name: column for column in inspect(model).columns})
    column = columns.get(field)
    if column is None:
        raise HTTPException(status_code=400, detail=f"Unknown filter field: {field}")
    return column


def _apply_typed_filter(query, model, raw_filter: str):
    if "=" not in raw_filter:
        raise HTTPException(status_code=400, detail="Filters must use field=value syntax")
    field, value = raw_filter.split("=", 1)
    column = _column_for(model, field.strip())
    return query.filter(column == _coerce_column_value(column, value))


def _coerce_column_value(column, value):
    if value is None:
        return None
    if isinstance(column.type, SQLAlchemyDateTime) and isinstance(value, str):
        cleaned = value.replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(cleaned)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid datetime for {column.key}") from exc
    if isinstance(column.type, SQLAlchemyBoolean) and isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return value


def _typed_response(namespace: str, collection: str, row) -> StorageRecordResponse:
    payload = {}
    for attr in inspect(row.__class__).column_attrs:
        payload[attr.key] = getattr(row, attr.key)
    record_key = _record_key_for_payload(row.__class__, payload)
    return StorageRecordResponse(
        id=record_key,
        namespace=namespace,
        collection=collection,
        record_key=record_key,
        payload=payload,
        created_at=payload.get("created_at"),
        updated_at=payload.get("updated_at"),
    )


def _record_key_for_payload(model, payload: dict[str, Any]) -> str:
    pk_columns = _primary_key_columns(model)
    if len(pk_columns) == 1:
        return str(payload.get(pk_columns[0].key))
    values = {column.key: payload.get(column.key) for column in pk_columns}
    encoded = base64.urlsafe_b64encode(json.dumps(values, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    return encoded.decode("ascii").rstrip("=")


def _decode_composite_key(model, record_key: str) -> dict[str, Any]:
    try:
        padded = record_key + ("=" * (-len(record_key) % 4))
        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        values = json.loads(decoded)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid composite record key") from exc
    expected = {column.key for column in _primary_key_columns(model)}
    if set(values) != expected:
        raise HTTPException(status_code=400, detail="Composite record key does not match table primary key")
    return values


def _flush_or_bad_request(session) -> None:
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=400, detail="Record payload violates the target table schema") from exc
