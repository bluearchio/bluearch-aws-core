"""Governance Hub catalog APIs backed by the core database."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_

from ..database import GovernanceExecutableMapping, GovernanceMisconfigCatalogItem, get_session
from ..schemas import (
    GovernanceCatalogEntryResponse,
    GovernanceCatalogImportRequest,
    GovernanceCatalogImportResponse,
    GovernanceCatalogListResponse,
    GovernanceCatalogSummaryResponse,
    GovernanceExecutableMappingRequest,
)
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/governance", tags=["governance"], dependencies=[Depends(require_service_token)])


@router.post("/catalog/import", response_model=GovernanceCatalogImportResponse)
def import_catalog(request: GovernanceCatalogImportRequest):
    source = Path(request.source_path).expanduser().resolve()
    data_dir = _resolve_catalog_dir(source)
    executable_ids = set(request.executable_ids or [])
    executable_mapping = request.executable_mapping or {}

    files_seen = 0
    entries_seen = 0
    entries_imported = 0
    mappings_written = 0

    with get_session() as session:
        for file_path in sorted(data_dir.glob("*.json")):
            files_seen += 1
            payload = _read_json(file_path)
            entries = payload.get("misconfigurations") or []
            service_from_file = payload.get("service") or file_path.stem
            for entry in entries:
                entries_seen += 1
                catalog_id = entry.get("id")
                if not catalog_id:
                    continue
                service = (entry.get("service_name") or service_from_file or "").lower()
                row = session.query(GovernanceMisconfigCatalogItem).filter_by(catalog_id=catalog_id).first()
                if row is None:
                    row = GovernanceMisconfigCatalogItem(catalog_id=catalog_id)
                    session.add(row)
                row.source_file = str(file_path.relative_to(data_dir.parent))
                row.service = service
                row.category = _category(entry)
                row.title = _title(entry)
                row.severity = str(entry.get("risk_value") or "")
                row.payload = entry
                entries_imported += 1

                mapping_payload = executable_mapping.get(catalog_id) or {}
                should_be_executable = catalog_id in executable_ids or bool(mapping_payload.get("executable"))
                mapping = session.query(GovernanceExecutableMapping).filter_by(catalog_id=catalog_id).first()
                mapping_created = False
                if mapping is None:
                    mapping = GovernanceExecutableMapping(catalog_id=catalog_id)
                    session.add(mapping)
                    mapping_created = True
                if should_be_executable:
                    mapping.executable = True
                    mapping.evaluator_key = mapping_payload.get("evaluator_key") or mapping_payload.get("support_level") or "legacy-evaluator"
                    mapping.unsupported_reason = None
                    mapping.resource_requirements = mapping_payload.get("resource_requirements") or {
                        "resource_types": mapping_payload.get("resource_types") or []
                    }
                elif catalog_id not in executable_mapping and mapping_created:
                    mapping.executable = False
                    mapping.unsupported_reason = mapping.unsupported_reason or "No executable evaluator is mapped yet."
                    mapping.resource_requirements = mapping.resource_requirements or {}
                elif catalog_id in executable_mapping:
                    mapping.executable = bool(mapping_payload.get("executable", False))
                    mapping.evaluator_key = mapping_payload.get("evaluator_key")
                    mapping.unsupported_reason = mapping_payload.get("unsupported_reason") or mapping_payload.get("support_reason")
                    mapping.resource_requirements = mapping_payload.get("resource_requirements") or {
                        "resource_types": mapping_payload.get("resource_types") or []
                    }
                mappings_written += 1

    return GovernanceCatalogImportResponse(
        source_path=str(source),
        files_seen=files_seen,
        entries_seen=entries_seen,
        entries_imported=entries_imported,
        executable_mappings=mappings_written,
    )


@router.get("/catalog", response_model=GovernanceCatalogListResponse)
def list_catalog(
    service: str | None = None,
    category: str | None = None,
    search: str | None = None,
    executable: bool | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    with get_session() as session:
        query = _catalog_query(session)
        if service:
            query = query.filter(GovernanceMisconfigCatalogItem.service == service.lower())
        if category:
            query = query.filter(GovernanceMisconfigCatalogItem.category == category)
        if search:
            like = f"%{search.lower()}%"
            query = query.filter(
                or_(
                    func.lower(GovernanceMisconfigCatalogItem.title).like(like),
                    func.lower(GovernanceMisconfigCatalogItem.service).like(like),
                    func.lower(GovernanceMisconfigCatalogItem.category).like(like),
                )
            )
        if executable is not None:
            query = query.filter(GovernanceExecutableMapping.executable == executable)

        total = query.count()
        rows = (
            query.order_by(
                GovernanceMisconfigCatalogItem.service.asc(),
                GovernanceMisconfigCatalogItem.title.asc(),
            )
            .offset(offset)
            .limit(limit)
            .all()
        )
        return GovernanceCatalogListResponse(
            total=total,
            limit=limit,
            offset=offset,
            entries=[_entry_response(item, mapping) for item, mapping in rows],
        )


@router.get("/catalog/summary", response_model=GovernanceCatalogSummaryResponse)
def catalog_summary():
    with get_session() as session:
        total = session.query(GovernanceMisconfigCatalogItem).count()
        executable = (
            session.query(GovernanceExecutableMapping)
            .filter(GovernanceExecutableMapping.executable.is_(True))
            .count()
        )
        by_service = {
            service or "unknown": count
            for service, count in (
                session.query(GovernanceMisconfigCatalogItem.service, func.count(GovernanceMisconfigCatalogItem.id))
                .group_by(GovernanceMisconfigCatalogItem.service)
                .all()
            )
        }
        by_category = {
            category or "unknown": count
            for category, count in (
                session.query(GovernanceMisconfigCatalogItem.category, func.count(GovernanceMisconfigCatalogItem.id))
                .group_by(GovernanceMisconfigCatalogItem.category)
                .all()
            )
        }
        return GovernanceCatalogSummaryResponse(
            total=total,
            executable=executable,
            unsupported=max(0, total - executable),
            by_service=dict(sorted(by_service.items())),
            by_category=dict(sorted(by_category.items())),
        )


@router.put("/catalog/{catalog_id}/executable", response_model=GovernanceCatalogEntryResponse)
def update_executable_mapping(catalog_id: str, request: GovernanceExecutableMappingRequest):
    with get_session() as session:
        item = session.query(GovernanceMisconfigCatalogItem).filter_by(catalog_id=catalog_id).first()
        if item is None:
            raise HTTPException(status_code=404, detail="Catalog entry not found")
        mapping = session.query(GovernanceExecutableMapping).filter_by(catalog_id=catalog_id).first()
        if mapping is None:
            mapping = GovernanceExecutableMapping(catalog_id=catalog_id)
            session.add(mapping)
        mapping.executable = request.executable
        mapping.evaluator_key = request.evaluator_key
        mapping.unsupported_reason = None if request.executable else request.unsupported_reason
        mapping.resource_requirements = request.resource_requirements or {}
        session.flush()
        return _entry_response(item, mapping)


def _catalog_query(session):
    return session.query(GovernanceMisconfigCatalogItem, GovernanceExecutableMapping).outerjoin(
        GovernanceExecutableMapping,
        GovernanceExecutableMapping.catalog_id == GovernanceMisconfigCatalogItem.catalog_id,
    )


def _entry_response(item: GovernanceMisconfigCatalogItem, mapping: GovernanceExecutableMapping | None):
    executable = bool(mapping and mapping.executable)
    return GovernanceCatalogEntryResponse(
        id=item.id,
        catalog_id=item.catalog_id,
        source_file=item.source_file,
        service=item.service,
        category=item.category,
        title=item.title,
        severity=item.severity,
        executable=executable,
        selectable=executable,
        evaluator_key=mapping.evaluator_key if mapping else None,
        unsupported_reason=None if executable else (mapping.unsupported_reason if mapping else "No executable evaluator is mapped yet."),
        resource_requirements=mapping.resource_requirements if mapping and mapping.resource_requirements else {},
        payload=item.payload or {},
        imported_at=item.imported_at,
        updated_at=item.updated_at,
    )


def _resolve_catalog_dir(source: Path) -> Path:
    candidates = [
        source / "data" / "by-service",
        source / "by-service",
        source,
    ]
    for candidate in candidates:
        if candidate.exists() and candidate.is_dir() and any(candidate.glob("*.json")):
            return candidate
    raise HTTPException(status_code=400, detail=f"No by-service catalog JSON files found under {source}")


def _read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON in {path}") from exc


def _title(entry: dict[str, Any]) -> str:
    return (
        entry.get("scenario")
        or entry.get("alert_criteria")
        or entry.get("recommendation_action")
        or entry.get("id")
        or "Untitled recommendation"
    )


def _category(entry: dict[str, Any]) -> str:
    explicit = entry.get("category")
    if explicit:
        return str(explicit)
    risk_detail = entry.get("risk_detail") or ""
    if isinstance(risk_detail, str) and risk_detail.strip():
        return risk_detail.split(",")[0].strip().lower()
    return "uncategorized"
