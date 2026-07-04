"""Core health, version, dependency, and database endpoints."""

from __future__ import annotations

import re
import sqlite3

from fastapi import APIRouter, Depends, Query, Request

from .. import API_VERSION, MIN_SUPPORTED_PRODUCT_API_VERSION, __version__
from ..config import DEFAULT_HOST, DEFAULT_PORT, PATHS
from ..database import initialize_database
from ..schemas import DatabaseStatusResponse, DependencyStatusResponse, HealthResponse, MigrateResponse, MigrationImportResponse
from ..migrations import migrate_database
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/core", tags=["core"])
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$", re.IGNORECASE)


@router.get("/health", response_model=HealthResponse)
def health(request: Request) -> HealthResponse:
    initialize_database()
    return HealthResponse(
        service="bluearch-core",
        status="ok",
        version=__version__,
        api_version=API_VERSION,
        host=request.url.hostname or DEFAULT_HOST,
        port=request.url.port or DEFAULT_PORT,
        db_path="",
        db_ready=PATHS.db_path.exists(),
        auth_configured=PATHS.service_token_path.exists(),
    )


@router.get("/version")
def version():
    return {
        "service": "bluearch-core",
        "version": __version__,
        "api_version": API_VERSION,
        "minimum_supported_product_api_version": MIN_SUPPORTED_PRODUCT_API_VERSION,
    }


@router.get("/dependency/status", response_model=DependencyStatusResponse)
def dependency_status(
    app: str = Query(..., pattern="^(bluearch|tag-manager|governance-hub)$"),
    minimum_version: str = Query("0.1.0"),
):
    core_version = _version_tuple(__version__)
    required_version = _version_tuple(minimum_version)
    development_core = _is_development_version(__version__)
    compatible = development_core or core_version >= required_version
    if development_core:
        message = f"BlueArch Core {__version__} is a development build and is compatible with {app}."
    elif compatible:
        message = f"BlueArch Core {__version__} is compatible with {app}."
    else:
        message = f"BlueArch Core {__version__} must be updated for {app}; required >= {minimum_version}."
    return DependencyStatusResponse(
        app=app,
        core_installed=True,
        core_running=True,
        compatible=compatible,
        core_version=__version__,
        minimum_required_core_version=minimum_version,
        message=message,
    )


def _version_tuple(version: str) -> tuple[int, int, int]:
    cleaned = version.lstrip("v").split("-", 1)[0]
    parts = cleaned.split(".")
    values = []
    for part in parts[:3]:
        try:
            values.append(int(part))
        except ValueError:
            values.append(0)
    while len(values) < 3:
        values.append(0)
    return tuple(values)


def _is_development_version(version: str) -> bool:
    value = str(version or "").strip()
    return value.upper() in {"LOCAL", "DEVELOPMENT"} or bool(COMMIT_SHA_RE.fullmatch(value))


@router.get("/db/status", response_model=DatabaseStatusResponse, dependencies=[Depends(require_service_token)])
def db_status() -> DatabaseStatusResponse:
    initialize_database()
    tables = []
    if PATHS.db_path.exists():
        with sqlite3.connect(PATHS.db_path) as conn:
            tables = [
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
    return DatabaseStatusResponse(db_path=str(PATHS.db_path), exists=PATHS.db_path.exists(), table_count=len(tables), tables=tables)


@router.post("/db/migrate", response_model=MigrateResponse, dependencies=[Depends(require_service_token)])
def db_migrate(import_legacy: bool = True) -> MigrateResponse:
    imports = [
        MigrationImportResponse(**result.__dict__)
        for result in migrate_database(import_legacy=import_legacy)
    ]
    return MigrateResponse(db_path=str(PATHS.db_path), imports=imports)
