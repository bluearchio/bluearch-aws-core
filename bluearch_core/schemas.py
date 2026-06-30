"""Pydantic response models for the core API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    service: str
    status: str
    version: str
    api_version: str
    host: str
    port: int
    db_path: str
    db_ready: bool
    auth_configured: bool


class DependencyStatusResponse(BaseModel):
    app: str
    core_installed: bool
    core_running: bool
    compatible: bool
    core_version: str
    minimum_required_core_version: str
    message: str


class DatabaseStatusResponse(BaseModel):
    db_path: str
    exists: bool
    table_count: int
    tables: List[str]


class MigrationImportResponse(BaseModel):
    source_path: str
    imported: bool
    tables_seen: int = 0
    tables_created: int = 0
    error: Optional[str] = None


class MigrateResponse(BaseModel):
    db_path: str
    imports: List[MigrationImportResponse]


class TemplateMetadataResponse(BaseModel):
    name: str
    description: str
    public_url: str = ""
    version: str = ""


class TemplateDetailResponse(TemplateMetadataResponse):
    content: str


class NotificationEventResponse(BaseModel):
    id: str
    source: str
    event_key: str
    severity: str
    title: str
    message: Optional[str] = None
    payload: Dict[str, Any] = Field(default_factory=dict)
    notification_sent: bool = False
    notification_error: Optional[str] = None
    created_at: Optional[datetime] = None
    sent_at: Optional[datetime] = None


class StorageRecordRequest(BaseModel):
    record_key: Optional[str] = None
    payload: Dict[str, Any] = Field(default_factory=dict)


class StorageRecordResponse(BaseModel):
    id: str
    namespace: str
    collection: str
    record_key: str
    payload: Dict[str, Any]
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class ScanJobRequest(BaseModel):
    product: str = "core"
    services: List[str] = Field(default_factory=list)
    account_id: Optional[str] = None
    region: Optional[str] = None
    regions: List[str] = Field(default_factory=list)
    profile: Optional[str] = None


class ScanJobResponse(BaseModel):
    id: str
    product: str
    source: Optional[str] = None
    job_type: str = "scan"
    status: str
    progress: int = 0
    message: Optional[str] = None
    progress_message: Optional[str] = None
    progress_data: Optional[Dict[str, Any]] = None
    requested_services: List[str] = Field(default_factory=list)
    services: List[str] = Field(default_factory=list)
    account_id: Optional[str] = None
    region: Optional[str] = None
    regions: List[str] = Field(default_factory=list)
    total_resources: int = 0
    resources_written: int = 0
    result: Optional[Dict[str, Any]] = None
    errors: List[Dict[str, Any]] = Field(default_factory=list)
    error: Optional[str] = None
    created_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class GovernanceCatalogImportRequest(BaseModel):
    source_path: str
    executable_ids: List[str] = Field(default_factory=list)
    executable_mapping: Dict[str, Dict[str, Any]] = Field(default_factory=dict)


class GovernanceCatalogImportResponse(BaseModel):
    source_path: str
    files_seen: int
    entries_seen: int
    entries_imported: int
    executable_mappings: int


class GovernanceCatalogEntryResponse(BaseModel):
    id: str
    catalog_id: str
    source_file: Optional[str] = None
    service: Optional[str] = None
    category: Optional[str] = None
    title: str
    severity: Optional[str] = None
    executable: bool = False
    selectable: bool = False
    evaluator_key: Optional[str] = None
    unsupported_reason: Optional[str] = None
    resource_requirements: Dict[str, Any] = Field(default_factory=dict)
    payload: Dict[str, Any] = Field(default_factory=dict)
    imported_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class GovernanceCatalogListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    entries: List[GovernanceCatalogEntryResponse]


class GovernanceCatalogSummaryResponse(BaseModel):
    total: int
    executable: int
    unsupported: int
    by_service: Dict[str, int] = Field(default_factory=dict)
    by_category: Dict[str, int] = Field(default_factory=dict)


class GovernanceExecutableMappingRequest(BaseModel):
    executable: bool
    evaluator_key: Optional[str] = None
    unsupported_reason: Optional[str] = None
    resource_requirements: Dict[str, Any] = Field(default_factory=dict)
