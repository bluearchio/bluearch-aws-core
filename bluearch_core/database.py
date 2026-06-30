"""Core-owned SQLite database models and session management."""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, create_engine, event, text
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from sqlalchemy.sql import func

from .config import PATHS

Base = declarative_base()
_engine = None
_SessionLocal = None


def uuid_column(**kwargs):
    return Column(String(36), default=lambda: str(uuid.uuid4()), **kwargs)


def array_column(**kwargs):
    """JSON-backed array field for SQLite-compatible product schemas."""
    return Column(JSON, **kwargs)


class CoreMigrationLedger(Base):
    __tablename__ = "core_migration_ledger"

    id = uuid_column(primary_key=True)
    source_path = Column(String(2048), nullable=False)
    source_size = Column(Integer, nullable=False, default=0)
    source_mtime = Column(Float, nullable=False, default=0)
    status = Column(String(50), nullable=False, default="completed")
    imported_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    details = Column(JSON)

    __table_args__ = (UniqueConstraint("source_path", "source_size", "source_mtime", name="uq_core_migration_source"),)


class Resource(Base):
    __tablename__ = "resources"

    id = uuid_column(primary_key=True)
    resource_arn = Column(String(1024), nullable=False, unique=True, index=True)
    resource_type = Column(String(100), nullable=False, index=True)
    service_name = Column(String(50), nullable=False, index=True)
    region = Column(String(50), nullable=False, index=True)
    account_id = Column(String(12), nullable=False, index=True)
    resource_id = Column(String(256), nullable=False)
    created_by = Column(String(256), index=True)
    created_at = Column(DateTime(timezone=True))
    discovered_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    last_scanned_at = Column(DateTime(timezone=True), default=func.now())
    current_tags = Column(JSON)
    metadata_json = Column("metadata", JSON)
    expires_at = Column(DateTime(timezone=True), index=True)
    lifecycle_state = Column(String(50), default="active", index=True)
    delete_after = Column(DateTime(timezone=True), index=True)
    protected = Column(Boolean, default=False, index=True)
    warned_at = Column(DateTime(timezone=True))
    warning_count = Column(Integer, default=0)
    lifecycle_policy_id = Column(String(36), nullable=True)
    ttl_source = Column(String(50))
    ttl_tag_key = Column(String(256))
    owner_email = Column(String(256), index=True)
    grace_period_ends_at = Column(DateTime(timezone=True), index=True)
    policy_source = Column(String(50), index=True)
    org_policy_id = Column(String(100))
    org_policy_name = Column(String(255))
    compliance_status = Column(String(50), index=True)
    missing_tags = Column(JSON)
    invalid_tags = Column(JSON)
    last_compliance_check = Column(DateTime(timezone=True))

    __table_args__ = (
        Index("idx_resource_type_region", "resource_type", "region"),
        Index("idx_service_created_at", "service_name", "created_at"),
        Index("idx_created_by", "created_by"),
        Index("idx_last_scanned", "last_scanned_at"),
        Index("idx_lifecycle_state_expires", "lifecycle_state", "expires_at"),
        Index("idx_expires_protected", "expires_at", "protected"),
        Index("idx_delete_after_state", "delete_after", "lifecycle_state"),
        Index("idx_lifecycle_policy", "lifecycle_policy_id"),
    )


class AccountStatus(Base):
    __tablename__ = "account_status"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), nullable=False, unique=True, index=True)
    account_name = Column(String(255), nullable=False, default="")
    account_email = Column(String(255))
    organizational_unit_id = Column(String(100), index=True)
    organizational_unit_path = Column(String(500))
    status = Column(String(50), nullable=False, default="ACTIVE", index=True)
    is_management_account = Column(Boolean, default=False)
    is_delegated_admin = Column(Boolean, default=False)
    enabled_for_discovery = Column(Boolean, default=False, nullable=False, index=True)
    enabled_for_tagging = Column(Boolean, default=False, nullable=False, index=True)
    role_name = Column(String(100), default="BlueArchCLIRole")
    role_arn = Column(String(1024))
    last_access_check = Column(DateTime(timezone=True))
    access_check_status = Column(String(50))
    access_check_error = Column(Text)
    last_discovery_at = Column(DateTime(timezone=True))
    total_resources_discovered = Column(Integer, default=0)
    last_discovery_duration_seconds = Column(Integer)
    regions = Column(JSON)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    enabled_at = Column(DateTime(timezone=True))
    disabled_at = Column(DateTime(timezone=True))
    metadata_json = Column("metadata", JSON)

    __table_args__ = (
        Index("idx_account_status_enabled", "enabled_for_discovery", "enabled_for_tagging"),
        Index("idx_account_ou", "organizational_unit_id", "enabled_for_discovery"),
        Index("idx_account_status_updated", "status", "updated_at"),
        Index("idx_account_last_discovery", "last_discovery_at"),
    )


class AccountContext(Base):
    __tablename__ = "account_context"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), nullable=False, unique=True, index=True)
    account_alias = Column(String(256))
    aws_profile = Column(String(256))
    region = Column(String(50))
    user_arn = Column(String(256))
    is_current = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    last_used_at = Column(DateTime(timezone=True))


class AssumeRoleConfiguration(Base):
    __tablename__ = "assume_role_configurations"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), nullable=False, index=True)
    role_arn = Column(String(2048), nullable=False)
    role_name = Column(String(64), default="BlueArchCLIRole")
    external_id = Column(String(256))
    is_active = Column(Boolean, default=False, index=True)
    enabled = Column(Boolean, default=True)
    alias = Column(String(64))
    created_at = Column(DateTime(timezone=True), default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    last_used_at = Column(DateTime(timezone=True))

    __table_args__ = (
        Index("idx_assume_role_account_active", "account_id", "is_active"),
        Index("idx_assume_role_active_enabled", "is_active", "enabled"),
    )


class EventSyncConfiguration(Base):
    __tablename__ = "event_sync_configuration"

    id = Column(Integer, primary_key=True, autoincrement=True)
    account_id = Column(String(20), nullable=False, index=True)
    region = Column(String(30), nullable=False)
    queue_url = Column(String(512), nullable=False)
    queue_arn = Column(String(512), nullable=False)
    stack_name = Column(String(256), nullable=False)
    stack_id = Column(String(512))
    sync_status = Column("status", String(20), nullable=False, default="deploying", index=True)
    deployed_at = Column(DateTime(timezone=True))
    last_polled_at = Column(DateTime(timezone=True))
    last_event_at = Column(DateTime(timezone=True))
    messages_processed = Column(Integer, default=0)
    events_today = Column(Integer, default=0)
    events_today_reset_at = Column(DateTime(timezone=True))
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("idx_event_sync_status", "status"),
        Index("idx_event_sync_account_region", "account_id", "region"),
        Index("idx_event_sync_last_polled", "last_polled_at"),
    )


class NotificationEvent(Base):
    __tablename__ = "notification_events"

    id = uuid_column(primary_key=True)
    source = Column(String(100), nullable=False, index=True)
    event_key = Column(String(255), nullable=False, index=True)
    severity = Column(String(50), nullable=False, default="info")
    title = Column(String(255), nullable=False)
    message = Column(Text)
    payload = Column(JSON)
    notification_sent = Column(Boolean, default=False)
    notification_error = Column(Text)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    sent_at = Column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("source", "event_key", name="uq_notification_source_key"),
        Index("idx_notification_events_source_created", "source", "created_at"),
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    source = Column(String(32), nullable=False, default="bluearch", index=True)
    status = Column(String(20), nullable=False, default="pending", index=True)
    progress = Column(Integer, default=0)
    progress_message = Column(Text)
    progress_data = Column(JSON)
    message = Column(Text)
    result = Column(JSON)
    error = Column(Text)
    services = Column(JSON)
    regions = Column(JSON)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    started_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))

    __table_args__ = (
        Index("idx_scan_job_status_created", "status", "created_at"),
    )


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = uuid_column(primary_key=True)
    scan_mode = Column(String(20), nullable=False)
    collected_by = Column(String(50), nullable=False)
    started_at = Column(DateTime(timezone=True), default=func.now())
    completed_at = Column(DateTime(timezone=True))
    status = Column(String(20), nullable=False, default="running")
    accounts_scanned = Column(Integer, default=0)
    regions_scanned = Column(Integer, default=0)
    resources_found = Column(Integer, default=0)
    error_message = Column(Text)


class PermissionCache(Base):
    __tablename__ = "permission_cache"

    account_id = Column(String(12), nullable=False, primary_key=True)
    user_arn = Column(String(256), nullable=False, primary_key=True)
    action = Column(String(128), nullable=False, primary_key=True)
    granted = Column(Boolean, nullable=False)
    checked_at = Column(DateTime(timezone=True), nullable=False, default=func.now())


class PermissionTier(Base):
    __tablename__ = "permission_tier"

    account_id = Column(String(12), nullable=False, primary_key=True)
    user_arn = Column(String(256), nullable=False, primary_key=True)
    tier = Column(String(50), nullable=False)
    features_json = Column(JSON, nullable=False)
    checked_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False)


class ResourceRelationship(Base):
    __tablename__ = "resource_relationships"

    id = uuid_column(primary_key=True)
    source_arn = Column(String(1024), nullable=False, index=True)
    target_arn = Column(String(1024), nullable=False, index=True)
    relationship_type = Column(String(50), nullable=False)
    source_type = Column(String(100))
    target_type = Column(String(100))
    region = Column(String(50))
    account_id = Column(String(12))
    metadata_json = Column("metadata", JSON)
    discovered_at = Column(DateTime(timezone=True), default=func.now())
    last_seen_at = Column(DateTime(timezone=True), default=func.now())

    __table_args__ = (
        Index("idx_rel_source", "source_arn"),
        Index("idx_rel_target", "target_arn"),
        Index("idx_rel_type", "relationship_type"),
    )


class SystemExecution(Base):
    __tablename__ = "system_executions"

    id = uuid_column(primary_key=True)
    task_name = Column(String(100), nullable=False, index=True)
    task_type = Column(String(50), nullable=False, index=True)
    last_execution_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), index=True)
    execution_status = Column(String(20), nullable=False, default="success", index=True)
    execution_duration_ms = Column(Integer)
    execution_details = Column(JSON)
    error_message = Column(Text)
    resources_processed = Column(Integer, default=0)
    triggered_by = Column(String(100))
    execution_context = Column(JSON)

    __table_args__ = (
        Index("idx_task_name_execution", "task_name", "last_execution_at"),
        Index("idx_task_type_status", "task_type", "execution_status"),
        Index("idx_execution_status_time", "execution_status", "last_execution_at"),
    )


class Recommendation(Base):
    __tablename__ = "recommendations"

    id = uuid_column(primary_key=True)
    unique_id = Column(String(64), nullable=False, unique=True, index=True)
    recommendation_type = Column(String(100), nullable=False, index=True)
    region_name = Column(String(50), nullable=False, index=True)
    account_id = Column(String(12), nullable=False, index=True)
    account_name = Column(String(256))
    last_updated = Column(DateTime(timezone=True), default=func.now())
    attributes = Column(JSON)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True)

    __table_args__ = (
        Index("idx_rec_type_account", "recommendation_type", "account_id"),
        Index("idx_rec_region", "region_name"),
    )


class RecommendationNote(Base):
    __tablename__ = "recommendation_notes"

    id = uuid_column(primary_key=True)
    recommendation_id = Column(String(36), ForeignKey("recommendations.id", ondelete="CASCADE"), nullable=False, index=True)
    body = Column(Text, nullable=False)
    author = Column(String(255))
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("idx_rec_note_rec_created", "recommendation_id", "created_at"),
    )


class AlarmConfiguration(Base):
    __tablename__ = "alarm_configurations"

    id = uuid_column(primary_key=True)
    recommendation_type = Column(String(100), nullable=False, unique=True, index=True)
    enabled = Column(Boolean, default=False)
    threshold = Column(Integer, default=1)
    alarm_name = Column(String(256))
    last_triggered_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())


class Alarm(Base):
    __tablename__ = "alarms"

    id = uuid_column(primary_key=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    trigger_type = Column(String(20), nullable=False, default="recommendation")
    recommendation_types = Column(JSON, default=list)
    misconfig_ids = Column(JSON, default=list)
    resource_types = Column(JSON, default=list)
    account_ids = Column(JSON, default=list)
    regions = Column(JSON, default=list)
    severity_filter = Column(String(50))
    threshold = Column(Integer, nullable=False, default=1)
    notification_targets = Column(JSON, default=list)
    enabled = Column(Boolean, default=True, nullable=False)
    last_evaluated_at = Column(DateTime(timezone=True))
    last_triggered_at = Column(DateTime(timezone=True))
    last_match_count = Column(Integer, default=0)
    trigger_count = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    created_by = Column(String(256))


class AlarmEvent(Base):
    __tablename__ = "alarm_events"

    id = uuid_column(primary_key=True)
    alarm_id = Column(String(36), ForeignKey("alarms.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_at = Column(DateTime(timezone=True), default=func.now(), nullable=False)
    match_count = Column(Integer, nullable=False)
    match_sample = Column(JSON)
    notification_sent = Column(Boolean, default=False)
    notification_error = Column(Text)

    __table_args__ = (
        Index("ix_alarm_events_alarm_triggered", "alarm_id", "triggered_at"),
    )


class RemediationLog(Base):
    __tablename__ = "remediation_logs"

    id = uuid_column(primary_key=True)
    recommendation_id = Column(String(36), ForeignKey("recommendations.id"), nullable=True)
    recommendation_type = Column(String(100), nullable=False)
    resource_arn = Column(String(1024))
    account_id = Column(String(12), nullable=False)
    region = Column(String(50), nullable=False)
    action = Column(String(100), nullable=False)
    status = Column(String(50), nullable=False)
    error_message = Column(Text)
    executed_at = Column(DateTime(timezone=True), default=func.now())
    executed_by = Column(String(256))

    __table_args__ = (
        Index("idx_remediation_type_status", "recommendation_type", "status"),
        Index("idx_remediation_account", "account_id"),
    )


class MisconfigPolicy(Base):
    __tablename__ = "misconfig_policies"

    id = uuid_column(primary_key=True)
    name = Column(String(255), nullable=False, unique=True, index=True)
    description = Column(Text)
    resource_types = Column(JSON)
    misconfig_ids = Column(JSON)
    risk_types = Column(JSON)
    min_risk_value = Column(Integer, default=0)
    exclude_patterns = Column(JSON)
    enabled = Column(Boolean, default=True, index=True)
    priority = Column(Integer, default=100, index=True)
    resources_flagged = Column(Integer, default=0)
    last_scanned_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("idx_misconfig_policy_enabled_priority", "enabled", "priority"),
    )


class MisconfigFinding(Base):
    __tablename__ = "misconfig_findings"

    id = uuid_column(primary_key=True)
    policy_id = Column(String(36), ForeignKey("misconfig_policies.id"), index=True)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True, index=True)
    misconfig_id = Column(String(36), index=True)
    status = Column(String(20), default="open", index=True)
    risk_type = Column(String(50), index=True)
    risk_value = Column(Integer, default=0)
    scenario = Column(Text)
    recommendation = Column(Text)
    resource_arn = Column(String(1024))
    resource_type = Column(String(100))
    service_name = Column(String(50))
    evaluation_tier = Column(String(20), default="advisory")
    evaluation_details = Column(Text)
    detected_at = Column(DateTime(timezone=True), default=func.now())
    acknowledged_at = Column(DateTime(timezone=True))
    resolved_at = Column(DateTime(timezone=True))
    acknowledged_by = Column(String(255))

    __table_args__ = (
        Index("idx_misconfig_finding_policy_status", "policy_id", "status"),
        Index("idx_misconfig_finding_risk", "risk_type", "risk_value"),
        Index("idx_misconfig_finding_resource", "resource_id", "status"),
    )


class ChatConversation(Base):
    __tablename__ = "chat_conversations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String(256), nullable=False)
    model = Column(String(20), default="auto")
    message_count = Column(Integer, default=0)
    total_input_tokens = Column(Integer, default=0)
    total_output_tokens = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now())


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    conversation_id = Column(String(36), ForeignKey("chat_conversations.id"), nullable=False, index=True)
    role = Column(String(10), nullable=False)
    content = Column(Text, nullable=False)
    tool_calls = Column(Text, nullable=True)
    tokens = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())


class LogScan(Base):
    __tablename__ = "log_scans"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), index=True)
    region = Column(String(32), index=True)
    log_groups_scanned = Column(Integer, default=0)
    findings_count = Column(Integer, default=0)
    time_window_hours = Column(Integer, default=24)
    started_at = Column(DateTime(timezone=True), default=func.now())
    completed_at = Column(DateTime(timezone=True))
    status = Column(String(20), default="running", index=True)
    error_message = Column(Text)

    __table_args__ = (
        Index("idx_log_scan_account_region", "account_id", "region"),
        Index("idx_log_scan_status_started", "status", "started_at"),
    )


class LogFinding(Base):
    __tablename__ = "log_findings"

    id = uuid_column(primary_key=True)
    scan_id = Column(String(36), ForeignKey("log_scans.id"), index=True)
    log_group_name = Column(String(512), index=True)
    error_pattern = Column(String(512), index=True)
    severity = Column(String(20), index=True)
    occurrence_count = Column(Integer, default=0)
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True))
    sample_message = Column(Text)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True, index=True)
    resource_type = Column(String(100))
    service_name = Column(String(50))
    link_status = Column(String(20), default="unlinked", index=True)
    status = Column(String(20), default="open", index=True)
    ai_analysis = Column(Text)
    ai_analyzed_at = Column(DateTime(timezone=True))
    detected_at = Column(DateTime(timezone=True), default=func.now())

    __table_args__ = (
        Index("idx_log_finding_scan_severity", "scan_id", "severity"),
        Index("idx_log_finding_resource_status", "resource_id", "status"),
        Index("idx_log_finding_link_severity", "link_status", "severity"),
    )


class TaggingRule(Base):
    __tablename__ = "tagging_rules"

    id = uuid_column(primary_key=True)
    name = Column(String(255), nullable=False, unique=True, index=True)
    description = Column(Text)
    resource_types = array_column(nullable=False)
    conditions = Column(JSON, nullable=False)
    tag_templates = Column(JSON, nullable=False)
    priority = Column(Integer, default=100, index=True)
    enabled = Column(Boolean, default=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("idx_enabled_priority", "enabled", "priority"),
    )


class TaggingExecution(Base):
    __tablename__ = "tagging_executions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    execution_type = Column(String(50), nullable=False, index=True)
    description = Column(Text)
    initiated_by = Column(String(256), nullable=False)
    initiated_via = Column(String(50))
    started_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    completed_at = Column(DateTime(timezone=True))
    status = Column(String(50), nullable=False, default="pending", index=True)
    total_resources = Column(Integer, default=0)
    successful_operations = Column(Integer, default=0)
    failed_operations = Column(Integer, default=0)
    rollback_enabled = Column(Boolean, default=True, nullable=False)
    rollback_window_hours = Column(Integer, default=24)
    parent_execution_id = Column(Integer, ForeignKey("tagging_executions.id"), nullable=True)
    rolled_back_at = Column(DateTime(timezone=True))
    rolled_back_by = Column(String(256))
    metadata_json = Column("metadata", JSON)

    __table_args__ = (
        Index("idx_execution_type_status", "execution_type", "status"),
        Index("idx_started_at", "started_at"),
        Index("idx_initiated_by", "initiated_by"),
        Index("idx_parent_execution", "parent_execution_id"),
    )


class TaggingAuditLog(Base):
    __tablename__ = "tagging_audit_log"

    id = uuid_column(primary_key=True)
    resource_arn = Column(String(1024), nullable=False, index=True)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True)
    execution_id = Column(Integer, ForeignKey("tagging_executions.id"), nullable=True, index=True)
    operation = Column(String(50), nullable=False, index=True)
    rule_id = Column(String(36), ForeignKey("tagging_rules.id"), nullable=True)
    is_rollback = Column(Boolean, default=False, nullable=False)
    old_tags = Column(JSON)
    new_tags = Column(JSON)
    principal_info = Column(JSON)
    cloudtrail_event_id = Column(String(100), index=True)
    success = Column(Boolean, nullable=False, index=True)
    error_message = Column(Text)
    executed_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (
        Index("idx_resource_arn_executed_at", "resource_arn", "executed_at"),
        Index("idx_rule_executed_at", "rule_id", "executed_at"),
        Index("idx_operation_success", "operation", "success"),
        Index("idx_cloudtrail_event", "cloudtrail_event_id"),
        Index("idx_execution_id", "execution_id"),
        Index("idx_is_rollback", "is_rollback"),
    )


class ResourceMapping(Base):
    __tablename__ = "resource_mappings"

    id = uuid_column(primary_key=True)
    service_name = Column(String(50), nullable=False, index=True)
    resource_type = Column(String(100), nullable=False, index=True)
    event_name = Column(String(100), nullable=False, index=True)
    event_source = Column(String(100), nullable=False, index=True)
    resource_arn_template = Column(String(500))
    resource_id_path = Column(String(200))
    enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("idx_event_source_name", "event_source", "event_name"),
        Index("idx_service_resource_type", "service_name", "resource_type"),
        Index("idx_enabled_service", "enabled", "service_name"),
    )


class CacheMetadata(Base):
    __tablename__ = "cache_metadata"

    id = uuid_column(primary_key=True)
    cache_key = Column(String(500), nullable=False, unique=True, index=True)
    cache_type = Column(String(50), nullable=False, index=True)
    service_name = Column(String(50), index=True)
    region = Column(String(50), index=True)
    resource_type = Column(String(100), index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    last_accessed_at = Column(DateTime(timezone=True), default=func.now())
    hit_count = Column(Integer, default=0)
    size_bytes = Column(Integer)

    __table_args__ = (
        Index("idx_cache_type_expires", "cache_type", "expires_at"),
        Index("idx_service_region_type", "service_name", "region", "resource_type"),
        Index("idx_expires_accessed", "expires_at", "last_accessed_at"),
    )


class WorkerStatus(Base):
    __tablename__ = "worker_status"

    id = uuid_column(primary_key=True)
    worker_id = Column(String(100), nullable=False, unique=True, index=True)
    worker_type = Column(String(50), nullable=False, index=True)
    hostname = Column(String(100), nullable=False)
    status = Column(String(20), nullable=False, index=True)
    current_task = Column(String(200))
    last_heartbeat = Column(DateTime(timezone=True), nullable=False, default=func.now())
    tasks_processed = Column(Integer, default=0)
    tasks_failed = Column(Integer, default=0)
    avg_task_duration = Column(Integer)
    started_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    process_id = Column(Integer)
    memory_usage_mb = Column(Integer)
    cpu_usage_percent = Column(Integer)

    __table_args__ = (
        Index("idx_worker_type_status", "worker_type", "status"),
        Index("idx_last_heartbeat", "last_heartbeat"),
        Index("idx_status_heartbeat", "status", "last_heartbeat"),
    )


class CloudWatchAlarm(Base):
    __tablename__ = "cloudwatch_alarms"

    id = uuid_column(primary_key=True)
    alarm_name = Column(String(255), nullable=False, index=True)
    alarm_arn = Column(String(1024), unique=True, index=True)
    target_resource_arn = Column(String(1024), nullable=False, index=True)
    target_resource_type = Column(String(100), nullable=False, index=True)
    target_service = Column(String(50), nullable=False, index=True)
    region = Column(String(50), nullable=False, index=True)
    account_id = Column(String(12), nullable=False, index=True)
    alarm_type = Column(String(50), nullable=False, index=True)
    metric_name = Column(String(255), nullable=False)
    namespace = Column(String(255), nullable=False)
    statistic = Column(String(50), nullable=False)
    period = Column(Integer, nullable=False)
    evaluation_periods = Column(Integer, nullable=False)
    threshold = Column(String(50), nullable=False)
    comparison_operator = Column(String(50), nullable=False)
    treat_missing_data = Column(String(50), default="missing")
    alarm_actions = Column(JSON)
    ok_actions = Column(JSON)
    insufficient_data_actions = Column(JSON)
    current_state = Column(String(50), default="UNKNOWN", index=True)
    state_reason = Column(Text)
    state_updated_at = Column(DateTime(timezone=True))
    alarm_tags = Column(JSON)
    created_by = Column(String(256), nullable=False)
    created_via = Column(String(50), default="cli")
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    synced_with_aws = Column(Boolean, default=True)
    last_synced_at = Column(DateTime(timezone=True))
    aws_exists = Column(Boolean, default=True)

    __table_args__ = (
        Index("idx_alarm_target_resource", "target_resource_arn"),
        Index("idx_alarm_type_service", "alarm_type", "target_service"),
        Index("idx_alarm_region_account", "region", "account_id"),
        Index("idx_alarm_state", "current_state"),
        Index("idx_alarm_created_by", "created_by"),
        Index("idx_alarm_aws_exists", "aws_exists"),
    )


class AlarmAuditLog(Base):
    __tablename__ = "alarm_audit_log"

    id = uuid_column(primary_key=True)
    alarm_id = Column(String(36), ForeignKey("cloudwatch_alarms.id"), nullable=True)
    alarm_name = Column(String(255), nullable=False, index=True)
    alarm_arn = Column(String(1024), index=True)
    operation = Column(String(50), nullable=False, index=True)
    operation_details = Column(JSON)
    old_configuration = Column(JSON)
    new_configuration = Column(JSON)
    success = Column(Boolean, nullable=False)
    error_message = Column(Text)
    executed_by = Column(String(256), nullable=False)
    executed_via = Column(String(50))
    executed_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (
        Index("idx_alarm_audit_operation", "operation", "executed_at"),
        Index("idx_alarm_audit_executed_by", "executed_by"),
        Index("idx_alarm_audit_alarm_name", "alarm_name"),
    )


class CURConfiguration(Base):
    __tablename__ = "cur_configurations"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), nullable=False, index=True)
    report_name = Column(String(255), nullable=False)
    s3_bucket = Column(String(255), nullable=False)
    s3_prefix = Column(String(500))
    athena_database = Column(String(255), nullable=False)
    athena_table = Column(String(255), nullable=False)
    athena_workgroup = Column(String(255), default="primary")
    region = Column(String(50), nullable=False, default="us-east-1")
    status = Column(String(50), default="active", index=True)
    last_data_date = Column(DateTime(timezone=True))
    setup_stack_id = Column(String(500))
    setup_error = Column(Text)
    last_validated_at = Column(DateTime(timezone=True))
    validation_status = Column(String(50))
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index("idx_cur_account_status", "account_id", "status"),
        Index("idx_cur_updated", "updated_at"),
    )


class CostBaseline(Base):
    __tablename__ = "cost_baselines"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), nullable=False, index=True)
    tag_key = Column(String(255), nullable=False, index=True)
    tag_value = Column(String(255), nullable=False, index=True)
    period_type = Column(String(20), nullable=False)
    period_start = Column(DateTime(timezone=True), nullable=False)
    period_end = Column(DateTime(timezone=True), nullable=False)
    total_cost = Column(String(50), nullable=False)
    blended_cost = Column(String(50))
    unblended_cost = Column(String(50))
    resource_count = Column(Integer, default=0)
    service_breakdown = Column(JSON)
    average_cost = Column(String(50))
    std_deviation = Column(String(50))
    min_cost = Column(String(50))
    max_cost = Column(String(50))
    data_source = Column(String(20), default="cur")
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (
        Index("idx_baseline_tag_period", "tag_key", "tag_value", "period_start"),
        Index("idx_baseline_account_period", "account_id", "period_start"),
        Index("idx_baseline_period_type", "period_type", "period_start"),
    )


class LifecycleNotification(Base):
    __tablename__ = "lifecycle_notifications"

    id = uuid_column(primary_key=True)
    batch_id = Column(String(36), index=True)
    resource_arn = Column(String(1024), nullable=False, index=True)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True)
    notification_type = Column(String(50), nullable=False, index=True)
    channel = Column(String(50), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="pending", index=True)
    message_summary = Column(Text)
    message_details = Column(JSON)
    scheduled_at = Column(DateTime(timezone=True))
    sent_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    delivery_response = Column(JSON)
    error_message = Column(Text)
    retry_count = Column(Integer, default=0)
    expires_at = Column(DateTime(timezone=True))
    days_until_expiry = Column(Integer)

    __table_args__ = (
        Index("idx_notification_batch", "batch_id"),
        Index("idx_notification_resource_type", "resource_arn", "notification_type"),
        Index("idx_notification_status_channel", "status", "channel"),
        Index("idx_notification_created", "created_at"),
        Index("idx_notification_scheduled", "scheduled_at", "status"),
    )


class LifecycleDecision(Base):
    __tablename__ = "lifecycle_decisions"

    id = uuid_column(primary_key=True)
    resource_arn = Column(String(1024), nullable=False, index=True)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True)
    decision_type = Column(String(50), nullable=False, index=True)
    decision_reason = Column(Text)
    previous_state = Column(String(50))
    new_state = Column(String(50))
    previous_expires_at = Column(DateTime(timezone=True))
    new_expires_at = Column(DateTime(timezone=True))
    extension_days = Column(Integer)
    protection_reason = Column(Text)
    protection_expires_at = Column(DateTime(timezone=True))
    decided_by = Column(String(256), nullable=False, index=True)
    decided_via = Column(String(50))
    decided_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    notification_id = Column(String(36), ForeignKey("lifecycle_notifications.id"), nullable=True)
    executed = Column(Boolean, default=False)
    executed_at = Column(DateTime(timezone=True))
    execution_error = Column(Text)
    metadata_json = Column("metadata", JSON)

    __table_args__ = (
        Index("idx_decision_resource_type", "resource_arn", "decision_type"),
        Index("idx_decision_decided_by", "decided_by", "decided_at"),
        Index("idx_decision_type_executed", "decision_type", "executed"),
        Index("idx_decision_decided_at", "decided_at"),
    )


class CostAnomalyAlert(Base):
    __tablename__ = "cost_anomaly_alerts"

    id = uuid_column(primary_key=True)
    account_id = Column(String(12), nullable=False, index=True)
    tag_key = Column(String(255), nullable=False, index=True)
    tag_value = Column(String(255), nullable=False)
    detected_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    anomaly_type = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), default="medium", index=True)
    current_cost = Column(String(50), nullable=False)
    baseline_cost = Column(String(50), nullable=False)
    absolute_change = Column(String(50), nullable=False)
    percent_change = Column(String(50), nullable=False)
    threshold_type = Column(String(50))
    period = Column(String(50))
    period_start = Column(DateTime(timezone=True))
    period_end = Column(DateTime(timezone=True))
    status = Column(String(20), default="open", index=True)
    acknowledged_at = Column(DateTime(timezone=True))
    acknowledged_by = Column(String(256))
    resolved_at = Column(DateTime(timezone=True))
    resolution_note = Column(Text)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (
        Index("idx_anomaly_account_detected", "account_id", "detected_at"),
        Index("idx_anomaly_tag_status", "tag_key", "tag_value", "status"),
        Index("idx_anomaly_severity_status", "severity", "status"),
    )


class ResourceLifecyclePolicy(Base):
    __tablename__ = "resource_lifecycle_policies"

    id = uuid_column(primary_key=True)
    name = Column(String(255), nullable=False, unique=True, index=True)
    description = Column(Text)
    resource_types = array_column(nullable=False)
    conditions = Column(JSON, nullable=False)
    ttl_days = Column(Integer, nullable=False)
    warning_days_before = Column(Integer, default=7)
    actions = Column(JSON, nullable=False)
    priority = Column(Integer, default=100, index=True)
    enabled = Column(Boolean, default=True, nullable=False, index=True)
    auto_apply = Column(Boolean, default=True)
    require_confirmation = Column(Boolean, default=True)
    max_deletions_per_day = Column(Integer, default=50)
    exclude_patterns = Column(JSON)
    warning_schedule = Column(JSON, default=[7, 3, 1])
    grace_period_days = Column(Integer, default=7)
    auto_delete_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now())
    last_applied_at = Column(DateTime(timezone=True))
    resources_affected = Column(Integer, default=0)
    warnings_sent = Column(Integer, default=0)
    deletions_performed = Column(Integer, default=0)

    __table_args__ = (
        Index("idx_policy_enabled_priority", "enabled", "priority"),
        Index("idx_policy_auto_apply", "auto_apply", "enabled"),
        Index("idx_policy_updated", "updated_at"),
    )


class LifecycleAuditLog(Base):
    __tablename__ = "lifecycle_audit_log"

    id = uuid_column(primary_key=True)
    resource_arn = Column(String(1024), nullable=False, index=True)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True)
    policy_id = Column(String(36), ForeignKey("resource_lifecycle_policies.id"), nullable=True)
    operation = Column(String(50), nullable=False, index=True)
    operation_details = Column(JSON)
    old_state = Column(String(50))
    new_state = Column(String(50))
    old_expires_at = Column(DateTime(timezone=True))
    new_expires_at = Column(DateTime(timezone=True))
    success = Column(Boolean, nullable=False, index=True)
    error_message = Column(Text)
    executed_by = Column(String(256))
    executed_at = Column(DateTime(timezone=True), nullable=False, default=func.now())

    __table_args__ = (
        Index("idx_lifecycle_resource_executed", "resource_arn", "executed_at"),
        Index("idx_lifecycle_policy_executed", "policy_id", "executed_at"),
        Index("idx_lifecycle_operation_success", "operation", "success"),
        Index("idx_lifecycle_executed_at", "executed_at"),
    )


class GovernanceMisconfigCatalogItem(Base):
    __tablename__ = "governance_misconfig_catalog"

    id = uuid_column(primary_key=True)
    catalog_id = Column(String(80), nullable=False, unique=True, index=True)
    source_file = Column(String(255), index=True)
    service = Column(String(80), index=True)
    category = Column(String(80), index=True)
    title = Column(String(512), nullable=False)
    severity = Column(String(50), index=True)
    payload = Column(JSON, nullable=False, default=dict)
    imported_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())


class GovernanceExecutableMapping(Base):
    __tablename__ = "governance_executable_mapping"

    id = uuid_column(primary_key=True)
    catalog_id = Column(String(80), nullable=False, unique=True, index=True)
    executable = Column(Boolean, nullable=False, default=False, index=True)
    evaluator_key = Column(String(160), index=True)
    unsupported_reason = Column(Text)
    resource_requirements = Column(JSON)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())


class GovernancePolicy(Base):
    __tablename__ = "governance_policies"

    id = uuid_column(primary_key=True)
    name = Column(String(255), nullable=False, unique=True, index=True)
    description = Column(Text)
    catalog_ids = Column(JSON, nullable=False, default=list)
    enabled = Column(Boolean, default=True, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())


class GovernanceFinding(Base):
    __tablename__ = "governance_findings"

    id = uuid_column(primary_key=True)
    policy_id = Column(String(36), ForeignKey("governance_policies.id"), nullable=True, index=True)
    catalog_id = Column(String(80), nullable=False, index=True)
    resource_arn = Column(String(1024), index=True)
    resource_id = Column(String(36), ForeignKey("resources.id"), nullable=True, index=True)
    status = Column(String(20), nullable=False, default="open", index=True)
    severity = Column(String(50), index=True)
    details = Column(JSON, nullable=False, default=dict)
    detected_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    resolved_at = Column(DateTime(timezone=True))


class CoreStorageRecord(Base):
    __tablename__ = "core_storage_records"

    id = uuid_column(primary_key=True)
    namespace = Column(String(80), nullable=False, index=True)
    collection = Column(String(120), nullable=False, index=True)
    record_key = Column(String(255), nullable=False, index=True)
    payload = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=func.now(), onupdate=func.now())

    __table_args__ = (UniqueConstraint("namespace", "collection", "record_key", name="uq_core_storage_record"),)


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        PATHS.ensure()
        _engine = create_engine(f"sqlite:///{PATHS.db_path}", connect_args={"check_same_thread": False})

        @event.listens_for(_engine, "connect")
        def _configure_sqlite(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        _SessionLocal = sessionmaker(bind=_engine, autocommit=False, autoflush=False)
    return _engine


def initialize_database() -> None:
    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    _ensure_incremental_schema(engine)


def _ensure_incremental_schema(engine) -> None:
    """Apply lightweight SQLite column additions for pre-migration core DBs."""
    with engine.begin() as connection:
        columns = {
            row[1]
            for row in connection.execute(text("PRAGMA table_info(resource_lifecycle_policies)"))
        }
        additions = {
            "warning_schedule": "JSON",
            "grace_period_days": "INTEGER",
            "auto_delete_enabled": "BOOLEAN",
        }
        for column, sql_type in additions.items():
            if column not in columns:
                connection.execute(
                    text(f"ALTER TABLE resource_lifecycle_policies ADD COLUMN {column} {sql_type}")
                )

@contextmanager
def get_session() -> Iterator[Session]:
    initialize_database()
    session = _SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
