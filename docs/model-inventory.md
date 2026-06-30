# BlueArch Core Model Inventory

This inventory records the first DB ownership pass for `bluearch-core`.

## Source Repos Reviewed

- BlueArch AWS Ops: `bluearch-aws-ops/src/api/database/models.py`
- Tag Manager CLI: `tag-manager-cli/tag_manager_cli/database/models.py`

## Shared Runtime Tables

- `resources`
- `account_status`
- `account_context`
- `assume_role_configurations`
- `event_sync_configuration`
- `notification_events`
- `scan_jobs`
- `scan_history`
- `system_executions`
- `permission_cache`
- `permission_tier`
- `resource_relationships`
- `core_migration_ledger`

## BlueArch Product Tables

- `recommendations`
- `alarm_configurations`
- `alarms`
- `alarm_events`
- `remediation_logs`
- `misconfig_policies`
- `misconfig_findings`
- `chat_conversations`
- `chat_messages`
- `users`

## Tag Manager Product Tables

- `tagging_rules`
- `tagging_executions`
- `tagging_audit_log`
- `resource_mappings`
- `cache_metadata`
- `worker_status`
- `resource_lifecycle_policies`
- `lifecycle_audit_log`

## Governance Hub Tables

- `governance_misconfig_catalog`
- `governance_executable_mapping`
- `governance_policies`
- `governance_findings`

## Type Decisions

- PostgreSQL `UUID` fields from Tag Manager are stored as SQLite-compatible `String(36)`.
- PostgreSQL `ARRAY` fields from Tag Manager are stored as JSON arrays.
- Product-specific method helpers and ORM relationships are not moved yet; this pass focuses on table ownership and migration shape.
- The generic `core_storage_records` table remains as a migration bridge until typed product storage APIs are implemented.
