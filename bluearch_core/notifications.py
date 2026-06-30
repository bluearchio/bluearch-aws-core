"""Local notification recording and CloudFormation template warnings."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from sqlalchemy.exc import IntegrityError

from . import __version__
from .database import NotificationEvent, get_session

log = logging.getLogger(__name__)

CLOUDFORMATION_TARGETS = [
    {
        "kind": "stackset",
        "name": "BlueArchCLI-CrossAccount-Infrastructure",
        "component": "cross-account",
        "template": "cross_account_stack.yaml",
        "setup_url": "/setup/multi-account",
    },
    {
        "kind": "stackset",
        "name": "TagManagerCLI-CrossAccount-Infrastructure",
        "component": "cross-account",
        "template": "cross_account_stack.yaml",
        "setup_url": "/setup/multi-account",
    },
    {
        "kind": "stack",
        "name": "BlueArch-Events-Collector",
        "component": "management-resources",
        "template": "management_account_resources.yaml",
        "setup_url": "/setup/multi-account",
    },
    {
        "kind": "stack",
        "name": "BlueArchCLI-Management-Account-Resources",
        "component": "management-resources",
        "template": "management_account_resources.yaml",
        "setup_url": "/setup/multi-account",
    },
    {
        "kind": "stack",
        "name": "TagManagerCLI-Management-Account-Resources",
        "component": "management-resources",
        "template": "management_account_resources.yaml",
        "setup_url": "/setup/multi-account",
    },
    {
        "kind": "stack",
        "name": "TagManagerCLI-Management-Resources",
        "component": "management-resources",
        "template": "management_account_resources.yaml",
        "setup_url": "/setup/multi-account",
    },
    {
        "kind": "stack",
        "name": "BlueArchCLI-Role",
        "component": "assume-role",
        "template": "single_account_role.yaml",
        "setup_url": "/setup/assume-role",
    },
    {
        "kind": "stack",
        "name": "TagManagerCLI-Role",
        "component": "assume-role",
        "template": "single_account_role.yaml",
        "setup_url": "/setup/assume-role",
    },
    {
        "kind": "stack",
        "name": "BlueArchCUR",
        "component": "cost-reports",
        "template": "cur_stack.yaml",
        "setup_url": "/setup",
        "region": "us-east-1",
    },
    {
        "kind": "stack",
        "name": "TagManagerCUR",
        "component": "cost-reports",
        "template": "cur_stack.yaml",
        "setup_url": "/setup",
        "region": "us-east-1",
    },
]


def record_notification_once(
    *,
    source: str,
    event_key: str,
    severity: str,
    title: str,
    message: str,
    payload: Optional[Dict[str, Any]] = None,
    force: bool = False,
) -> NotificationEvent:
    with get_session() as session:
        existing = (
            session.query(NotificationEvent)
            .filter_by(source=source, event_key=event_key)
            .first()
        )
        if existing and not force:
            existing.severity = severity
            existing.title = title
            existing.message = message
            existing.payload = payload or {}
            existing.notification_sent = False
            existing.notification_error = None
            return existing
        event = existing or NotificationEvent(source=source, event_key=event_key)
        event.severity = severity
        event.title = title
        event.message = message
        event.payload = payload or {}
        event.notification_sent = False
        event.notification_error = None
        if not existing:
            session.add(event)
            try:
                session.flush()
            except IntegrityError:
                session.rollback()
                duplicate = (
                    session.query(NotificationEvent)
                    .filter_by(source=source, event_key=event_key)
                    .first()
                )
                return duplicate
        return event


def refresh_detectors() -> None:
    """Run best-effort local detectors without failing product dashboards."""
    try:
        refresh_cloudformation_template_warnings()
    except Exception as exc:
        log.debug("CloudFormation notification refresh failed: %s", exc, exc_info=True)


def refresh_cloudformation_template_warnings() -> None:
    for target in CLOUDFORMATION_TARGETS:
        deployed = _read_target(target)
        if not deployed:
            continue
        deployed_version = deployed.get("version") or "unknown"
        if deployed_version == "unknown" or _version_tuple(deployed_version) >= _version_tuple(
            __version__
        ):
            continue
        title = f"Update {target['component']} CloudFormation template"
        message = (
            f"{target['name']} is deployed with version {deployed_version}; "
            f"current BlueArch Core template version is {__version__}."
        )
        record_notification_once(
            source="cloudformation-template",
            event_key=f"{target['kind']}:{target['name']}",
            severity="warning",
            title=title,
            message=message,
            payload={
                "kind": target["kind"],
                "component": target["component"],
                "template": target["template"],
                "stack_name": target["name"] if target["kind"] == "stack" else None,
                "stackset_name": target["name"] if target["kind"] == "stackset" else None,
                "deployed_version": deployed_version,
                "current_version": __version__,
                "setup_url": target["setup_url"],
            },
        )


def _read_target(target: Dict[str, Any]) -> Optional[Dict[str, str]]:
    try:
        if target.get("region"):
            client = boto3.client("cloudformation", region_name=target.get("region"))
        else:
            client = boto3.client("cloudformation")
        if target["kind"] == "stackset":
            response = client.describe_stack_set(StackSetName=target["name"])
            stackset = response.get("StackSet", {})
            if stackset.get("Status") == "DELETED":
                return None
            return {"version": _tag_value(stackset.get("Tags", []), "bluearch:version")}
        response = client.describe_stacks(StackName=target["name"])
        stacks = response.get("Stacks", [])
        if not stacks:
            return None
        stack = stacks[0]
        if "DELETE_COMPLETE" in stack.get("StackStatus", ""):
            return None
        return {"version": _tag_value(stack.get("Tags", []), "bluearch:version")}
    except (NoCredentialsError, BotoCoreError):
        return None
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"StackSetNotFoundException", "ValidationError", "AccessDenied", "AccessDeniedException"}:
            return None
        raise


def _tag_value(tags: list[dict], key: str) -> str:
    for tag in tags:
        if tag.get("Key") == key:
            return str(tag.get("Value") or "")
    return ""


def _version_tuple(version: str) -> tuple[int, int, int]:
    cleaned = str(version).lstrip("v").split("-", 1)[0]
    values = []
    for part in cleaned.split(".")[:3]:
        try:
            values.append(int(part))
        except ValueError:
            values.append(0)
    while len(values) < 3:
        values.append(0)
    return tuple(values)
