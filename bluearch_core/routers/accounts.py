"""Core-owned account and StackSet status endpoints."""

from __future__ import annotations

import os
from typing import Any

import boto3
from botocore.exceptions import ClientError
from fastapi import APIRouter, BackgroundTasks, Depends
from pydantic import BaseModel, Field

from ..database import AccountStatus, AssumeRoleConfiguration, get_session
from ..infrastructure_deployer import deploy_cross_account, remove_cross_account, update_cross_account
from ..jobs import submit_job
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/accounts", tags=["accounts"], dependencies=[Depends(require_service_token)])

STACKSET_NAMES = (
    "BlueArchCLI-CrossAccount-Infrastructure",
    "TagManagerCLI-CrossAccount-Infrastructure",
)


class DeployRequest(BaseModel):
    accounts: list[str] | None = Field(default=None)
    organizational_units: list[str] | None = Field(default=None)
    regions: list[str] | None = Field(default=None)
    force_recreate: bool = False


@router.get("")
def list_accounts() -> list[dict[str, Any]]:
    with get_session() as session:
        rows = session.query(AccountStatus).order_by(AccountStatus.account_name, AccountStatus.account_id).all()
        return [_account_dict(row) for row in rows]


@router.get("/validate")
def validate_account() -> dict[str, Any]:
    result: dict[str, Any] = {
        "can_deploy": False,
        "current_account_id": None,
        "organization_id": None,
        "management_account_id": None,
        "is_management_account": False,
        "is_delegated_admin": False,
        "guidance": None,
        "error": None,
    }
    try:
        identity = boto3.client("sts").get_caller_identity()
        result["current_account_id"] = identity.get("Account")
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"Failed to get AWS identity: {exc}"
        return result

    try:
        org = boto3.client("organizations")
        org_info = org.describe_organization()["Organization"]
        result["organization_id"] = org_info.get("Id")
        result["management_account_id"] = org_info.get("MasterAccountId")
        if result["current_account_id"] == result["management_account_id"]:
            result["is_management_account"] = True
            result["can_deploy"] = True
            return result
        delegated = org.list_delegated_administrators(
            ServicePrincipal="member.org.stacksets.cloudformation.amazonaws.com"
        )
        delegated_ids = [item["Id"] for item in delegated.get("DelegatedAdministrators", [])]
        if result["current_account_id"] in delegated_ids:
            result["is_delegated_admin"] = True
            result["can_deploy"] = True
        else:
            result["guidance"] = "Run from the management account or a delegated CloudFormation StackSets admin."
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "AWSOrganizationsNotInUseException":
            result["guidance"] = "AWS Organizations is required for multi-account deployment."
        elif code == "AccessDeniedException":
            result["guidance"] = "organizations:DescribeOrganization access is required."
        else:
            result["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result


@router.get("/status")
def stackset_status() -> dict[str, Any]:
    try:
        cf = boto3.client("cloudformation", region_name=_stackset_region())
    except Exception as exc:  # noqa: BLE001
        return _empty_stackset_status(str(exc))

    response = None
    stackset_name = None
    for candidate in STACKSET_NAMES:
        try:
            response = cf.describe_stack_set(StackSetName=candidate)
            stackset_name = candidate
            break
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "StackSetNotFoundException":
                continue
        except Exception as exc:  # noqa: BLE001
            return _empty_stackset_status(str(exc))
    if not response or not stackset_name:
        return _empty_stackset_status()

    stackset = response["StackSet"]
    if stackset.get("Status") == "DELETED":
        return _empty_stackset_status()
    instances = []
    try:
        paginator = cf.get_paginator("list_stack_instances")
        for page in paginator.paginate(StackSetName=stackset_name):
            for item in page.get("Summaries", []):
                instances.append(
                    {
                        "account_id": item.get("Account", ""),
                        "region": item.get("Region", ""),
                        "status": item.get("Status", "UNKNOWN"),
                        "status_reason": item.get("StatusReason"),
                    }
                )
    except Exception:
        pass
    _sync_account_targets(instances)
    version = None
    for tag in stackset.get("Tags", []):
        if tag.get("Key") == "bluearch:version":
            version = tag.get("Value")
            break
    return {
        "exists": True,
        "status": stackset.get("Status", "UNKNOWN"),
        "status_reason": stackset.get("StatusReason"),
        "template_version": version,
        "instance_count": len(instances),
        "instances": instances,
    }


def _empty_stackset_status(reason: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"exists": False, "instance_count": 0, "instances": []}
    if reason:
        payload["unavailable"] = True
        payload["unavailable_reason"] = reason
    return payload


def _stackset_region() -> str:
    return (
        os.environ.get("BLUEARCH_STACKSET_REGION")
        or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION")
        or boto3.session.Session().region_name
        or "us-east-1"
    )


@router.post("/deploy", dependencies=[Depends(require_service_token)])
def deploy_stackset(request: DeployRequest, background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="multi_account_deploy",
        message="Deploying cross-account infrastructure",
        runner=lambda job: deploy_cross_account(
            job,
            accounts=request.accounts,
            organizational_units=request.organizational_units,
            regions=request.regions,
            force_recreate=request.force_recreate,
        ),
    )


@router.post("/update", dependencies=[Depends(require_service_token)])
def update_stackset(background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="multi_account_update",
        message="Updating cross-account StackSet",
        runner=update_cross_account,
    )


@router.post("/remove", dependencies=[Depends(require_service_token)])
def remove_stackset(background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="multi_account_remove",
        message="Removing cross-account infrastructure",
        runner=remove_cross_account,
    )


def _sync_account_targets(instances: list[dict[str, Any]]) -> None:
    active: dict[str, set[str]] = {}
    for item in instances:
        if item.get("status") == "CURRENT" and item.get("account_id"):
            active.setdefault(item["account_id"], set()).add(item.get("region") or "")
    if not active:
        return
    with get_session() as session:
        for account_id, regions in active.items():
            role_arn = f"arn:aws:iam::{account_id}:role/BlueArchRole"
            account = session.query(AccountStatus).filter_by(account_id=account_id).first()
            if not account:
                account = AccountStatus(account_id=account_id, account_name=account_id)
                session.add(account)
            account.status = "ACTIVE"
            account.enabled_for_discovery = True
            account.enabled_for_tagging = True
            account.role_name = "BlueArchRole"
            account.role_arn = role_arn
            account.regions = sorted(region for region in regions if region)

            config = session.query(AssumeRoleConfiguration).filter_by(account_id=account_id).first()
            if not config:
                config = AssumeRoleConfiguration(account_id=account_id, role_arn=role_arn)
                session.add(config)
            config.role_name = "BlueArchRole"
            config.role_arn = role_arn
            config.enabled = True
            config.is_active = False


def _account_dict(row: AccountStatus) -> dict[str, Any]:
    return {
        "id": row.id,
        "account_id": row.account_id,
        "account_name": row.account_name,
        "account_email": row.account_email,
        "role_arn": row.role_arn,
        "enabled_for_discovery": row.enabled_for_discovery,
        "enabled_for_tagging": row.enabled_for_tagging,
        "access_check_status": row.access_check_status,
        "last_discovery_at": row.last_discovery_at,
        "total_resources_discovered": row.total_resources_discovered or 0,
        "regions": row.regions or [],
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    }
