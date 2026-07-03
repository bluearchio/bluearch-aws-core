"""Core-owned assume-role configuration status endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import boto3
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field

from ..database import AssumeRoleConfiguration, get_session
from ..infrastructure_deployer import deploy_assume_role, disable_assume_role
from ..jobs import submit_job
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/assume-role", tags=["assume-role"], dependencies=[Depends(require_service_token)])

STACK_NAMES = ("BlueArchCLI-Role", "TagManagerCLI-Role")


class AssumeRoleDeployRequest(BaseModel):
    trust_mode: str = Field(default="CurrentUser")
    specific_arn: str | None = None
    external_id: str | None = None
    role_name: str = Field(default="BlueArchCLIRole")


class AssumeRoleDisableRequest(BaseModel):
    delete_stack: bool = False


class AddAssumeRoleRequest(BaseModel):
    account_id: str
    role_name: str = Field(default="BlueArchCLIRole")
    external_id: str | None = None
    alias: str | None = None
    enabled: bool = True


@router.get("/status")
def status() -> dict[str, Any]:
    result = {
        "configured": False,
        "enabled": False,
        "role_arn": None,
        "role_name": None,
        "account_id": None,
        "external_id_configured": False,
        "last_used_at": None,
        "stack_exists": False,
        "stack_status": None,
    }
    with get_session() as session:
        config = (
            session.query(AssumeRoleConfiguration)
            .filter(AssumeRoleConfiguration.is_active == True, AssumeRoleConfiguration.enabled == True)
            .first()
        ) or session.query(AssumeRoleConfiguration).first()
        if config:
            result.update(
                {
                    "configured": True,
                    "enabled": bool(config.enabled and config.is_active),
                    "role_arn": config.role_arn,
                    "role_name": config.role_name,
                    "account_id": config.account_id,
                    "external_id_configured": bool(config.external_id),
                    "last_used_at": config.last_used_at,
                }
            )
    result.update(_stack_status())
    return result


@router.get("/configs")
def configs() -> list[dict[str, Any]]:
    with get_session() as session:
        rows = session.query(AssumeRoleConfiguration).order_by(AssumeRoleConfiguration.created_at.desc()).all()
        return [_config_dict(row) for row in rows]


@router.post("/add", dependencies=[Depends(require_service_token)])
def add_config(request: AddAssumeRoleRequest) -> dict[str, Any]:
    if not request.account_id.isdigit() or len(request.account_id) != 12:
        raise HTTPException(status_code=400, detail="Account ID must be a 12-digit number")

    with get_session() as session:
        existing = (
            session.query(AssumeRoleConfiguration)
            .filter_by(account_id=request.account_id, role_name=request.role_name)
            .first()
        )
        if existing:
            raise HTTPException(
                status_code=409,
                detail=f"Configuration for account {request.account_id} already exists",
            )

        now = datetime.now(timezone.utc)
        row = AssumeRoleConfiguration(
            id=str(uuid.uuid4()),
            account_id=request.account_id,
            role_arn=f"arn:aws:iam::{request.account_id}:role/{request.role_name}",
            role_name=request.role_name,
            external_id=request.external_id,
            alias=request.alias,
            enabled=request.enabled,
            is_active=False,
            created_at=now,
            updated_at=now,
        )
        session.add(row)
        session.flush()
        return _config_dict(row)


@router.delete("/{config_id}", dependencies=[Depends(require_service_token)])
def delete_config(config_id: str) -> dict[str, Any]:
    with get_session() as session:
        row = session.query(AssumeRoleConfiguration).filter_by(id=config_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Configuration not found")
        session.delete(row)
    return {"deleted": True}


@router.post("/test/{config_id}", dependencies=[Depends(require_service_token)])
def test_config(config_id: str) -> dict[str, Any]:
    with get_session() as session:
        row = session.query(AssumeRoleConfiguration).filter_by(id=config_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Configuration not found")
        role_arn = row.role_arn
        account_id = row.account_id
        external_id = row.external_id

    kwargs = {"RoleArn": role_arn, "RoleSessionName": "bluearch-core-test", "DurationSeconds": 900}
    if external_id:
        kwargs["ExternalId"] = external_id
    try:
        response = boto3.client("sts").assume_role(**kwargs)
        assumed_identity = response.get("AssumedRoleUser", {}).get("Arn")
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "account_id": account_id, "role_arn": role_arn, "error": str(exc)}

    now = datetime.now(timezone.utc)
    with get_session() as session:
        session.query(AssumeRoleConfiguration).filter(AssumeRoleConfiguration.is_active == True).update({"is_active": False})
        row = session.query(AssumeRoleConfiguration).filter_by(id=config_id).first()
        if row:
            row.is_active = True
            row.enabled = True
            row.last_used_at = now
            row.updated_at = now
    return {
        "success": True,
        "account_id": account_id,
        "role_arn": role_arn,
        "assumed_identity": assumed_identity,
    }


@router.post("/deploy", dependencies=[Depends(require_service_token)])
def deploy_role(request: AssumeRoleDeployRequest, background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="assume_role_deploy",
        message=f"Deploying {request.role_name} with {request.trust_mode} trust mode",
        runner=lambda job: deploy_assume_role(
            job,
            trust_mode=request.trust_mode,
            specific_arn=request.specific_arn,
            external_id=request.external_id,
            role_name=request.role_name,
        ),
    )


@router.post("/disable", dependencies=[Depends(require_service_token)])
def disable_role(request: AssumeRoleDisableRequest, background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="assume_role_disable",
        message="Disabling assume-role configuration",
        runner=lambda job: disable_assume_role(job, delete_stack=request.delete_stack),
    )


def _stack_status() -> dict[str, Any]:
    try:
        cf = boto3.client("cloudformation")
        for name in STACK_NAMES:
            try:
                response = cf.describe_stacks(StackName=name)
            except Exception:
                continue
            stacks = response.get("Stacks") or []
            if stacks and stacks[0].get("StackStatus") != "DELETE_COMPLETE":
                return {"stack_exists": True, "stack_status": stacks[0].get("StackStatus")}
    except Exception:
        pass
    return {"stack_exists": False, "stack_status": None}


def _config_dict(row: AssumeRoleConfiguration) -> dict[str, Any]:
    return {
        "id": row.id,
        "account_id": row.account_id,
        "role_arn": row.role_arn,
        "role_name": row.role_name,
        "external_id_configured": bool(row.external_id),
        "is_active": bool(row.is_active),
        "enabled": bool(row.enabled),
        "alias": row.alias,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "last_used_at": row.last_used_at,
    }
