"""Core-owned deployed infrastructure status endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import boto3
from botocore.exceptions import ClientError
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field

from .. import __version__
from ..infrastructure_deployer import deploy_cur_stack, update_infrastructure_component
from ..jobs import submit_job
from ..security import require_service_token

router = APIRouter(prefix="/api/v1/infrastructure", tags=["infrastructure"], dependencies=[Depends(require_service_token)])

STACKSET_NAMES = ("BlueArchCLI-CrossAccount-Infrastructure", "TagManagerCLI-CrossAccount-Infrastructure")
MANAGEMENT_STACK_NAMES = (
    "BlueArch-Events-Collector",
    "BlueArchCLI-Management-Account-Resources",
    "TagManagerCLI-Management-Account-Resources",
    "TagManagerCLI-Management-Resources",
)
ASSUME_ROLE_STACK_NAMES = ("BlueArchCLI-Role", "TagManagerCLI-Role")
CUR_STACK_NAMES = ("BlueArchCUR", "TagManagerCUR")
VALID_COMPONENTS = {"cross-account", "management-resources", "assume-role", "cost-reports"}
RESOURCE_GROUP_NAME = "BlueArch-TagManager"


class CurDeployRequest(BaseModel):
    bucket_name: str | None = Field(default=None)
    report_name: str = Field(default="tag-manager-cur")


@router.get("/status")
def status() -> dict[str, Any]:
    stackset = _stackset_info()
    stacks = [
        item
        for item in [
            _stack_info_any(MANAGEMENT_STACK_NAMES, "management", "management-resources"),
            _stack_info_any(ASSUME_ROLE_STACK_NAMES, "assume-role", "assume-role"),
            _stack_info_any(CUR_STACK_NAMES, "cur", "cost-reports", region="us-east-1"),
        ]
        if item
    ]
    stacksets = [stackset] if stackset else []
    healthy_stacks = sum(1 for item in stacks if str(item.get("status", "")).endswith("_COMPLETE"))
    failed_stacks = sum(1 for item in stacks if "FAILED" in str(item.get("status", "")))
    healthy_stacksets = sum(1 for item in stacksets if item.get("failed_count", 0) == 0)
    total_units = len(stacks) + len(stacksets)
    failed_units = failed_stacks + sum(1 for item in stacksets if item.get("failed_count", 0) > 0)
    health = {
        "total_stacksets": len(stacksets),
        "total_instances": sum(item.get("instance_count", 0) for item in stacksets),
        "total_stacks": len(stacks),
        "healthy": healthy_stacks + healthy_stacksets,
        "degraded": 0,
        "failed": failed_units,
        "overall_status": "healthy" if total_units and failed_units == 0 else ("not_deployed" if total_units == 0 else "degraded"),
    }
    account = _account_info()
    return {
        "health": health,
        "stacksets": stacksets,
        "stacks": stacks,
        "resource_group": _resource_group_status(),
        "account_id": account.get("account_id"),
        "organization_id": account.get("organization_id"),
        "region": account.get("region"),
        "local_version": __version__,
    }


@router.post("/stacks/{component}/update", dependencies=[Depends(require_service_token)])
def update_stack(component: str, background_tasks: BackgroundTasks):
    if component not in VALID_COMPONENTS:
        raise HTTPException(status_code=400, detail=f"Unknown component: {component}")
    return submit_job(
        background_tasks,
        job_type=f"infra_update_{component}",
        message=f"Updating {component}",
        runner=lambda job: update_infrastructure_component(job, component),
    )


@router.post("/stacks/cost-reports/deploy", dependencies=[Depends(require_service_token)])
@router.post("/cur-stack/deploy", dependencies=[Depends(require_service_token)])
def deploy_cur_stack_endpoint(request: CurDeployRequest, background_tasks: BackgroundTasks):
    return submit_job(
        background_tasks,
        job_type="cur_deploy",
        message="Deploying CUR stack",
        runner=lambda job: deploy_cur_stack(
            job,
            bucket_name=request.bucket_name,
            report_name=request.report_name,
        ),
    )


@router.post("/resource-group/create", dependencies=[Depends(require_service_token)])
def create_resource_group() -> dict[str, Any]:
    """Create or update the shared Resource Group used by setup dashboards."""
    client = boto3.client("resource-groups")
    query = {
        "ResourceTypeFilters": ["AWS::AllSupported"],
        "TagFilters": [
            {
                "Key": "bluearch:product",
                "Values": ["tag-manager", "bluearch", "governance-hub"],
            }
        ],
    }
    resource_query = {"Type": "TAG_FILTERS_1_0", "Query": _json_dumps(query)}
    status_info = _resource_group_status()
    if status_info.get("exists"):
        client.update_group_query(GroupName=RESOURCE_GROUP_NAME, ResourceQuery=resource_query)
    else:
        client.create_group(
            Name=RESOURCE_GROUP_NAME,
            Description="AWS resources managed by BlueArch products",
            ResourceQuery=resource_query,
            Tags={
                "bluearch:product": "core",
                "bluearch:managed-by": "bluearch-core",
            },
        )
    return _resource_group_status()


@router.post("/resource-group/delete", dependencies=[Depends(require_service_token)])
def delete_resource_group() -> dict[str, Any]:
    client = boto3.client("resource-groups")
    try:
        client.delete_group(GroupName=RESOURCE_GROUP_NAME)
        return {"success": True, "message": f"{RESOURCE_GROUP_NAME} deletion initiated"}
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code in {"NotFoundException", "BadRequestException"}:
            return {"success": False, "message": "Resource Group does not exist"}
        raise


@router.post("/cur-stack/delete", dependencies=[Depends(require_service_token)])
def delete_cur_stack() -> dict[str, Any]:
    cf = boto3.client("cloudformation", region_name="us-east-1")
    for stack_name in CUR_STACK_NAMES:
        try:
            cf.delete_stack(StackName=stack_name)
            return {"success": True, "message": f"{stack_name} deletion initiated"}
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ValidationError":
                continue
            raise
    return {"success": False, "message": "CUR stack does not exist"}


def _stackset_info() -> dict[str, Any] | None:
    try:
        cf = boto3.client("cloudformation")
        for stackset_name in STACKSET_NAMES:
            try:
                response = cf.describe_stack_set(StackSetName=stackset_name)
                break
            except ClientError:
                response = None
        if not response:
            return None
        stackset = response["StackSet"]
        if stackset.get("Status") == "DELETED":
            return None
        instance_count = healthy = failed = 0
        try:
            paginator = cf.get_paginator("list_stack_instances")
            for page in paginator.paginate(StackSetName=stackset["StackSetName"]):
                for item in page.get("Summaries", []):
                    instance_count += 1
                    status_value = item.get("Status")
                    if status_value == "CURRENT":
                        healthy += 1
                    elif status_value in {"OUTDATED", "FAILED", "INOPERABLE"}:
                        failed += 1
        except Exception:
            pass
        component = "cross-account"
        version = None
        for tag in stackset.get("Tags", []):
            if tag.get("Key") == "bluearch:component":
                component = tag.get("Value") or component
            if tag.get("Key") == "bluearch:version":
                version = tag.get("Value")
        return {
            "name": stackset["StackSetName"],
            "component": component,
            "status": stackset.get("Status", "UNKNOWN"),
            "instance_count": instance_count,
            "healthy_count": healthy,
            "failed_count": failed,
            "version": version,
        }
    except Exception:
        return None


def _resource_group_status() -> dict[str, Any]:
    result = {"exists": False, "name": RESOURCE_GROUP_NAME, "arn": None, "resource_count": 0, "error": None}
    try:
        client = boto3.client("resource-groups")
        response = client.get_group(GroupName=RESOURCE_GROUP_NAME)
        result["exists"] = True
        result["arn"] = response.get("Group", {}).get("GroupArn")
        try:
            paginator = client.get_paginator("list_group_resources")
            for page in paginator.paginate(GroupName=RESOURCE_GROUP_NAME):
                result["resource_count"] += len(page.get("ResourceIdentifiers", [])) + len(page.get("Resources", []))
        except Exception:
            pass
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code")
        if code not in {"NotFoundException", "BadRequestException"}:
            result["error"] = f"{code}: {exc.response.get('Error', {}).get('Message', str(exc))}"
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result


def _json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, separators=(",", ":"))


def _stack_info_any(
    names: tuple[str, ...],
    stack_type: str,
    component: str,
    region: str | None = None,
    include_outputs: bool = False,
) -> dict[str, Any] | None:
    for name in names:
        info = _stack_info(name, stack_type, component, region, include_outputs)
        if info:
            return info
    return None


def _stack_info(
    name: str,
    stack_type: str,
    component: str,
    region: str | None = None,
    include_outputs: bool = False,
) -> dict[str, Any] | None:
    try:
        cf = boto3.client("cloudformation", region_name=region) if region else boto3.client("cloudformation")
        response = cf.describe_stacks(StackName=name)
        stacks = response.get("Stacks") or []
        if not stacks:
            return None
        stack = stacks[0]
        status_value = stack.get("StackStatus", "UNKNOWN")
        if "DELETE_COMPLETE" in status_value:
            return None
        version = None
        for tag in stack.get("Tags", []):
            if tag.get("Key") == "bluearch:version":
                version = tag.get("Value")
                break
        last_updated = stack.get("LastUpdatedTime") or stack.get("CreationTime")
        if isinstance(last_updated, datetime):
            last_updated = last_updated.isoformat()
        data = {
            "stack_name": name,
            "stack_type": stack_type,
            "component": component,
            "status": status_value,
            "region": region or _session_region(),
            "last_updated": last_updated,
            "version": version,
        }
        if include_outputs:
            data["outputs"] = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
        return data
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ValidationError":
            return None
        return None
    except Exception:
        return None


def _account_info() -> dict[str, Any]:
    result = {"account_id": None, "organization_id": None, "region": _session_region()}
    try:
        result["account_id"] = boto3.client("sts").get_caller_identity().get("Account")
    except Exception:
        pass
    try:
        result["organization_id"] = boto3.client("organizations").describe_organization().get("Organization", {}).get("Id")
    except Exception:
        pass
    return result


def _session_region() -> str:
    try:
        return boto3.session.Session().region_name or ""
    except Exception:
        return ""
