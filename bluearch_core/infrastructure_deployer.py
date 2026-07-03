"""CloudFormation deployment helpers owned by BlueArch Core."""

from __future__ import annotations

import secrets
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

from . import __version__
from .database import AccountStatus, AssumeRoleConfiguration, EventSyncConfiguration, get_session
from .jobs import CoreJob
from .template_registry import resolve_template

STACKSET_NAME = "BlueArchCLI-CrossAccount-Infrastructure"
STACKSET_NAMES = (STACKSET_NAME, "TagManagerCLI-CrossAccount-Infrastructure")
MANAGEMENT_STACK_NAME = "BlueArch-Events-Collector"
MANAGEMENT_STACK_NAMES = (
    MANAGEMENT_STACK_NAME,
    "BlueArchCLI-Management-Account-Resources",
    "TagManagerCLI-Management-Account-Resources",
    "TagManagerCLI-Management-Resources",
)
ASSUME_ROLE_STACK_NAME = "BlueArchCLI-Role"
ASSUME_ROLE_STACK_NAMES = (ASSUME_ROLE_STACK_NAME, "TagManagerCLI-Role")
CUR_STACK_NAME = "BlueArchCUR"
CUR_STACK_NAMES = (CUR_STACK_NAME, "TagManagerCUR")
CROSS_ACCOUNT_ROLE_NAME = "BlueArchRole"
SINGLE_ACCOUNT_ROLE_NAME = "BlueArchCLIRole"

FAILED_STACK_STATES = {
    "ROLLBACK_COMPLETE",
    "CREATE_FAILED",
    "DELETE_FAILED",
    "UPDATE_ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED",
}


def deploy_cross_account(
    job: CoreJob,
    *,
    accounts: list[str] | None = None,
    organizational_units: list[str] | None = None,
    regions: list[str] | None = None,
    force_recreate: bool = False,
) -> dict[str, Any]:
    cf = boto3.client("cloudformation")
    org = boto3.client("organizations")
    sts = boto3.client("sts")

    job.update_progress(5, "Reading AWS organization context")
    identity = sts.get_caller_identity()
    current_account_id = identity["Account"]
    org_info = org.describe_organization()["Organization"]
    management_account_id = org_info["MasterAccountId"]
    organization_id = org_info["Id"]

    delegated = _is_delegated_admin(org, current_account_id)
    if current_account_id != management_account_id and not delegated:
        raise RuntimeError(
            f"Account {current_account_id} is not the management account "
            f"({management_account_id}) and is not a delegated StackSets admin."
        )

    call_as = "DELEGATED_ADMIN" if delegated else "SELF"
    deploy_regions = regions or [_session_region() or "us-east-1"]
    stackset_name, stackset = _find_stackset(cf)
    stackset_exists = bool(stackset)
    external_id = _stored_external_id(CROSS_ACCOUNT_ROLE_NAME) if stackset_exists else None
    if force_recreate or not external_id:
        external_id = _generate_external_id()

    if force_recreate:
        job.update_progress(12, "Removing existing cross-account infrastructure")
        _delete_stackset_and_instances(cf, org, call_as, job)
        stackset_exists = False
        stackset_name = STACKSET_NAME

    job.update_progress(20, "Creating or updating management account resources")
    _create_or_update_management_stack(cf, external_id, organization_id, job)

    parameters = [
        {"ParameterKey": "ExternalId", "ParameterValue": external_id},
        {"ParameterKey": "OrganizationId", "ParameterValue": organization_id},
        {"ParameterKey": "ManagementAccountId", "ParameterValue": management_account_id},
    ]

    if stackset_exists:
        job.update_progress(35, "Updating cross-account StackSet")
        try:
            response = cf.update_stack_set(
                StackSetName=stackset_name,
                Parameters=parameters,
                Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
                Tags=_infrastructure_tags("cross-account")
                + [
                    {"Key": "Purpose", "Value": "CrossAccountAccess"},
                    {"Key": "OrganizationId", "Value": organization_id},
                ],
                PermissionModel="SERVICE_MANAGED",
                AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": False},
                OperationPreferences=_stackset_preferences(failure_tolerance=10),
                CallAs=call_as,
                **resolve_template("cross_account_stack.yaml"),
            )
            operation_id = response.get("OperationId")
            if operation_id:
                _wait_for_stackset_operation(cf, stackset_name, operation_id, job, 38, 49)
        except ClientError as exc:
            if "No updates are to be performed" not in str(exc):
                raise
    else:
        job.update_progress(35, "Creating cross-account StackSet")
        cf.create_stack_set(
            StackSetName=STACKSET_NAME,
            Description="BlueArch Core cross-account infrastructure",
            Parameters=parameters,
            Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
            Tags=_infrastructure_tags("cross-account")
            + [
                {"Key": "Purpose", "Value": "CrossAccountAccess"},
                {"Key": "OrganizationId", "Value": organization_id},
            ],
            PermissionModel="SERVICE_MANAGED",
            AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": False},
            ManagedExecution={"Active": True},
            CallAs=call_as,
            **resolve_template("cross_account_stack.yaml"),
        )
        stackset_name = STACKSET_NAME

    job.update_progress(50, "Deploying StackSet instances")
    operation_id = _create_or_update_stack_instances(
        cf,
        org,
        stackset_name,
        regions=deploy_regions,
        accounts=accounts,
        organizational_units=organizational_units,
        call_as=call_as,
    )
    deployed_accounts: list[str] = []
    failed_accounts: list[str] = []
    if operation_id:
        deployed_accounts, failed_accounts = _wait_for_stackset_operation(
            cf,
            stackset_name,
            operation_id,
            job,
            55,
            90,
        )

    instances = _list_stack_instances(cf, stackset_name)
    synced = _sync_stackset_scan_targets(instances, external_id, org)
    sync_event_tracking_records()
    return {
        "success": not failed_accounts,
        "deployed_accounts": sorted(set(deployed_accounts)),
        "failed_accounts": sorted(set(failed_accounts)),
        "synced_accounts": synced,
        "regions": deploy_regions,
        "organizational_units": organizational_units or [],
        "external_id": external_id,
        "stackset_name": stackset_name,
    }


def update_cross_account(job: CoreJob) -> dict[str, Any]:
    cf = boto3.client("cloudformation")
    org = boto3.client("organizations")
    stackset_name, stackset = _find_stackset(cf)
    if not stackset:
        raise RuntimeError("Cross-account StackSet was not found")
    call_as = _stackset_call_as(org)
    parameters = [{"ParameterKey": item["ParameterKey"], "UsePreviousValue": True} for item in stackset.get("Parameters", [])]
    job.update_progress(20, "Updating cross-account StackSet")
    try:
        response = cf.update_stack_set(
            StackSetName=stackset_name,
            Parameters=parameters,
            Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
            Tags=_infrastructure_tags("cross-account"),
            PermissionModel="SERVICE_MANAGED",
            AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": False},
            OperationPreferences=_stackset_preferences(failure_tolerance=10),
            CallAs=call_as,
            **resolve_template("cross_account_stack.yaml"),
        )
        operation_id = response.get("OperationId")
        if operation_id:
            _wait_for_stackset_operation(cf, stackset_name, operation_id, job, 40, 95)
    except ClientError as exc:
        if "No updates are to be performed" not in str(exc):
            raise
    sync_event_tracking_records()
    return {"success": True, "component": "cross-account", "stackset_name": stackset_name}


def remove_cross_account(job: CoreJob) -> dict[str, Any]:
    cf = boto3.client("cloudformation")
    org = boto3.client("organizations")
    call_as = _stackset_call_as(org)
    _delete_stackset_and_instances(cf, org, call_as, job)
    with get_session() as session:
        session.query(EventSyncConfiguration).delete()
        session.query(AssumeRoleConfiguration).filter(AssumeRoleConfiguration.role_name == CROSS_ACCOUNT_ROLE_NAME).delete()
        session.query(AccountStatus).delete()
    return {"success": True, "message": "Cross-account infrastructure removed"}


def deploy_assume_role(
    job: CoreJob,
    *,
    trust_mode: str = "CurrentUser",
    specific_arn: str | None = None,
    external_id: str | None = None,
    role_name: str = SINGLE_ACCOUNT_ROLE_NAME,
) -> dict[str, Any]:
    if role_name != SINGLE_ACCOUNT_ROLE_NAME:
        raise RuntimeError(f"single_account_role.yaml creates {SINGLE_ACCOUNT_ROLE_NAME}; requested {role_name}")

    sts = boto3.client("sts")
    cf = boto3.client("cloudformation")
    iam = boto3.client("iam")
    identity = sts.get_caller_identity()
    account_id = identity["Account"]
    deploying_user_arn = identity["Arn"] if trust_mode == "CurrentUser" else ""
    if trust_mode == "AnyPrincipal" and not external_id:
        external_id = _generate_external_id()

    job.update_progress(15, "Checking assume-role stack")
    stack_name, stack = _find_stack(cf, ASSUME_ROLE_STACK_NAMES)
    if stack and stack.get("StackStatus") in FAILED_STACK_STATES:
        job.update_progress(20, f"Deleting failed stack {stack.get('StackStatus')}")
        cf.delete_stack(StackName=stack_name)
        _wait_for_stack_delete(cf, stack_name)
        stack = None
        stack_name = ASSUME_ROLE_STACK_NAME

    parameters = [
        {"ParameterKey": "TrustedPrincipalMode", "ParameterValue": trust_mode},
        {"ParameterKey": "SpecificPrincipalArn", "ParameterValue": specific_arn or ""},
        {"ParameterKey": "DeployingUserArn", "ParameterValue": deploying_user_arn},
        {"ParameterKey": "ExternalId", "ParameterValue": external_id or ""},
    ]

    if stack:
        job.update_progress(30, "Updating assume-role stack")
        try:
            cf.update_stack(
                StackName=stack_name,
                Parameters=parameters,
                Capabilities=["CAPABILITY_NAMED_IAM"],
                Tags=_infrastructure_tags("assume-role"),
                **resolve_template("single_account_role.yaml"),
            )
            _wait_for_stack_update(cf, stack_name)
        except ClientError as exc:
            if "No updates are to be performed" not in str(exc):
                raise
    else:
        job.update_progress(30, "Creating assume-role stack")
        cf.create_stack(
            StackName=ASSUME_ROLE_STACK_NAME,
            Parameters=parameters,
            Capabilities=["CAPABILITY_NAMED_IAM"],
            Tags=_infrastructure_tags("assume-role"),
            OnFailure="DELETE",
            **resolve_template("single_account_role.yaml"),
        )
        stack_name = ASSUME_ROLE_STACK_NAME
        _wait_for_stack_create(cf, stack_name)

    job.update_progress(70, "Verifying role")
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]
    assume_kwargs = {"RoleArn": role_arn, "RoleSessionName": "bluearch-core-deploy-test", "DurationSeconds": 900}
    if external_id:
        assume_kwargs["ExternalId"] = external_id
    sts.assume_role(**assume_kwargs)

    job.update_progress(90, "Saving assume-role configuration")
    with get_session() as session:
        session.query(AssumeRoleConfiguration).filter(AssumeRoleConfiguration.is_active == True).update({"is_active": False})
        existing = (
            session.query(AssumeRoleConfiguration)
            .filter_by(account_id=account_id, role_name=role_name)
            .first()
        )
        if existing:
            existing.role_arn = role_arn
            existing.external_id = external_id
            existing.enabled = True
            existing.is_active = True
            existing.updated_at = datetime.now(timezone.utc)
        else:
            session.add(
                AssumeRoleConfiguration(
                    id=str(uuid.uuid4()),
                    account_id=account_id,
                    role_arn=role_arn,
                    role_name=role_name,
                    external_id=external_id,
                    enabled=True,
                    is_active=True,
                )
            )
    return {"success": True, "role_arn": role_arn, "account_id": account_id, "stack_name": stack_name}


def disable_assume_role(job: CoreJob, *, delete_stack: bool = False) -> dict[str, Any]:
    with get_session() as session:
        updated = (
            session.query(AssumeRoleConfiguration)
            .filter(AssumeRoleConfiguration.is_active == True)
            .update({"enabled": False, "is_active": False})
        )
    if not delete_stack:
        return {"success": True, "message": "Assume role disabled" if updated else "No active configuration found"}

    cf = boto3.client("cloudformation")
    stack_name, stack = _find_stack(cf, ASSUME_ROLE_STACK_NAMES)
    if not stack:
        return {"success": True, "message": "Assume-role stack does not exist"}
    job.update_progress(30, "Deleting assume-role stack")
    cf.delete_stack(StackName=stack_name)
    _wait_for_stack_delete(cf, stack_name)
    return {"success": True, "message": "Assume-role stack deleted"}


def sync_event_tracking_records() -> int:
    try:
        session = boto3.Session()
        mgmt_account = session.client("sts").get_caller_identity()["Account"]
    except Exception:
        return 0

    statuses: list[dict[str, Any]] = []
    statuses.extend(_management_event_status(session, mgmt_account))
    statuses.extend(_stackset_event_statuses(session, mgmt_account))

    updated = 0
    deployed_keys: set[tuple[str, str]] = set()
    with get_session() as db:
        for item in statuses:
            key = (item["account_id"], item["region"])
            deployed_keys.add(key)
            record = db.query(EventSyncConfiguration).filter_by(account_id=key[0], region=key[1]).first()
            status = "active" if item.get("queue_url") else "deploying"
            if item.get("stack_status") not in ("CURRENT", "CREATE_COMPLETE", "UPDATE_COMPLETE"):
                status = "failed" if item.get("error") else "deploying"
            values = {
                "queue_url": item.get("queue_url") or "",
                "queue_arn": item.get("queue_arn") or "",
                "stack_name": item.get("stack_name") or STACKSET_NAME,
                "stack_id": item.get("stack_id") or "",
                "sync_status": status,
                "error_message": item.get("error"),
                "updated_at": datetime.now(timezone.utc),
            }
            if record:
                for field, value in values.items():
                    if value or field in {"sync_status", "error_message", "updated_at"}:
                        setattr(record, field, value)
            else:
                db.add(
                    EventSyncConfiguration(
                        account_id=key[0],
                        region=key[1],
                        deployed_at=datetime.now(timezone.utc),
                        **values,
                    )
                )
            updated += 1

        for record in db.query(EventSyncConfiguration).all():
            if (record.account_id, record.region) not in deployed_keys and record.sync_status != "removing":
                record.sync_status = "removing"
                updated += 1
    return updated


def update_infrastructure_component(job: CoreJob, component: str) -> dict[str, Any]:
    if component == "cross-account":
        return update_cross_account(job)
    if component == "management-resources":
        return update_management_stack(job)
    if component == "assume-role":
        return update_assume_role_stack(job)
    if component == "cost-reports":
        return update_cur_stack(job)
    raise RuntimeError(f"Unknown component: {component}")


def update_management_stack(job: CoreJob) -> dict[str, Any]:
    cf = boto3.client("cloudformation")
    org = boto3.client("organizations")
    org_info = org.describe_organization()["Organization"]
    external_id = _stored_external_id("TagManagerRole") or _stored_external_id(CROSS_ACCOUNT_ROLE_NAME) or _generate_external_id()
    _create_or_update_management_stack(cf, external_id, org_info["Id"], job)
    sync_event_tracking_records()
    return {"success": True, "component": "management-resources"}


def update_assume_role_stack(job: CoreJob) -> dict[str, Any]:
    cf = boto3.client("cloudformation")
    stack_name, stack = _find_stack(cf, ASSUME_ROLE_STACK_NAMES)
    if not stack:
        raise RuntimeError("Assume-role stack was not found")
    params = [{"ParameterKey": item["ParameterKey"], "UsePreviousValue": True} for item in stack.get("Parameters", [])]
    job.update_progress(30, "Updating assume-role stack")
    try:
        cf.update_stack(
            StackName=stack_name,
            Parameters=params,
            Capabilities=["CAPABILITY_NAMED_IAM"],
            Tags=_infrastructure_tags("assume-role"),
            **resolve_template("single_account_role.yaml"),
        )
        _wait_for_stack_update(cf, stack_name)
    except ClientError as exc:
        if "No updates are to be performed" not in str(exc):
            raise
    return {"success": True, "component": "assume-role", "stack_name": stack_name}


def update_cur_stack(job: CoreJob) -> dict[str, Any]:
    cf = boto3.client("cloudformation", region_name="us-east-1")
    stack_name, stack = _find_stack(cf, CUR_STACK_NAMES)
    if not stack:
        raise RuntimeError("CUR stack was not found")
    params = _reuse_parameters_with_overrides(stack, {"AppVersion": __version__})
    job.update_progress(30, "Updating CUR stack")
    try:
        cf.update_stack(
            StackName=stack_name,
            Parameters=params,
            Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
            Tags=_infrastructure_tags("cost-reports") + [{"Key": "Purpose", "Value": "CUR-FinOps"}],
            **resolve_template("cur_stack.yaml"),
        )
        _wait_for_stack_update(cf, stack_name)
    except ClientError as exc:
        if "No updates are to be performed" not in str(exc):
            raise
    return {"success": True, "component": "cost-reports", "stack_name": stack_name}


def deploy_cur_stack(
    job: CoreJob,
    *,
    bucket_name: str | None = None,
    report_name: str = "tag-manager-cur",
) -> dict[str, Any]:
    report_name = (report_name or "").strip()
    if not report_name:
        raise RuntimeError("report_name is required")

    sts = boto3.client("sts")
    cf = boto3.client("cloudformation", region_name="us-east-1")
    account_id = sts.get_caller_identity()["Account"]
    bucket = (bucket_name or "").strip() or f"tag-manager-cur-{account_id}"

    job.update_progress(15, "Checking CUR stack")
    stack_name, stack = _find_stack(cf, CUR_STACK_NAMES)
    if stack and stack.get("StackStatus") in FAILED_STACK_STATES:
        job.update_progress(20, f"Deleting failed stack {stack.get('StackStatus')}")
        cf.delete_stack(StackName=stack_name)
        _wait_for_stack_delete(cf, stack_name)
        stack = None
        stack_name = CUR_STACK_NAME

    if stack:
        params = {item.get("ParameterKey"): item.get("ParameterValue") for item in stack.get("Parameters", [])}
        bucket = params.get("BucketName") or bucket
        report_name = params.get("ReportName") or report_name
        return {
            "success": True,
            "component": "cost-reports",
            "stack_name": stack_name,
            "stack_id": stack.get("StackId"),
            "bucket_name": bucket,
            "report_name": report_name,
            "estimated_ready_hours": 24,
            "message": "Using existing CUR stack",
        }

    job.update_progress(30, "Creating CUR stack")
    response = cf.create_stack(
        StackName=CUR_STACK_NAME,
        Parameters=[
            {"ParameterKey": "BucketName", "ParameterValue": bucket},
            {"ParameterKey": "ReportName", "ParameterValue": report_name},
            {"ParameterKey": "AppVersion", "ParameterValue": __version__},
        ],
        Capabilities=["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
        Tags=_infrastructure_tags("cost-reports") + [{"Key": "Purpose", "Value": "CUR-FinOps"}],
        OnFailure="DELETE",
        **resolve_template("cur_stack.yaml"),
    )
    _wait_for_stack_create(cf, CUR_STACK_NAME)
    return {
        "success": True,
        "component": "cost-reports",
        "stack_name": CUR_STACK_NAME,
        "stack_id": response.get("StackId"),
        "bucket_name": bucket,
        "report_name": report_name,
        "estimated_ready_hours": 24,
        "message": "CUR infrastructure deployment completed",
    }


def _create_or_update_management_stack(cf, external_id: str, organization_id: str, job: CoreJob) -> None:
    stack_name, stack = _find_stack(cf, MANAGEMENT_STACK_NAMES)
    if stack and stack.get("StackStatus") in FAILED_STACK_STATES:
        cf.delete_stack(StackName=stack_name)
        _wait_for_stack_delete(cf, stack_name)
        stack = None
        stack_name = MANAGEMENT_STACK_NAME
    params = [
        {"ParameterKey": "ExternalId", "ParameterValue": external_id},
        {"ParameterKey": "OrganizationId", "ParameterValue": organization_id},
    ]
    if stack:
        try:
            cf.update_stack(
                StackName=stack_name,
                Parameters=params,
                Capabilities=["CAPABILITY_NAMED_IAM"],
                Tags=_infrastructure_tags("management-resources") + [{"Key": "Purpose", "Value": "CrossAccountManagement"}],
                **resolve_template("management_account_resources.yaml"),
            )
            _wait_for_stack_update(cf, stack_name)
        except ClientError as exc:
            if "No updates are to be performed" not in str(exc):
                raise
    else:
        job.update_progress(24, "Creating management account stack")
        cf.create_stack(
            StackName=MANAGEMENT_STACK_NAME,
            Parameters=params,
            Capabilities=["CAPABILITY_NAMED_IAM"],
            Tags=_infrastructure_tags("management-resources") + [{"Key": "Purpose", "Value": "CrossAccountManagement"}],
            **resolve_template("management_account_resources.yaml"),
        )
        _wait_for_stack_create(cf, MANAGEMENT_STACK_NAME)


def _delete_stackset_and_instances(cf, org, call_as: str, job: CoreJob) -> None:
    stackset_name, stackset = _find_stackset(cf)
    if stackset:
        instances = _list_stack_instances(cf, stackset_name)
        if instances:
            job.update_progress(20, "Deleting StackSet instances")
            regions = sorted({item["region"] for item in instances if item.get("region")})
            response = cf.delete_stack_instances(
                StackSetName=stackset_name,
                DeploymentTargets={"OrganizationalUnitIds": [_organization_root(org)]},
                Regions=regions,
                RetainStacks=False,
                OperationPreferences=_stackset_preferences(failure_tolerance=100),
                CallAs=call_as,
            )
            operation_id = response.get("OperationId")
            if operation_id:
                _wait_for_stackset_operation(cf, stackset_name, operation_id, job, 25, 70)
        job.update_progress(75, "Deleting StackSet definition")
        try:
            cf.delete_stack_set(StackSetName=stackset_name, CallAs=call_as)
        except ClientError as exc:
            if "StackSetNotFoundException" not in str(exc):
                raise

    for stack_name in MANAGEMENT_STACK_NAMES:
        try:
            cf.delete_stack(StackName=stack_name)
            _wait_for_stack_delete(cf, stack_name)
            break
        except ClientError as exc:
            if "does not exist" in str(exc) or "ValidationError" in str(exc):
                continue
            raise


def _create_or_update_stack_instances(
    cf,
    org,
    stackset_name: str,
    *,
    regions: list[str],
    accounts: list[str] | None,
    organizational_units: list[str] | None,
    call_as: str,
) -> str | None:
    if accounts:
        targets = {"Accounts": accounts}
    elif organizational_units:
        targets = {"OrganizationalUnitIds": organizational_units}
    else:
        targets = {"OrganizationalUnitIds": [_organization_root(org)]}
    operation = {
        "StackSetName": stackset_name,
        "DeploymentTargets": targets,
        "Regions": regions,
        "OperationPreferences": _stackset_preferences(failure_tolerance=10),
        "CallAs": call_as,
    }
    try:
        return cf.create_stack_instances(**operation).get("OperationId")
    except ClientError as exc:
        message = str(exc)
        if "StackInstanceAlreadyExists" in message or "already exists" in message:
            return cf.update_stack_instances(**operation).get("OperationId")
        if "No updates are to be performed" in message:
            return None
        raise


def _wait_for_stackset_operation(
    cf,
    stackset_name: str,
    operation_id: str,
    job: CoreJob,
    start: int,
    end: int,
    timeout: int = 1800,
) -> tuple[list[str], list[str]]:
    deadline = time.time() + timeout
    deployed: list[str] = []
    failed: list[str] = []
    while time.time() < deadline:
        response = cf.describe_stack_set_operation(StackSetName=stackset_name, OperationId=operation_id)
        status = response["StackSetOperation"]["Status"]
        progress = min(end, start + 5)
        try:
            results = cf.list_stack_set_operation_results(StackSetName=stackset_name, OperationId=operation_id)
            summaries = results.get("Summaries", [])
            complete = sum(1 for item in summaries if item.get("Status") in {"SUCCEEDED", "FAILED", "CANCELLED"})
            if summaries:
                progress = min(end, start + int(((end - start) * complete) / len(summaries)))
            job.update_progress(progress, f"StackSet operation {status.lower()}", {"operation_id": operation_id})
        except ClientError:
            job.update_progress(progress, f"StackSet operation {status.lower()}", {"operation_id": operation_id})
        if status in {"SUCCEEDED", "FAILED", "STOPPED"}:
            try:
                results = cf.list_stack_set_operation_results(StackSetName=stackset_name, OperationId=operation_id)
                for item in results.get("Summaries", []):
                    account_id = item.get("Account", "")
                    if item.get("Status") == "SUCCEEDED":
                        deployed.append(account_id)
                    else:
                        failed.append(account_id)
            except ClientError:
                pass
            if status != "SUCCEEDED":
                raise RuntimeError(f"StackSet operation {operation_id} finished with status {status}")
            return deployed, failed
        time.sleep(5)
    raise RuntimeError(f"StackSet operation {operation_id} timed out")


def _list_stack_instances(cf, stackset_name: str) -> list[dict[str, Any]]:
    instances: list[dict[str, Any]] = []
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
    return instances


def _sync_stackset_scan_targets(instances: list[dict[str, Any]], external_id: str, org_client) -> int:
    current_by_account: dict[str, set[str]] = {}
    for item in instances:
        if item.get("status") == "CURRENT" and item.get("account_id"):
            current_by_account.setdefault(item["account_id"], set()).add(item.get("region") or "")
    if not current_by_account:
        return 0
    with get_session() as session:
        for account_id, regions in current_by_account.items():
            role_arn = f"arn:aws:iam::{account_id}:role/{CROSS_ACCOUNT_ROLE_NAME}"
            account = session.query(AccountStatus).filter_by(account_id=account_id).first()
            if not account:
                account = AccountStatus(account_id=account_id, account_name=_account_name(org_client, account_id))
                session.add(account)
            account.account_name = _account_name(org_client, account_id)
            account.status = "ACTIVE"
            account.enabled_for_discovery = True
            account.enabled_for_tagging = True
            account.role_name = CROSS_ACCOUNT_ROLE_NAME
            account.role_arn = role_arn
            account.regions = sorted(region for region in regions if region)
            account.access_check_status = account.access_check_status or "NOT_TESTED"

            config = session.query(AssumeRoleConfiguration).filter_by(account_id=account_id).first()
            if not config:
                config = AssumeRoleConfiguration(account_id=account_id, role_arn=role_arn)
                session.add(config)
            config.role_name = CROSS_ACCOUNT_ROLE_NAME
            config.role_arn = role_arn
            config.external_id = external_id
            config.alias = account.account_name
            config.enabled = True
            config.is_active = False
    return len(current_by_account)


def _management_event_status(session: boto3.Session, account_id: str) -> list[dict[str, Any]]:
    region = session.region_name or "us-east-1"
    try:
        cf = session.client("cloudformation", region_name=region)
        stack_name, stack = _find_stack(cf, MANAGEMENT_STACK_NAMES)
        if not stack:
            return []
        outputs = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
        if "EventQueueUrl" not in outputs:
            return []
        return [
            {
                "account_id": account_id,
                "region": region,
                "stack_status": stack.get("StackStatus"),
                "stack_id": stack.get("StackId"),
                "stack_name": stack_name,
                "queue_url": outputs.get("EventQueueUrl"),
                "queue_arn": outputs.get("EventQueueArn"),
            }
        ]
    except Exception:
        return []


def _stackset_event_statuses(session: boto3.Session, mgmt_account: str) -> list[dict[str, Any]]:
    try:
        cf = session.client("cloudformation")
    except Exception:
        return []
    statuses: list[dict[str, Any]] = []
    for stackset_name in STACKSET_NAMES:
        try:
            paginator = cf.get_paginator("list_stack_instances")
            for page in paginator.paginate(StackSetName=stackset_name):
                for inst in page.get("Summaries", []):
                    account_id = inst.get("Account", "")
                    region = inst.get("Region", "")
                    if not account_id or not region or account_id == mgmt_account:
                        continue
                    outputs = _member_stack_outputs(account_id, region)
                    statuses.append(
                        {
                            "account_id": account_id,
                            "region": region,
                            "stack_status": inst.get("Status", "UNKNOWN"),
                            "stack_id": inst.get("StackId", ""),
                            "stack_name": stackset_name,
                            "queue_url": outputs.get("EventQueueUrl", ""),
                            "queue_arn": outputs.get("EventQueueArn", ""),
                            "error": inst.get("StatusReason"),
                        }
                    )
            if statuses:
                break
        except ClientError:
            continue
    return statuses


def _member_stack_outputs(account_id: str, region: str) -> dict[str, str]:
    with get_session() as db:
        cfg = db.query(AssumeRoleConfiguration).filter_by(account_id=account_id).first()
        role_arn = cfg.role_arn if cfg else f"arn:aws:iam::{account_id}:role/{CROSS_ACCOUNT_ROLE_NAME}"
        external_id = cfg.external_id if cfg else None
    try:
        assume_kwargs = {"RoleArn": role_arn, "RoleSessionName": "BlueArchCoreEventSync"}
        if external_id:
            assume_kwargs["ExternalId"] = external_id
        creds = boto3.client("sts").assume_role(**assume_kwargs)["Credentials"]
        member_session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
        cf = member_session.client("cloudformation", region_name=region)
        paginator = cf.get_paginator("list_stacks")
        matches: list[dict[str, Any]] = []
        for page in paginator.paginate(StackStatusFilter=["CREATE_COMPLETE", "UPDATE_COMPLETE"]):
            for summary in page.get("StackSummaries", []):
                stack_name = summary.get("StackName", "")
                if any(stack_name.startswith(f"StackSet-{name}") for name in STACKSET_NAMES):
                    matches.append(summary)
        for prefix in [f"StackSet-{name}" for name in STACKSET_NAMES]:
            for summary in matches:
                stack_name = summary.get("StackName", "")
                if not stack_name.startswith(prefix):
                    continue
                detail = cf.describe_stacks(StackName=stack_name)
                stack = detail.get("Stacks", [])[0]
                outputs = {item["OutputKey"]: item["OutputValue"] for item in stack.get("Outputs", [])}
                if outputs.get("EventQueueUrl"):
                    return outputs
    except Exception:
        return {}
    return {}


def _find_stackset(cf) -> tuple[str, dict[str, Any] | None]:
    for name in STACKSET_NAMES:
        try:
            response = cf.describe_stack_set(StackSetName=name)
            stackset = response["StackSet"]
            if stackset.get("Status") != "DELETED":
                return name, stackset
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "StackSetNotFoundException":
                continue
            raise
    return STACKSET_NAME, None


def _find_stack(cf, names: tuple[str, ...]) -> tuple[str, dict[str, Any] | None]:
    for name in names:
        try:
            stacks = cf.describe_stacks(StackName=name).get("Stacks", [])
            if stacks and stacks[0].get("StackStatus") != "DELETE_COMPLETE":
                return name, stacks[0]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ValidationError":
                continue
            raise
    return names[0], None


def _wait_for_stack_create(cf, stack_name: str) -> None:
    cf.get_waiter("stack_create_complete").wait(StackName=stack_name, WaiterConfig={"Delay": 5, "MaxAttempts": 120})


def _wait_for_stack_update(cf, stack_name: str) -> None:
    cf.get_waiter("stack_update_complete").wait(StackName=stack_name, WaiterConfig={"Delay": 5, "MaxAttempts": 120})


def _wait_for_stack_delete(cf, stack_name: str) -> None:
    cf.get_waiter("stack_delete_complete").wait(StackName=stack_name, WaiterConfig={"Delay": 5, "MaxAttempts": 120})


def _reuse_parameters_with_overrides(stack: dict[str, Any], overrides: dict[str, str]) -> list[dict[str, Any]]:
    params = []
    seen = set()
    for item in stack.get("Parameters", []):
        key = item["ParameterKey"]
        seen.add(key)
        if key in overrides:
            params.append({"ParameterKey": key, "ParameterValue": overrides[key]})
        else:
            params.append({"ParameterKey": key, "UsePreviousValue": True})
    for key, value in overrides.items():
        if key not in seen:
            params.append({"ParameterKey": key, "ParameterValue": value})
    return params


def _is_delegated_admin(org_client, account_id: str) -> bool:
    try:
        response = org_client.list_delegated_administrators(
            ServicePrincipal="member.org.stacksets.cloudformation.amazonaws.com"
        )
        return any((item.get("Id") or item.get("AccountId")) == account_id for item in response.get("DelegatedAdministrators", []))
    except Exception:
        return False


def _stackset_call_as(org_client) -> str:
    try:
        account_id = boto3.client("sts").get_caller_identity()["Account"]
        return "DELEGATED_ADMIN" if _is_delegated_admin(org_client, account_id) else "SELF"
    except Exception:
        return "SELF"


def _organization_root(org_client) -> str:
    roots = org_client.list_roots().get("Roots", [])
    if not roots:
        raise RuntimeError("No organization root found")
    return roots[0]["Id"]


def _generate_external_id() -> str:
    return secrets.token_urlsafe(32)


def _stored_external_id(role_name: str) -> str | None:
    with get_session() as session:
        row = (
            session.query(AssumeRoleConfiguration)
            .filter(
                AssumeRoleConfiguration.role_name == role_name,
                AssumeRoleConfiguration.external_id.isnot(None),
            )
            .order_by(AssumeRoleConfiguration.updated_at.desc())
            .first()
        )
        if row and row.external_id:
            return row.external_id
    return None


def _account_name(org_client, account_id: str) -> str:
    try:
        return org_client.describe_account(AccountId=account_id)["Account"].get("Name") or account_id
    except Exception:
        return account_id


def _stackset_preferences(failure_tolerance: int) -> dict[str, Any]:
    return {
        "RegionConcurrencyType": "PARALLEL",
        "MaxConcurrentPercentage": 100,
        "FailureTolerancePercentage": failure_tolerance,
    }


def _infrastructure_tags(component: str) -> list[dict[str, str]]:
    return [
        {"Key": "bluearch:product", "Value": "bluearch-core"},
        {"Key": "bluearch:component", "Value": component},
        {"Key": "bluearch:managed-by", "Value": "bluearch-core"},
        {"Key": "bluearch:version", "Value": __version__},
    ]


def _session_region() -> str:
    try:
        return boto3.session.Session().region_name or ""
    except Exception:
        return ""
