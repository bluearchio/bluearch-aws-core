"""Setup validation and IAM policy endpoints."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

import boto3
from fastapi import APIRouter, Depends

from ..config import PATHS
from ..database import initialize_database
from ..security import require_service_token
from .infrastructure import status as infrastructure_status

router = APIRouter(prefix="/api/v1/setup", tags=["setup"], dependencies=[Depends(require_service_token)])


@router.get("/validate")
def validate_setup():
    initialize_database()
    aws_identity = None
    aws_error = None
    try:
        aws_identity = boto3.client("sts").get_caller_identity()
    except Exception as exc:
        aws_error = str(exc)
    checks = [
        _setup_check(
            "Database",
            PATHS.db_path.exists(),
            "SQLite database is available",
            "SQLite database is not available",
            {"path": str(PATHS.db_path)},
        ),
        _setup_check(
            "AWS Credentials",
            aws_error is None,
            (
                f"Authenticated as {aws_identity.get('Arn') or aws_identity.get('UserId')}"
                if aws_identity
                else "AWS credentials are configured"
            ),
            aws_error or "AWS credentials are not configured",
            _aws_details(aws_identity, aws_error),
        ),
        _setup_check(
            "Core Service Token",
            PATHS.service_token_path.exists(),
            "BlueArch Core service token is available",
            "BlueArch Core service token is missing",
            {"path": str(PATHS.service_token_path)},
        ),
    ]
    checks.extend(_infrastructure_checks())
    statuses = [check["status"] for check in checks]
    overall = _overall(statuses)
    return {"ok": "error" not in statuses, "overall": overall, "checks": checks}


@router.get("/iam-policy")
def iam_policy():
    try:
        text = resources.files("bluearch_core.integrations").joinpath("iam-policy.json").read_text(encoding="utf-8")
        return json.loads(text)
    except FileNotFoundError:
        return {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "BlueArchCoreReadOnlyBootstrap",
                    "Effect": "Allow",
                    "Action": ["sts:GetCallerIdentity", "cloudformation:DescribeStacks", "cloudformation:ListStacks"],
                    "Resource": "*",
                }
            ],
        }


def _infrastructure_checks() -> list[dict[str, Any]]:
    infra = _safe_infrastructure_status()
    stacks = infra.get("stacks") if isinstance(infra.get("stacks"), list) else []
    stacksets = infra.get("stacksets") if isinstance(infra.get("stacksets"), list) else []
    assume_role_stack = next((s for s in stacks if s.get("component") == "assume-role"), None)
    cross_account_stackset = next((s for s in stacksets if "CrossAccount" in str(s.get("name", ""))), None)
    return [
        {
            "name": "Assume Role",
            "status": "ok" if assume_role_stack else "warning",
            "message": "Assume-role stack is deployed" if assume_role_stack else "Assume-role stack is not deployed",
            "details": assume_role_stack
            or {"hint": "Deploy the single-account role if direct credentials should not be used."},
        },
        {
            "name": "Multi-Account",
            "status": "ok" if cross_account_stackset else "warning",
            "message": "Cross-account StackSet is deployed" if cross_account_stackset else "Cross-account StackSet is not deployed",
            "details": cross_account_stackset
            or {"hint": "Deploy StackSets to scan AWS Organization member accounts."},
        },
    ]


def _safe_infrastructure_status() -> dict[str, Any]:
    try:
        return infrastructure_status()
    except Exception as exc:  # noqa: BLE001
        return {"stacks": [], "stacksets": [], "error": str(exc)}


def _setup_check(
    name: str,
    ok: bool,
    ok_message: str,
    error_message: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": "ok" if ok else "error",
        "message": ok_message if ok else error_message,
        "details": details or {},
    }


def _aws_details(identity: dict[str, Any] | None, error: str | None) -> dict[str, Any]:
    if identity:
        return {"identity": identity}
    details: dict[str, Any] = {"error_type": _credential_error_type(error)}
    if error:
        details["error"] = error
    if details["error_type"] == "no_credentials":
        details["fix"] = "Export AWS_PROFILE=<profile> or set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY"
    elif details["error_type"] == "sso_expired":
        details["fix"] = "Run aws sso login and retry setup validation"
    return details


def _credential_error_type(error: str | None) -> str:
    text = (error or "").lower()
    if "sso" in text and ("expired" in text or "token" in text):
        return "sso_expired"
    if "profile" in text and ("could not be found" in text or "not found" in text):
        return "profile_not_found"
    if "unable to locate credentials" in text or "no credentials" in text:
        return "no_credentials"
    return "unknown"


def _overall(statuses: list[str]) -> str:
    if "error" in statuses:
        return "unhealthy"
    if "warning" in statuses:
        return "degraded"
    return "healthy"
