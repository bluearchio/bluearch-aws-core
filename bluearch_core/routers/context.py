"""Core-owned AWS account context endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import boto3
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..database import AccountContext, AssumeRoleConfiguration, get_session
from ..security import require_service_token

system_router = APIRouter(prefix="/api/v1/system", tags=["context"], dependencies=[Depends(require_service_token)])
legacy_router = APIRouter(prefix="/api/v1", tags=["context"], dependencies=[Depends(require_service_token)])


class AddContextRequest(BaseModel):
    alias: str | None = None


class SwitchContextRequest(BaseModel):
    account_id: str


def register_routes(router: APIRouter) -> None:
    router.add_api_route("/context", get_current_context, methods=["GET"])
    router.add_api_route("/contexts", list_contexts, methods=["GET"])
    router.add_api_route("/context", add_context, methods=["POST"])
    router.add_api_route("/context/switch", switch_context, methods=["POST"])
    router.add_api_route("/context/{account_id}", remove_context, methods=["DELETE"])
    router.add_api_route("/context/gate", context_gate, methods=["GET"])
    router.add_api_route("/permissions", get_permissions, methods=["GET"])
    router.add_api_route("/permissions/refresh", refresh_permissions, methods=["POST"])


def get_current_context() -> dict[str, Any]:
    with get_session() as session:
        ctx = session.query(AccountContext).filter_by(is_current=True).first()
        if ctx:
            return _ctx_dict(ctx)
        active_role = session.query(AssumeRoleConfiguration).filter_by(is_active=True, enabled=True).first()
        if active_role:
            return {
                "account_id": active_role.account_id,
                "account_alias": active_role.alias,
                "is_current": True,
            }
    raise HTTPException(status_code=404, detail="No current account context configured")


def list_contexts() -> dict[str, Any]:
    with get_session() as session:
        rows = session.query(AccountContext).order_by(AccountContext.created_at).all()
        current = next((row.account_id for row in rows if row.is_current), None)
        return {"contexts": [_ctx_dict(row) for row in rows], "current_account_id": current}


def add_context(body: AddContextRequest | None = None) -> dict[str, Any]:
    identity, region, profile = _identity()
    account_id = identity["Account"]
    with get_session() as session:
        ctx = session.query(AccountContext).filter_by(account_id=account_id).first()
        if not ctx:
            ctx = AccountContext(account_id=account_id)
            ctx.is_current = session.query(AccountContext).count() == 0
            session.add(ctx)
        ctx.user_arn = identity.get("Arn")
        ctx.region = region
        ctx.aws_profile = profile
        if body and body.alias:
            ctx.account_alias = body.alias
        session.flush()
        return _ctx_dict(ctx)


def switch_context(body: SwitchContextRequest) -> dict[str, Any]:
    with get_session() as session:
        target = session.query(AccountContext).filter_by(account_id=body.account_id).first()
        if not target:
            role = session.query(AssumeRoleConfiguration).filter_by(account_id=body.account_id).first()
            if not role:
                raise HTTPException(status_code=404, detail=f"Account {body.account_id} is not registered")
            target = AccountContext(account_id=body.account_id, account_alias=role.alias)
            session.add(target)
        session.query(AccountContext).update({"is_current": False})
        target.is_current = True
        target.last_used_at = datetime.now(timezone.utc)
        session.flush()
        return _ctx_dict(target)


def remove_context(account_id: str) -> dict[str, str]:
    with get_session() as session:
        ctx = session.query(AccountContext).filter_by(account_id=account_id).first()
        if not ctx:
            raise HTTPException(status_code=404, detail="Context not found")
        session.delete(ctx)
    return {"message": f"Context {account_id} removed"}


def context_gate() -> dict[str, Any]:
    try:
        identity, region, profile = _identity()
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "message": f"Cannot determine AWS identity: {exc}", "context": None}
    account_id = identity["Account"]
    user_arn = identity.get("Arn")
    with get_session() as session:
        current = session.query(AccountContext).filter_by(is_current=True).first()
        if current and current.account_id == account_id:
            return {"status": "ok", "message": "Context matches current credentials", "context": _ctx_dict(current)}
        if current and current.account_id != account_id:
            return {
                "status": "mismatch",
                "message": f"Current context is {current.account_id} but credentials are for {account_id}",
                "context": _ctx_dict(current),
            }
        ctx = AccountContext(
            account_id=account_id,
            region=region,
            aws_profile=profile,
            user_arn=user_arn,
            is_current=True,
        )
        session.add(ctx)
        session.flush()
        return {"status": "new_context", "message": f"Auto-registered context for account {account_id}", "context": _ctx_dict(ctx)}


def get_permissions() -> dict[str, Any]:
    try:
        ctx = get_current_context()
    except HTTPException:
        return {"account_id": "", "tier": "unknown", "features": {}, "checked_at": None, "expires_at": None}
    return {"account_id": ctx.get("account_id"), "tier": "unknown", "features": {}, "checked_at": None, "expires_at": None}


def refresh_permissions() -> dict[str, Any]:
    return get_permissions()


def _identity():
    session = boto3.Session()
    return session.client("sts").get_caller_identity(), session.region_name, session.profile_name


def _ctx_dict(ctx: AccountContext) -> dict[str, Any]:
    return {
        "id": ctx.id,
        "account_id": ctx.account_id,
        "account_alias": ctx.account_alias,
        "aws_profile": ctx.aws_profile,
        "region": ctx.region,
        "user_arn": ctx.user_arn,
        "is_current": ctx.is_current,
        "created_at": ctx.created_at,
        "last_used_at": ctx.last_used_at,
    }


register_routes(system_router)
register_routes(legacy_router)
