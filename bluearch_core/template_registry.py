"""CloudFormation template registry shared by all BlueArch products."""

from __future__ import annotations

from datetime import datetime, timezone
from importlib import resources
from typing import Dict, List

from . import __version__

TEMPLATE_NAMES = [
    "single_account_role.yaml",
    "cross_account_stack.yaml",
    "management_account_resources.yaml",
    "event_tracking_stack.yaml",
    "cur_stack.yaml",
]

COMPONENT_TEMPLATE_MAP = {
    "assume-role": "single_account_role.yaml",
    "cross-account": "cross_account_stack.yaml",
    "management-resources": "management_account_resources.yaml",
    "event-tracking": "event_tracking_stack.yaml",
    "cost-reports": "cur_stack.yaml",
}

TEMPLATE_DESCRIPTIONS = {
    "single_account_role.yaml": "IAM role for single-account assume-role authentication",
    "cross_account_stack.yaml": "Cross-account StackSet for member-account access and optional event tracking",
    "management_account_resources.yaml": "Management account resources for cross-account and event-driven workflows",
    "event_tracking_stack.yaml": "EventBridge and SQS resources for real-time resource tracking",
    "cur_stack.yaml": "Cost and Usage Report infrastructure for FinOps workflows",
}


def list_template_metadata() -> List[dict]:
    return [get_template_metadata(name) for name in TEMPLATE_NAMES]


def get_template_metadata(template_name: str) -> dict:
    _validate_template_name(template_name)
    return {
        "name": template_name,
        "description": TEMPLATE_DESCRIPTIONS.get(template_name, ""),
        "public_url": None,
        "version": __version__,
    }


def get_template_content(template_name: str) -> str:
    _validate_template_name(template_name)
    try:
        content = resources.files("bluearch_core.templates").joinpath(template_name).read_text(encoding="utf-8")
    except FileNotFoundError:
        content = _placeholder_template(template_name)
    return _render_template(content)


def resolve_template(template_name: str) -> Dict[str, str]:
    _validate_template_name(template_name)
    return {"TemplateBody": get_template_content(template_name)}


def _validate_template_name(template_name: str) -> None:
    if template_name not in TEMPLATE_NAMES:
        raise KeyError(template_name)


def _render_template(content: str) -> str:
    deployment_date = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (
        content.replace("__TEMPLATE_VERSION__", __version__)
        .replace("__CLI_VERSION__", __version__)
        .replace("__DEPLOYMENT_DATE__", deployment_date)
    )


def _placeholder_template(template_name: str) -> str:
    return f"""AWSTemplateFormatVersion: '2010-09-09'
Description: BlueArch Core placeholder for {template_name}
Metadata:
  BlueArchCore:
    Version: {__version__}
    TemplateName: {template_name}
Resources: {{}}
"""
