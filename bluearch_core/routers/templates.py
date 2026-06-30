"""CloudFormation template registry endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from ..schemas import TemplateDetailResponse, TemplateMetadataResponse
from ..template_registry import COMPONENT_TEMPLATE_MAP, get_template_content, get_template_metadata, list_template_metadata

router = APIRouter(prefix="/api/v1/system/templates", tags=["templates"])


@router.get("", response_model=list[TemplateMetadataResponse])
def list_templates():
    return list_template_metadata()


@router.get("/component-map")
def component_map():
    return COMPONENT_TEMPLATE_MAP


@router.get("/{name}", response_model=TemplateDetailResponse)
def get_template(name: str):
    try:
        metadata = get_template_metadata(name)
        content = get_template_content(name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Template '{name}' not found") from exc
    return TemplateDetailResponse(**metadata, content=content)


@router.get("/{name}/raw")
def get_template_raw(name: str):
    try:
        content = get_template_content(name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Template '{name}' not found") from exc
    return PlainTextResponse(content, media_type="text/plain")

