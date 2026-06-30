"""Local service-token authentication for product backends."""

from __future__ import annotations

import secrets
import stat
from pathlib import Path
from typing import Optional

from fastapi import Header, HTTPException, status

from .config import PATHS


def ensure_service_token(path: Path = PATHS.service_token_path) -> str:
    """Create or read the local product-backend service token."""
    PATHS.ensure()
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    token = secrets.token_urlsafe(48)
    path.write_text(token + "\n", encoding="utf-8")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return token


def read_service_token(path: Path = PATHS.service_token_path) -> Optional[str]:
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8").strip()


def require_service_token(authorization: Optional[str] = Header(default=None)) -> None:
    """FastAPI dependency for product-backend calls to core-only endpoints."""
    expected = read_service_token()
    if not expected:
        expected = ensure_service_token()
    prefix = "Bearer "
    supplied = authorization[len(prefix):].strip() if authorization and authorization.startswith(prefix) else None
    if not supplied or not secrets.compare_digest(supplied, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid BlueArch Core service token")

