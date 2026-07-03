"""Small Python client used by product backends during migration."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import requests


class BlueArchCoreClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8094",
        token_path: Path = Path("~/.bluearch-core/runtime/api-token").expanduser(),
        timeout: int = 10,
    ):
        self.base_url = base_url.rstrip("/")
        self.token_path = token_path
        self.timeout = timeout

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/core/health", service_token=False)

    def dependency_status(self, app: str) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/core/dependency/status", service_token=False, params={"app": app})

    def list_resources(self, **params) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/resources", service_token=True, params=params)

    def list_notifications(self, limit: int = 20, refresh: bool = False) -> list[Dict[str, Any]]:
        return self._request("GET", "/api/v1/notifications", service_token=True, params={"limit": limit, "refresh": refresh})

    def import_governance_catalog(
        self,
        source_path: str,
        executable_ids: Optional[list[str]] = None,
        executable_mapping: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/governance/catalog/import",
            service_token=True,
            json={
                "source_path": source_path,
                "executable_ids": executable_ids or [],
                "executable_mapping": executable_mapping or {},
            },
        )

    def list_governance_catalog(self, **params) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/governance/catalog", service_token=True, params=params)

    def governance_catalog_summary(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/governance/catalog/summary", service_token=True)

    def get_storage_record(self, namespace: str, collection: str, record_key: str) -> Dict[str, Any]:
        return self._request("GET", f"/api/v1/storage/{namespace}/{collection}/{record_key}", service_token=True)

    def upsert_storage_record(self, namespace: str, collection: str, record_key: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request(
            "PUT",
            f"/api/v1/storage/{namespace}/{collection}/{record_key}",
            json={"record_key": record_key, "payload": payload},
            service_token=True,
        )

    def _request(self, method: str, path: str, service_token: bool = False, **kwargs):
        headers = kwargs.pop("headers", {})
        if service_token:
            token = self._read_service_token()
            headers["Authorization"] = f"Bearer {token}"
        response = requests.request(method, f"{self.base_url}{path}", headers=headers, timeout=self.timeout, **kwargs)
        response.raise_for_status()
        return response.json()

    def _read_service_token(self) -> str:
        if not self.token_path.exists():
            raise RuntimeError(f"BlueArch Core service token not found at {self.token_path}")
        return self.token_path.read_text(encoding="utf-8").strip()


def is_core_available(base_url: str = "http://127.0.0.1:8094") -> bool:
    try:
        BlueArchCoreClient(base_url=base_url, timeout=2).health()
        return True
    except Exception:
        return False
