"""Runtime configuration and filesystem paths for BlueArch Core."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _default_home() -> Path:
    return Path(os.environ.get("BLUEARCH_CORE_HOME", "~/.bluearch-core")).expanduser()


@dataclass(frozen=True)
class CorePaths:
    home: Path
    data_dir: Path
    runtime_dir: Path
    log_dir: Path
    db_path: Path
    pid_path: Path
    legacy_pid_path: Path
    identity_path: Path
    lifecycle_lock_path: Path
    service_token_path: Path

    @classmethod
    def from_env(cls) -> "CorePaths":
        home = _default_home()
        data_dir = Path(os.environ.get("BLUEARCH_CORE_DATA_DIR", home / "data")).expanduser()
        runtime_dir = Path(os.environ.get("BLUEARCH_CORE_RUNTIME_DIR", home / "runtime")).expanduser()
        log_dir = Path(os.environ.get("BLUEARCH_CORE_LOG_DIR", home / "logs")).expanduser()
        db_path = Path(os.environ.get("BLUEARCH_CORE_DB_PATH", data_dir / "core.db")).expanduser()
        return cls(
            home=home,
            data_dir=data_dir,
            runtime_dir=runtime_dir,
            log_dir=log_dir,
            db_path=db_path,
            pid_path=runtime_dir / "bluearch-aws-core.pid",
            legacy_pid_path=runtime_dir / "bluearch-core.pid",
            identity_path=runtime_dir / "bluearch-aws-core.identity.json",
            lifecycle_lock_path=runtime_dir / "bluearch-aws-core.lifecycle.lock",
            service_token_path=runtime_dir / "api-token",
        )

    def ensure(self) -> None:
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)


PATHS = CorePaths.from_env()

DEFAULT_HOST = os.environ.get("BLUEARCH_CORE_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("BLUEARCH_CORE_PORT", "8094"))

ALLOWED_AUTH_RETURN_HOSTS = {
    "127.0.0.1:8094",
    "localhost:8094",
    "127.0.0.1:8095",
    "localhost:8095",
    "127.0.0.1:8096",
    "localhost:8096",
    "127.0.0.1:8097",
    "localhost:8097",
}

LEGACY_DB_CANDIDATES = [
    Path(os.environ.get("BLUEARCH_LEGACY_DB_PATH", "~/.bluearch/data/bluearch.db")).expanduser(),
    Path(os.environ.get("TAG_MANAGER_LEGACY_DB_PATH", "~/.tag-manager/data/tag-manager.db")).expanduser(),
]
