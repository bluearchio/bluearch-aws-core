"""TLS certificate bundle handling for packaged core binaries."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .config import PATHS


def configure_tls_ca_bundle() -> str | None:
    """Point Requests/OpenSSL at a CA bundle that survives daemon startup.

    PyInstaller one-file binaries extract certifi into a temporary _MEI
    directory. When `bluearch-aws-core start --daemon` spawns a child server and the
    parent exits, that temporary directory can be removed while the child is
    still running. Persisting certifi's bundle under the core runtime directory
    keeps outbound HTTPS calls working after daemonization.
    """
    existing = _first_existing_env_bundle()
    if existing:
        _set_ca_env(existing)
        return str(existing)

    target = PATHS.runtime_dir / "cacert.pem"
    source = _certifi_bundle_path()
    try:
        PATHS.ensure()
        if source and source.exists() and source.resolve() != target.resolve():
            shutil.copyfile(source, target)
            target.chmod(0o600)
        if target.exists():
            _set_ca_env(target)
            return str(target)
    except Exception:
        if target.exists():
            _set_ca_env(target)
            return str(target)
    return None


def _first_existing_env_bundle() -> Path | None:
    for name in ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
        value = os.environ.get(name)
        if value:
            path = Path(value).expanduser()
            if path.exists():
                return path
    return None


def _certifi_bundle_path() -> Path | None:
    try:
        import certifi

        return Path(certifi.where()).expanduser()
    except Exception:
        return None


def _set_ca_env(path: Path) -> None:
    value = str(path)
    os.environ["REQUESTS_CA_BUNDLE"] = value
    os.environ["SSL_CERT_FILE"] = value
