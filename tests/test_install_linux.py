from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "install-linux.sh"
ASSET_NAME = "bluearch-aws-core-linux-x86_64.tar.gz"
BINARY_NAME = "bluearch-aws-core"


def _write_tar(archive: Path, entries: list[tuple[str, bytes, int]]) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w:gz") as bundle:
        for name, content, mode in entries:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = mode
            bundle.addfile(info, fileobj=io.BytesIO(content))


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_installer(
    tmp_path: Path,
    *,
    entries: list[tuple[str, bytes, int]] | None = None,
    archive_bytes: bytes | None = None,
    manifest: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    release_dir = tmp_path / "dist" / "releases" / "bluearch-aws-core" / "latest"
    release_dir.mkdir(parents=True)
    archive = release_dir / ASSET_NAME
    if archive_bytes is not None:
        archive.write_bytes(archive_bytes)
    else:
        _write_tar(
            archive,
            entries
            if entries is not None
            else [(BINARY_NAME, b"#!/bin/sh\nprintf 'ok\\n'\n", 0o755)],
        )
    if manifest is not None:
        (release_dir / "SHA256SUMS").write_text(manifest.format(digest=_digest(archive)), encoding="utf-8")

    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    uname = fake_bin / "uname"
    uname.write_text(
        "#!/bin/sh\n"
        "case \"${1:-}\" in\n"
        "  -s) printf 'Linux\\n' ;;\n"
        "  -m) printf 'x86_64\\n' ;;\n"
        "  *) printf 'Linux\\n' ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    uname.chmod(0o755)

    install_dir = tmp_path / "install"
    env = os.environ.copy()
    env.update(
        {
            "BLUEARCH_DIST_BASE_URL": (tmp_path / "dist").as_uri(),
            "HOME": str(tmp_path / "home"),
            "INSTALL_DIR": str(install_dir),
            "PATH": f"{fake_bin}{os.pathsep}{env['PATH']}",
        }
    )
    result = subprocess.run(
        ["bash", str(INSTALLER)],
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    return result, install_dir / BINARY_NAME


def _assert_rejected(result: subprocess.CompletedProcess[str], installed: Path) -> None:
    assert result.returncode != 0, result.stdout + result.stderr
    assert not installed.exists()


def test_installer_requires_checksum_manifest(tmp_path):
    result, installed = _run_installer(tmp_path, manifest=None)
    _assert_rejected(result, installed)


def test_installer_requires_exact_asset_checksum_row(tmp_path):
    result, installed = _run_installer(
        tmp_path,
        manifest="{digest}  another-asset.tar.gz\n",
    )
    _assert_rejected(result, installed)


def test_installer_rejects_duplicate_asset_checksum_rows(tmp_path):
    row = "{digest}  " + ASSET_NAME + "\n"
    result, installed = _run_installer(tmp_path, manifest=row + row)
    _assert_rejected(result, installed)


def test_installer_rejects_mismatched_checksum(tmp_path):
    result, installed = _run_installer(
        tmp_path,
        manifest=("0" * 64) + "  " + ASSET_NAME + "\n",
    )
    _assert_rejected(result, installed)


def test_installer_rejects_malformed_checksum_manifest(tmp_path):
    result, installed = _run_installer(tmp_path, manifest="not-a-checksum\n")
    _assert_rejected(result, installed)


def test_installer_rejects_corrupt_archive_even_with_matching_checksum(tmp_path):
    result, installed = _run_installer(
        tmp_path,
        archive_bytes=b"not a gzip archive",
        manifest="{digest}  " + ASSET_NAME + "\n",
    )
    _assert_rejected(result, installed)


def test_installer_rejects_path_traversal(tmp_path):
    result, installed = _run_installer(
        tmp_path,
        entries=[
            (BINARY_NAME, b"public", 0o755),
            ("../outside", b"unsafe", 0o644),
        ],
        manifest="{digest}  " + ASSET_NAME + "\n",
    )
    _assert_rejected(result, installed)
    assert not (tmp_path / "outside").exists()


def test_installer_rejects_nested_only_public_executable(tmp_path):
    result, installed = _run_installer(
        tmp_path,
        entries=[("nested/" + BINARY_NAME, b"nested", 0o755)],
        manifest="{digest}  " + ASSET_NAME + "\n",
    )
    _assert_rejected(result, installed)


def test_installer_rejects_duplicate_public_executable_entries(tmp_path):
    result, installed = _run_installer(
        tmp_path,
        entries=[
            (BINARY_NAME, b"first", 0o755),
            (BINARY_NAME, b"second", 0o755),
        ],
        manifest="{digest}  " + ASSET_NAME + "\n",
    )
    _assert_rejected(result, installed)


def test_installer_accepts_one_verified_top_level_public_executable(tmp_path):
    content = b"#!/bin/sh\nprintf 'installed\\n'\n"
    result, installed = _run_installer(
        tmp_path,
        entries=[(BINARY_NAME, content, 0o755)],
        manifest="{digest}  " + ASSET_NAME + "\n",
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert installed.read_bytes() == content
    assert os.access(installed, os.X_OK)


def test_installer_macos_guidance_trusts_only_core_formula_before_install():
    installer = INSTALLER.read_text(encoding="utf-8")
    trust = "brew trust --formula bluearchio/tap/bluearch-aws-core"
    install = "brew install bluearchio/tap/bluearch-aws-core"

    assert installer.count(trust) == 1
    assert installer.count(install) == 1
    assert installer.index(trust) < installer.index(install)


def test_installer_defaults_to_github_releases_and_keeps_mirror_opt_in():
    installer = INSTALLER.read_text(encoding="utf-8")

    assert 'https://github.com/%s/releases/latest/download' in installer
    assert 'https://github.com/%s/releases/download/%s' in installer
    assert 'local dist_base="${BLUEARCH_DIST_BASE_URL:-}"' in installer
    assert 'BLUEARCH_DIST_BASE_URL:-https://dist.bluearch.io' not in installer


@pytest.mark.parametrize("mode", [0o644, 0o600])
def test_installer_rejects_nonexecutable_public_file(tmp_path, mode):
    result, installed = _run_installer(
        tmp_path,
        entries=[(BINARY_NAME, b"not executable", mode)],
        manifest="{digest}  " + ASSET_NAME + "\n",
    )
    _assert_rejected(result, installed)
