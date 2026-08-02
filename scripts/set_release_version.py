#!/usr/bin/env python3
"""Set committed runtime and package metadata from an immutable release tag."""

from __future__ import annotations

import re
import sys
from pathlib import Path

INIT_FILE = Path("bluearch_core/__init__.py")
PYPROJECT_FILE = Path("pyproject.toml")


def normalize_release_version(raw: str) -> str:
    """Validate ``vX.Y.Z`` and return the bare committed version."""
    value = raw
    if not re.fullmatch(r"v\d+\.\d+\.\d+", value):
        raise ValueError("Release version must match vX.Y.Z")
    return value[1:]


def replace_once_text(path: Path, pattern: str, replacement: str) -> str:
    text = path.read_text(encoding="utf-8")
    matches = re.findall(pattern, text, flags=re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"Unable to update version in {path}")
    return re.sub(pattern, replacement, text, count=1, flags=re.MULTILINE)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: scripts/set_release_version.py <vX.Y.Z>", file=sys.stderr)
        return 2

    try:
        release_version = normalize_release_version(args[0])
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    init_text = replace_once_text(
        INIT_FILE,
        r'^__version__ = "[^"]+"',
        f'__version__ = "{release_version}"',
    )
    pyproject_text = replace_once_text(
        PYPROJECT_FILE,
        r'^version = "[^"]+"',
        f'version = "{release_version}"',
    )
    INIT_FILE.write_text(init_text, encoding="utf-8")
    PYPROJECT_FILE.write_text(pyproject_text, encoding="utf-8")

    print(f"Runtime version: {release_version}")
    print(f"Package version: {release_version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
