#!/usr/bin/env bash

set -euo pipefail

BINARY_NAME="${BINARY_NAME:-bluearch-aws-core}"
PACKAGE_NAME="${PACKAGE_NAME:-bluearch_core}"
ENTRY_IMPORT="${ENTRY_IMPORT:-bluearch_core.cli}"
APP_OBJECT="${APP_OBJECT:-app}"
if [ -z "${ONEFILE_TEMPDIR:-}" ]; then
  ONEFILE_TEMPDIR="{TEMP}/bluearch-aws-core_{PID}_{TIME}"
fi

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENTRY_FILE="${BINARY_NAME//-/_}_nuitka_entry.py"

cd "$PROJECT_ROOT"

echo "========================================="
echo "$BINARY_NAME macOS production build"
echo "Package: $PACKAGE_NAME"
echo "Nuitka + LTO"
echo "========================================="

echo "Cleaning previous build artifacts..."
rm -rf dist build "$ENTRY_FILE" *.build *.dist *.onefile-build
mkdir -p dist

if [ -d "frontend" ] && [ -f "frontend/package.json" ]; then
  echo "Building frontend..."
  (
    cd frontend
    npm ci --prefer-offline 2>/dev/null || npm install
    npm run build
  )
fi

echo "Creating temporary CLI entry point..."
cat > "$ENTRY_FILE" <<PY
from ${ENTRY_IMPORT} import ${APP_OBJECT}

if __name__ == "__main__":
    ${APP_OBJECT}()
PY

cleanup() {
  rm -f "$ENTRY_FILE"
}
trap cleanup EXIT

EXTRA_DATA_FLAGS=()
for rel_path in templates integrations static; do
  if [ -d "$PACKAGE_NAME/$rel_path" ]; then
    EXTRA_DATA_FLAGS+=("--include-data-dir=$PACKAGE_NAME/$rel_path=$PACKAGE_NAME/$rel_path")
    echo "[OK] Including $PACKAGE_NAME/$rel_path"
  fi
done

python -m nuitka --version

python -m nuitka \
  --standalone \
  --onefile \
  --output-filename="$BINARY_NAME" \
  --output-dir=dist \
  --onefile-tempdir-spec="$ONEFILE_TEMPDIR" \
  --onefile-no-compression \
  --disable-cache=ccache \
  --no-deployment-flag=self-execution \
  --include-package="$PACKAGE_NAME" \
  --include-package-data="$PACKAGE_NAME" \
  --include-package=requests \
  --include-package=certifi \
  --include-package-data=certifi \
  --include-package=charset_normalizer \
  --include-package=idna \
  --include-package=urllib3 \
  --include-package=shellingham \
  --include-package-data=rich \
  --include-package-data=pydantic \
  --include-package-data=pydantic_core \
  --include-package=psutil \
  "${EXTRA_DATA_FLAGS[@]}" \
  --follow-imports \
  --lto=yes \
  --show-progress \
  "$ENTRY_FILE"

if [ ! -x "dist/$BINARY_NAME" ]; then
  echo "ERROR: expected binary not found at dist/$BINARY_NAME" >&2
  exit 1
fi

chmod 755 "dist/$BINARY_NAME"
"dist/$BINARY_NAME" --version
echo "[OK] Built dist/$BINARY_NAME"
