#!/usr/bin/env bash
set -euo pipefail

if (($# != 3)); then
  echo "Usage: $0 ZIP_PATH PUBLIC_BINARY_NAME EXPECTED_VERSION" >&2
  exit 2
fi

ZIP_PATH="$1"
PUBLIC_BINARY_NAME="$2"
EXPECTED_VERSION="$3"

[[ -f "$ZIP_PATH" ]] || {
  echo "Artifact does not exist: $ZIP_PATH" >&2
  exit 1
}
[[ "$PUBLIC_BINARY_NAME" == "${PUBLIC_BINARY_NAME##*/}" && -n "$PUBLIC_BINARY_NAME" ]] || {
  echo "Public binary name must be a basename" >&2
  exit 1
}
[[ "$EXPECTED_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "Expected version must use the exact X.Y.Z format" >&2
  exit 1
}

VERIFY_DIR="$(mktemp -d)"
cleanup() {
  rm -rf -- "$VERIFY_DIR"
}
trap cleanup EXIT

listing_file="$VERIFY_DIR/archive.list"
zipinfo -1 "$ZIP_PATH" > "$listing_file"
if [[ "$(cat "$listing_file")" != "$PUBLIC_BINARY_NAME" ]]; then
  echo "macOS archive must contain exactly the top-level $PUBLIC_BINARY_NAME binary" >&2
  exit 1
fi

ditto -x -k "$ZIP_PATH" "$VERIFY_DIR"
[[ -f "$VERIFY_DIR/$PUBLIC_BINARY_NAME" && ! -L "$VERIFY_DIR/$PUBLIC_BINARY_NAME" && -x "$VERIFY_DIR/$PUBLIC_BINARY_NAME" ]] || {
  echo "macOS archive did not contain a regular executable $PUBLIC_BINARY_NAME" >&2
  exit 1
}
codesign --verify --deep --strict --verbose=2 "$VERIFY_DIR/$PUBLIC_BINARY_NAME"
codesign -vvvv \
  -R="notarized" \
  --check-notarization \
  "$VERIFY_DIR/$PUBLIC_BINARY_NAME"

actual_version="$("$VERIFY_DIR/$PUBLIC_BINARY_NAME" --version)"
expected_output="$PUBLIC_BINARY_NAME $EXPECTED_VERSION"
[[ "$actual_version" == "$expected_output" ]] || {
  echo "macOS binary version mismatch: expected '$expected_output', got '$actual_version'" >&2
  exit 1
}
