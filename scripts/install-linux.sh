#!/usr/bin/env bash
set -euo pipefail

APP_NAME="BlueArch AWS Core"
REPO="bluearchio/bluearch-aws-core"
BINARY_NAME="bluearch-aws-core"
ASSET_NAME="bluearch-aws-core-linux-x86_64.tar.gz"
VERSION="${BLUEARCH_CORE_VERSION:-${BLUEARCH_VERSION:-latest}}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
TEMP_DIR=""

log() {
  printf '[bluearch] %s\n' "$*"
}

warn() {
  printf '[bluearch] warning: %s\n' "$*" >&2
}

fail() {
  printf '[bluearch] error: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "Missing required command: $1"
}

release_base_url() {
  local repo="$1"
  local version="$2"
  local project="${repo##*/}"
  local dist_base="${BLUEARCH_DIST_BASE_URL:-}"
  local tag

  if [[ -n "$dist_base" ]]; then
    printf '%s/releases/%s/%s' "${dist_base%/}" "$project" "$version"
    return
  fi
  if [[ "$version" == "latest" ]]; then
    printf 'https://github.com/%s/releases/latest/download' "$repo"
    return
  fi
  if [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    tag="v${version#v}"
    printf 'https://github.com/%s/releases/download/%s' "$repo" "$tag"
    return
  fi
  fail "Release version must be 'latest' or an exact X.Y.Z/vX.Y.Z version"
}

download_file() {
  local url="$1"
  local output="$2"
  local token="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
  if [[ -n "$token" && "$url" == https://github.com/* ]]; then
    curl -fsSL -H "Authorization: Bearer ${token}" "$url" -o "$output"
  else
    curl -fsSL "$url" -o "$output"
  fi
}

verify_checksum() {
  local checksums_file="$1"
  local asset_name="$2"
  local selected_file="$3"

  local line
  local digest=""
  local filename
  local matching_rows=0
  [[ -s "$checksums_file" ]] || fail "SHA256SUMS is missing or empty"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ ! "$line" =~ ^([[:xdigit:]]{64})[[:space:]][[:space:]]([^[:space:]]+)$ ]]; then
      fail "SHA256SUMS contains a malformed record"
    fi
    filename="${BASH_REMATCH[2]}"
    if [[ "$filename" == "$asset_name" ]]; then
      digest="${BASH_REMATCH[1]}"
      matching_rows=$((matching_rows + 1))
    fi
  done < "$checksums_file"
  if ((matching_rows != 1)); then
    fail "SHA256SUMS must contain exactly one record for ${asset_name}; found ${matching_rows}"
  fi

  printf '%s  %s\n' "$digest" "$asset_name" > "$selected_file"

  sha256sum -c "$selected_file"
}

validate_archive_layout() {
  local archive="$1"
  local binary_name="$2"
  local listing_file="$3"
  local seen_file="${listing_file}.seen"
  local entry
  local component
  local exact_binary_entries=0

  tar -tzf "$archive" > "$listing_file" || fail "Unable to list release archive"
  [[ -s "$listing_file" ]] || fail "Release archive is empty"
  : > "$seen_file"
  while IFS= read -r entry || [[ -n "$entry" ]]; do
    [[ -n "$entry" ]] || fail "Release archive contains an empty path"
    [[ "$entry" != /* ]] || fail "Release archive contains an absolute path: ${entry}"
    IFS='/' read -r -a components <<< "$entry"
    for component in "${components[@]}"; do
      [[ "$component" != ".." ]] || fail "Release archive contains path traversal: ${entry}"
    done
    if grep -Fqx -- "$entry" "$seen_file"; then
      fail "Release archive contains a duplicate path: ${entry}"
    fi
    printf '%s\n' "$entry" >> "$seen_file"
    if [[ "$entry" == "$binary_name" ]]; then
      exact_binary_entries=$((exact_binary_entries + 1))
    elif [[ "${entry##*/}" == "$binary_name" ]]; then
      fail "Release archive contains a nested public executable: ${entry}"
    fi
  done < "$listing_file"
  if ((exact_binary_entries != 1)); then
    fail "Release archive must contain exactly one top-level ${binary_name} executable"
  fi
}

cleanup() {
  if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
    rm -rf -- "$TEMP_DIR"
  fi
}

install_release() {
  local app_name="$1"
  local repo="$2"
  local version="$3"
  local asset_name="$4"
  local binary_name="$5"
  local base_url
  local tmp_dir

  base_url="$(release_base_url "$repo" "$version")"
  tmp_dir="$(mktemp -d)"
  TEMP_DIR="$tmp_dir"

  log "Downloading ${app_name} (${version})..."
  download_file "${base_url}/${asset_name}" "${tmp_dir}/${asset_name}"

  download_file "${base_url}/SHA256SUMS" "${tmp_dir}/SHA256SUMS"
  (cd "$tmp_dir" && verify_checksum "SHA256SUMS" "$asset_name" "SHA256SUMS.selected")

  validate_archive_layout \
    "${tmp_dir}/${asset_name}" \
    "$binary_name" \
    "${tmp_dir}/archive.list"

  mkdir -p "${tmp_dir}/extract"
  tar -xzf "${tmp_dir}/${asset_name}" \
    -C "${tmp_dir}/extract" \
    --no-same-owner \
    --no-same-permissions \
    -- "$binary_name"

  local extracted_binary="${tmp_dir}/extract/${binary_name}"
  [[ -f "$extracted_binary" && ! -L "$extracted_binary" && -x "$extracted_binary" ]] || \
    fail "Archive did not contain a regular executable ${binary_name}"

  mkdir -p "$INSTALL_DIR"
  install -m 0755 "$extracted_binary" "${INSTALL_DIR}/${binary_name}"
  log "Installed ${binary_name} to ${INSTALL_DIR}/${binary_name}"
}

case "$(uname -s)" in
  Linux) ;;
  *)
    fail "This installer supports Linux only. On macOS, run:
  brew trust --formula bluearchio/tap/bluearch-aws-core
  brew install bluearchio/tap/bluearch-aws-core"
    ;;
esac

case "$(uname -m)" in
  x86_64|amd64) ;;
  *) fail "Unsupported architecture: $(uname -m). Current release assets support linux-x86_64." ;;
esac

require_command curl
require_command tar
require_command sha256sum
require_command install
require_command grep

trap cleanup EXIT

install_release "$APP_NAME" "$REPO" "$VERSION" "$ASSET_NAME" "$BINARY_NAME"

if ! command -v "$BINARY_NAME" >/dev/null 2>&1; then
  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) warn "${INSTALL_DIR} is not on PATH. Add it with: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
  esac
fi

log "Start core with: ${BINARY_NAME} start --daemon"
