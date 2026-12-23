#!/usr/bin/env bash
# 1-line CI installer for Sonny Crypt headless CLI on Linux (x86_64) & macOS (arm64).
# Supports public PhanCongVuDuc/Sonny.Releases, private GitHub Internal Releases (--repo),
# and file:// / https:// mirrors with mandatory SHA-256 verification and zero token leakage.

set -euo pipefail

DEFAULT_PUBLIC_REPO="PhanCongVuDuc/Sonny.Releases"
VERSION="${SONNY_CRYPT_VERSION:-latest}"
REPO="${SONNY_CRYPT_GITHUB_REPO:-${DEFAULT_PUBLIC_REPO}}"
API_BASE_URL="${SONNY_CRYPT_GITHUB_API_URL:-https://api.github.com}"
INSTALL_DIR="${SONNY_CRYPT_INSTALL_DIR:-}"
BASE_URL="${SONNY_CRYPT_RELEASE_BASE_URL:-}"
PLATFORM_OVERRIDE=""
AUTH_TOKEN="${SONNY_ECOSYSTEM_TOKEN:-${GITHUB_TOKEN:-}}"
TMP_WORK_DIR=""

cleanup() {
  if [[ -n "${TMP_WORK_DIR}" && -d "${TMP_WORK_DIR}" ]]; then
    rm -rf "${TMP_WORK_DIR}"
  fi
}
trap cleanup EXIT

fail() {
  local code="$1"
  local msg="$2"
  if [[ -n "${AUTH_TOKEN}" ]]; then
    msg="${msg//${AUTH_TOKEN}/***REDACTED***}"
  fi
  echo "[${code}] ${msg}" >&2
  if [[ "${code}" == "InvalidArguments" ]]; then
    exit 2
  fi
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      [[ $# -ge 2 ]] || fail "InvalidArguments" "Missing value for --version"
      VERSION="$2"
      shift 2
      ;;
    --repo)
      [[ $# -ge 2 ]] || fail "InvalidArguments" "Missing value for --repo"
      REPO="$2"
      shift 2
      ;;
    --api-base-url)
      [[ $# -ge 2 ]] || fail "InvalidArguments" "Missing value for --api-base-url"
      API_BASE_URL="$2"
      shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || fail "InvalidArguments" "Missing value for --install-dir"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --base-url)
      [[ $# -ge 2 ]] || fail "InvalidArguments" "Missing value for --base-url"
      BASE_URL="$2"
      shift 2
      ;;
    --platform-override)
      [[ $# -ge 2 ]] || fail "InvalidArguments" "Missing value for --platform-override"
      PLATFORM_OVERRIDE="$2"
      shift 2
      ;;
    *)
      fail "InvalidArguments" "Unknown option: $1"
      ;;
  esac
done

detect_rid() {
  local pair="$1"
  if [[ -z "${pair}" ]]; then
    pair="$(uname -s)-$(uname -m)"
  fi
  case "${pair}" in
    Linux-x86_64|Linux-amd64|linux-x64)
      echo "linux-x64"
      ;;
    Darwin-arm64|Darwin-aarch64|osx-arm64)
      echo "osx-arm64"
      ;;
    *)
      fail "UnsupportedPlatform" "Unsupported platform '${pair}'. Supported platforms: win-x64, linux-x64, osx-arm64."
      ;;
  esac
}

RID="$(detect_rid "${PLATFORM_OVERRIDE}")"
BASE_URL="${BASE_URL%/}"
API_BASE_URL="${API_BASE_URL%/}"

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target}" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target}" | awk '{print tolower($1)}'
  else
    fail "DownloadFailed" "Neither sha256sum nor shasum is available on this runner."
  fi
}

is_allowed_http_url() {
  local url="$1"
  [[ "${url}" == https://* || "${url}" == http://127.0.0.1* || "${url}" == http://localhost* ]]
}

download_url() {
  local url="$1"
  local dest="$2"
  local accept_header="${3:-}"

  if [[ "${url}" == file://* ]]; then
    local src_path="${url#file://}"
    src_path="${src_path//%20/ }"
    if [[ ! -f "${src_path}" ]]; then
      fail "DownloadFailed" "Failed to read local file URL '${url}' (file does not exist)."
    fi
    cp "${src_path}" "${dest}"
    return 0
  fi

  if ! is_allowed_http_url "${url}"; then
    fail "DownloadFailed" "Unsupported URL scheme in '${url}'. Only https://, loopback http://, and file:// are supported."
  fi

  local curl_args=(-fsSL --retry 3 --connect-timeout 15 -H "User-Agent: SonnyCrypt-CI-Installer" -o "${dest}")
  if [[ -n "${accept_header}" ]]; then
    curl_args+=(-H "Accept: ${accept_header}")
  fi
  if [[ -n "${AUTH_TOKEN}" ]]; then
    curl_args+=(-H "Authorization: Bearer ${AUTH_TOKEN}")
  fi

  local http_status
  if ! http_status="$(curl -w "%{http_code}" "${curl_args[@]}" "${url}" 2>/dev/null)"; then
    rm -f "${dest}"
    fail "DownloadFailed" "Failed to download '${url}' (HTTP status: ${http_status:-connection_error})."
  fi
}

resolve_public_latest_version() {
  if [[ "${BASE_URL}" == file://* ]]; then
    fail "InvalidArguments" "Explicit --version <X.Y.Z> (or SONNY_CRYPT_VERSION) is required when using a file:// mirror."
  fi

  local api_url="${API_BASE_URL}/repos/${DEFAULT_PUBLIC_REPO}/releases?per_page=30"
  local resp_file="${TMP_WORK_DIR}/releases.json"
  download_url "${api_url}" "${resp_file}" "application/vnd.github+json"

  local tag
  tag="$(python3 - "${resp_file}" <<'PY'
import json, re, sys
items = json.load(open(sys.argv[1], encoding="utf-8"))
for rel in items:
    if rel.get("draft"):
        continue
    m = re.match(r"^sonny-crypt-v(.+)$", str(rel.get("tag_name", "")))
    if m:
        print(m.group(1))
        sys.exit(0)
sys.exit(1)
PY
  )" || true
  if [[ -z "${tag}" ]]; then
    fail "DownloadFailed" "Could not find a published 'sonny-crypt-v*' release tag from '${api_url}'."
  fi
  echo "${tag}"
}

extract_private_asset_url() {
  local json_file="$1"
  local target_name="$2"
  python3 - "$json_file" "$target_name" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
target = sys.argv[2]
for asset in data.get("assets", []):
    if asset.get("name") == target and asset.get("url"):
        print(asset["url"])
        sys.exit(0)
sys.exit(1)
PY
}

SEMVER_REGEX='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.([1-9][0-9]*))?$'
if [[ -n "${VERSION}" && "${VERSION}" != "latest" && ! "${VERSION}" =~ ${SEMVER_REGEX} ]]; then
  fail "InvalidArguments" "Invalid Sonny SemVer 2.0.0 version '${VERSION}'."
fi

TMP_WORK_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t sonnycrypt_ci)"
USE_PRIVATE_API=0
if [[ -z "${BASE_URL}" && "${REPO}" != "${DEFAULT_PUBLIC_REPO}" ]]; then
  USE_PRIVATE_API=1
fi

PRIVATE_JSON="${TMP_WORK_DIR}/private-release.json"
ACCEPT_HEADER=""
if [[ "${USE_PRIVATE_API}" -eq 1 ]]; then
  if [[ -z "${AUTH_TOKEN}" ]]; then
    fail "MissingEcosystemToken" "SONNY_ECOSYSTEM_TOKEN or GITHUB_TOKEN is required to download from private repository '${REPO}'."
  fi
  if [[ "${VERSION}" == "latest" || -z "${VERSION}" ]]; then
    LIST_JSON="${TMP_WORK_DIR}/private-releases.json"
    download_url "${API_BASE_URL}/repos/${REPO}/releases?per_page=30" "${LIST_JSON}" "application/vnd.github+json"
    VERSION="$(python3 - "${LIST_JSON}" "${PRIVATE_JSON}" <<'PY'
import json, re, sys
items = json.load(open(sys.argv[1], encoding="utf-8"))
for rel in items:
    if rel.get("draft"):
        continue
    m = re.match(r"^v(.+)$", str(rel.get("tag_name", "")))
    if m:
        json.dump(rel, open(sys.argv[2], "w", encoding="utf-8"))
        print(m.group(1))
        sys.exit(0)
sys.exit(1)
PY
)" || fail "DownloadFailed" "No published 'v*' release tag found in '${REPO}'."
  else
    download_url "${API_BASE_URL}/repos/${REPO}/releases/tags/v${VERSION}" "${PRIVATE_JSON}" "application/vnd.github+json"
  fi
  ACCEPT_HEADER="application/octet-stream"
else
  EFFECTIVE_BASE="${BASE_URL:-https://github.com/${DEFAULT_PUBLIC_REPO}/releases}"
  if [[ "${VERSION}" == "latest" || -z "${VERSION}" ]]; then
    VERSION="$(resolve_public_latest_version)"
  fi
fi

if [[ ! "${VERSION}" =~ ${SEMVER_REGEX} ]]; then
  fail "InvalidArguments" "Invalid Sonny SemVer 2.0.0 version '${VERSION}'."
fi

ASSET_NAME="Sonny.Crypt-${VERSION}-cli-${RID}.tar.gz"
if [[ "${USE_PRIVATE_API}" -eq 1 ]]; then
  SHA_URL="$(extract_private_asset_url "${PRIVATE_JSON}" "SHA256SUMS.txt")" || fail "DownloadFailed" "Asset 'SHA256SUMS.txt' not found in '${REPO}' v${VERSION}."
  ASSET_URL="$(extract_private_asset_url "${PRIVATE_JSON}" "${ASSET_NAME}")" || fail "DownloadFailed" "Asset '${ASSET_NAME}' not found in '${REPO}' v${VERSION}."
else
  EFFECTIVE_BASE="${BASE_URL:-https://github.com/${DEFAULT_PUBLIC_REPO}/releases}"
  if [[ "${EFFECTIVE_BASE}" == */releases ]]; then
    DOWNLOAD_ROOT="${EFFECTIVE_BASE}/download/sonny-crypt-v${VERSION}"
  else
    DOWNLOAD_ROOT="${EFFECTIVE_BASE}"
  fi
  SHA_URL="${DOWNLOAD_ROOT}/SHA256SUMS.txt"
  ASSET_URL="${DOWNLOAD_ROOT}/${ASSET_NAME}"
fi

USE_DEFAULT_BIN_LINK=0
if [[ -z "${INSTALL_DIR}" ]]; then
  PAYLOAD_DIR="${HOME}/.local/share/sonny-crypt/${VERSION}"
  BIN_DIR="${HOME}/.local/bin"
  USE_DEFAULT_BIN_LINK=1
else
  PAYLOAD_DIR="${INSTALL_DIR}"
  BIN_DIR="${INSTALL_DIR}"
fi

SHA_TMP="${TMP_WORK_DIR}/SHA256SUMS.txt"
download_url "${SHA_URL}" "${SHA_TMP}" "${ACCEPT_HEADER}"

EXPECTED_HASH="$(awk -v asset="${ASSET_NAME}" '$2 == asset || $2 == ("*" asset) { print tolower($1); exit }' "${SHA_TMP}")"
if [[ -z "${EXPECTED_HASH}" || ! "${EXPECTED_HASH}" =~ ^[0-9a-f]{64}$ ]]; then
  fail "ChecksumMismatch" "SHA256SUMS.txt does not contain a valid SHA-256 entry for '${ASSET_NAME}'."
fi

STAMP_FILE="${PAYLOAD_DIR}/.sonnycrypt-sha256"
CLI_TARGET="${PAYLOAD_DIR}/sonnycrypt-cli"

if [[ -x "${CLI_TARGET}" && -f "${STAMP_FILE}" && "$(cat "${STAMP_FILE}")" == "${VERSION}:${EXPECTED_HASH}" ]]; then
  echo "[Sonny Crypt CI] Reusing verified cached CLI v${VERSION} (${RID}) at ${PAYLOAD_DIR}"
else
  ARCHIVE_TMP="${TMP_WORK_DIR}/${ASSET_NAME}"
  echo "[Sonny Crypt CI] Downloading ${ASSET_NAME}..."
  download_url "${ASSET_URL}" "${ARCHIVE_TMP}" "${ACCEPT_HEADER}"

  ACTUAL_HASH="$(compute_sha256 "${ARCHIVE_TMP}")"
  if [[ "${ACTUAL_HASH}" != "${EXPECTED_HASH}" ]]; then
    rm -f "${ARCHIVE_TMP}"
    fail "ChecksumMismatch" "SHA-256 mismatch for '${ASSET_NAME}': expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}. Temporary archive deleted."
  fi

  EXTRACT_TMP="${TMP_WORK_DIR}/extracted"
  mkdir -p "${EXTRACT_TMP}"
  tar -xzf "${ARCHIVE_TMP}" -C "${EXTRACT_TMP}"
  rm -f "${ARCHIVE_TMP}"

  mkdir -p "${PAYLOAD_DIR}"
  cp -R "${EXTRACT_TMP}/." "${PAYLOAD_DIR}/"
  chmod +x "${CLI_TARGET}"
  printf "%s:%s" "${VERSION}" "${EXPECTED_HASH}" > "${STAMP_FILE}"
fi

mkdir -p "${BIN_DIR}"
if [[ "${USE_DEFAULT_BIN_LINK}" -eq 1 ]]; then
  ln -sf "${CLI_TARGET}" "${BIN_DIR}/sonnycrypt-cli"
fi

if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "${BIN_DIR}" >> "${GITHUB_PATH}"
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) export PATH="${BIN_DIR}:${PATH}" ;;
esac

"${BIN_DIR}/sonnycrypt-cli" --version
