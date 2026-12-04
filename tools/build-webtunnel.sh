#!/usr/bin/env bash
#
# Build the WebTunnel client for the Orange Pi 4 Pro (linux/arm64).
#
# The deployed binary is pinned to a fixed upstream version.  The build is
# fully static (CGO_ENABLED=0) so the target device does not need Go, libc
# headers, or network access at runtime.
#
# Usage:
#   tools/build-webtunnel.sh                 # build v0.0.7 for linux/arm64
#   VERSION=0.0.7 tools/build-webtunnel.sh   # explicit version
#   WEBTUNNEL_SRC=/path/to/checkout tools/build-webtunnel.sh
#
# Environment:
#   VERSION        upstream webtunnel version (default: 0.0.7)
#   GOOS           target OS (default: linux)
#   GOARCH         target architecture (default: arm64)
#   WEBTUNNEL_SRC  optional local source checkout; when set, the script builds
#                  ./main/client from that directory instead of downloading the
#                  pinned module version.

set -euo pipefail

VERSION="${VERSION:-0.0.7}"
GOOS="${GOOS:-linux}"
GOARCH="${GOARCH:-arm64}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${ROOT_DIR}/bin"
OUT="${OUT_DIR}/webtunnel-client"
MODULE="gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel"

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

command -v go >/dev/null 2>&1 || die "Go toolchain not found in PATH"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"

go_version="$(go env GOVERSION 2>/dev/null || true)"
[[ "${go_version}" =~ ^go([0-9]+)\.([0-9]+) ]] \
    || die "cannot determine Go version (got '${go_version}')"
if (( BASH_REMATCH[1] < 1 || (BASH_REMATCH[1] == 1 && BASH_REMATCH[2] < 18) )); then
    die "Go >= 1.18 is required, found ${go_version}"
fi

mkdir -p "${OUT_DIR}"
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/webtunnel-build.XXXXXX")"
cleanup() {
    chmod -R u+w "${tmpdir}" 2>/dev/null || true
    rm -rf "${tmpdir}"
}
trap cleanup EXIT

build_args=(-trimpath -ldflags="-s -w")
export GOPATH="${tmpdir}/gopath"
mkdir -p "${GOPATH}"

printf 'Building WebTunnel client v%s for %s/%s with %s\n' \
    "${VERSION}" "${GOOS}" "${GOARCH}" "${go_version}"

if [[ -n "${WEBTUNNEL_SRC:-}" ]]; then
    [[ -f "${WEBTUNNEL_SRC}/go.mod" ]] \
        || die "WEBTUNNEL_SRC does not look like a webtunnel checkout: ${WEBTUNNEL_SRC}"
    (
        cd "${WEBTUNNEL_SRC}"
        GOOS="${GOOS}" \
        GOARCH="${GOARCH}" \
        CGO_ENABLED=0 \
            go build "${build_args[@]}" -o "${tmpdir}/client" ./main/client
    )
else
    # "go install" refuses to install cross-compiled binaries when GOBIN is
    # set, so use a temporary GOPATH and locate the result afterwards.
    GOOS="${GOOS}" \
    GOARCH="${GOARCH}" \
    CGO_ENABLED=0 \
        go install "${build_args[@]}" "${MODULE}/main/client@v${VERSION}"
    built="$(find "${GOPATH}/bin" -type f -name client -print -quit 2>/dev/null || true)"
    [[ -n "${built}" ]] || die "build did not produce a client binary"
    install -m 0755 "${built}" "${tmpdir}/client"
fi

[[ -f "${tmpdir}/client" ]] || die "build did not produce a client binary"

install -m 0755 "${tmpdir}/client" "${OUT}"
hash="$(sha256sum "${OUT}" | awk '{print $1}')"
printf '%s  %s\n' "${hash}" "$(basename "${OUT}")" > "${OUT}.sha256"

printf '\nBuilt: %s\n' "${OUT}"
file "${OUT}"
printf 'SHA256: %s\n' "${hash}"
