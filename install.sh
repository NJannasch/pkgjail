#!/bin/sh
set -eu
umask 077

REPO="NJannasch/pkgjail"
INSTALL_DIR="${PKGJAIL_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${PKGJAIL_VERSION:-latest}"

# Validate VERSION strictly to prevent URL path traversal or query injection.
case "$VERSION" in
  latest) ;;
  v[0-9]*)
    if ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
      echo "pkgjail: invalid PKGJAIL_VERSION: $VERSION" >&2
      exit 1
    fi
    ;;
  *)
    echo "pkgjail: invalid PKGJAIL_VERSION: $VERSION (expected 'latest' or semver tag like v0.3.0)" >&2
    exit 1
    ;;
esac

os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)

case "$os" in
  linux|darwin) ;;
  *) echo "pkgjail: unsupported OS: $os" >&2; exit 1 ;;
esac

case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) echo "pkgjail: unsupported architecture: $arch" >&2; exit 1 ;;
esac

asset="pkgjail_${os}_${arch}"
if [ "$VERSION" = "latest" ]; then
  base_url="https://github.com/${REPO}/releases/latest/download"
else
  base_url="https://github.com/${REPO}/releases/download/${VERSION}"
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT INT TERM

echo "Downloading ${asset} (${VERSION})..."
curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/${asset}" -o "${tmpdir}/${asset}"
curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/checksums.txt" -o "${tmpdir}/checksums.txt"

expected=$(grep -m1 -E "^[0-9a-f]{64}  ${asset}\$" "${tmpdir}/checksums.txt" | awk '{print $1}' || true)
if [ -z "$expected" ]; then
  echo "pkgjail: checksum entry not found for ${asset}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "${tmpdir}/${asset}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "${tmpdir}/${asset}" | awk '{print $1}')
else
  echo "pkgjail: neither sha256sum nor shasum found; refusing unverified install" >&2
  exit 1
fi

if [ "$actual" != "$expected" ]; then
  echo "pkgjail: SHA256 mismatch!" >&2
  echo "  expected: $expected" >&2
  echo "  actual:   $actual" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
install -m 755 "${tmpdir}/${asset}" "${INSTALL_DIR}/pkgjail"

echo "Installed pkgjail to ${INSTALL_DIR}/pkgjail (SHA256 verified)."
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Note: add ${INSTALL_DIR} to your PATH (e.g. export PATH=\"${INSTALL_DIR}:\$PATH\")." ;;
esac
