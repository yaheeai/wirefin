#!/usr/bin/env bash
# Package Wirefin Desktop + CLI into a standard Debian/Ubuntu/Kylin/UOS .deb installer.
set -euo pipefail

TARGET_DIR=""
OUT_FILE=""
VERSION=""
ARCH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-dir) TARGET_DIR="${2:-}"; shift 2 ;;
    --out-file) OUT_FILE="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --arch) ARCH="${2:-}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -z "$TARGET_DIR" || -z "$OUT_FILE" || -z "$ARCH" ]]; then
  echo "Usage: $0 --target-dir <dir> --out-file <path.deb> --arch <amd64|arm64> [--version <ver>]" >&2
  exit 1
fi

if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)"
  VERSION="${VERSION:-0.1.0}"
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/usr/share/applications" \
  "$STAGE/usr/share/icons/hicolor/512x512/apps" \
  "$STAGE/usr/share/wirefin" \
  "$STAGE/usr/share/doc/wirefin"

install -m 0755 "$TARGET_DIR/wirefin-desktop" "$STAGE/usr/bin/wirefin-desktop"
install -m 0755 "$TARGET_DIR/wirefin" "$STAGE/usr/bin/wirefin"
install -m 0755 "$REPO_ROOT/scripts/install-mcp.sh" "$STAGE/usr/share/wirefin/install-mcp.sh"
install -m 0644 "$REPO_ROOT/packaging/linux/wirefin.desktop" "$STAGE/usr/share/applications/wirefin.desktop"
install -m 0644 "$REPO_ROOT/assets/brand/wirefin-icon-ui-512.png" "$STAGE/usr/share/icons/hicolor/512x512/apps/wirefin.png"
install -m 0644 "$REPO_ROOT/LICENSE" "$STAGE/usr/share/doc/wirefin/LICENSE"
install -m 0644 "$REPO_ROOT/NOTICE" "$STAGE/usr/share/doc/wirefin/NOTICE"
install -m 0644 "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/usr/share/doc/wirefin/THIRD_PARTY_NOTICES.md"

INSTALLED_KB="$(du -sk "$STAGE/usr" | awk '{print $1}')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: wirefin
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Depends: libc6, libpcap0.8 | libpcap0.8t64, libxkbcommon0, libxkbcommon-x11-0, libxcb1, libxcb-shape0, libxcb-xfixes0, libwayland-client0, libfontconfig1, libfreetype6, libvulkan1, curl
Recommends: xdg-desktop-portal
Maintainer: Sichuan Yahee Technology Co., Ltd. <liushujie@yaheeai.com>
Homepage: https://github.com/yaheeai/wirefin
Description: Flow-first network packet analyzer, deep L7 dissector & AI/MCP workbench
 Wirefin is a native desktop and CLI network analyzer built in safe Rust + GPUI.
 It reconstructs packets into correlated flow chains across HTTP/1.1, HTTP/2,
 gRPC, WebSocket, Redis, MySQL, PostgreSQL, Kafka, Oracle TNS, and TLS/TLCP,
 and exposes 16 forensic & capture tools over dual-mode MCP.
EOF

dpkg-deb --root-owner-group --build "$STAGE" "$OUT_FILE"
echo "[wirefin] Created DEB -> $OUT_FILE (${ARCH}, v${VERSION})"
