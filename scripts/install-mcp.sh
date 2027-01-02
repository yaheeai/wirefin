#!/usr/bin/env bash
# Wirefin MCP one-step installer / Wirefin MCP 一键安装脚本
# Supports both zero-port on-demand `stdio` mode (read-only by default; live capture
# tools are opt-in via `wirefin mcp --stdio --allow-capture`)
# and loopback-only `http` mode (`http://127.0.0.1:<port>/mcp`).
set -euo pipefail

MODE="stdio"
CLIENT="all"
PORT="17890"
TOKEN=""
UNINSTALL=0
SKIP_LINK=0
NO_BUILD=0

usage() {
  cat <<'EOF'
Wirefin MCP Installer / Wirefin MCP 安装脚本

Usage:
  ./scripts/install-mcp.sh [options]

Options:
  --stdio             Install zero-port on-demand stdio MCP (default; read-only, live capture is opt-in)
  --http              Install loopback-only live HTTP MCP (http://127.0.0.1:<port>/mcp)
  --both              Install both `wirefin` (stdio) and `wirefin-live` (loopback HTTP)
  --mode <m>          Same as above: stdio | http | both
  --client <name>     Target client: all (default) | dsh | claude-code | cursor | codex | gemini | antigravity | claude-desktop
  --port <port>       Loopback HTTP MCP port (default: 17890, strictly bound to 127.0.0.1)
  --token <secret>    Required for HTTP unless WIREFIN_MCP_TOKEN is set
  --uninstall         Remove Wirefin MCP registration from detected client(s)
  --skip-link         Do not symlink binary to ~/.local/bin/wirefin
  --no-build          Do not run cargo build if target/release/wirefin is missing
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stdio) MODE="stdio"; shift ;;
    --http) MODE="http"; shift ;;
    --both) MODE="both"; shift ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --client) CLIENT="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --skip-link) SKIP_LINK=1; shift ;;
    --no-build) NO_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_PATH="$REPO_ROOT/target/release/wirefin"

if [[ ! -x "$BIN_PATH" ]]; then
  if command -v wirefin >/dev/null 2>&1; then
    BIN_PATH="$(command -v wirefin)"
  elif [[ "$NO_BUILD" -eq 0 && -f "$REPO_ROOT/Cargo.toml" ]]; then
    echo "[wirefin] Building release CLI (wirefin-cli)..."
    if command -v rustup >/dev/null 2>&1; then
      export RUSTC="$(rustup which --toolchain stable rustc)"
      export RUSTDOC="$(rustup which --toolchain stable rustdoc)"
      CARGO_BIN="$(rustup which --toolchain stable cargo)"
    else
      CARGO_BIN="cargo"
    fi
    (cd "$REPO_ROOT" && "$CARGO_BIN" build --locked --release -p wirefin-cli)
  fi
fi

if [[ ! -x "$BIN_PATH" ]]; then
  echo "[wirefin] Error: wirefin CLI binary not found at $BIN_PATH" >&2
  echo "          Run: cargo build --locked --release -p wirefin-cli" >&2
  exit 1
fi

EFFECTIVE_BIN="$BIN_PATH"
if [[ "$SKIP_LINK" -eq 0 && "$UNINSTALL" -eq 0 ]]; then
  LOCAL_BIN_DIR="$HOME/.local/bin"
  mkdir -p "$LOCAL_BIN_DIR"
  if [[ "$BIN_PATH" -ef "$LOCAL_BIN_DIR/wirefin" ]]; then
    EFFECTIVE_BIN="$LOCAL_BIN_DIR/wirefin"
  else
    ln -sf "$BIN_PATH" "$LOCAL_BIN_DIR/wirefin"
    EFFECTIVE_BIN="$LOCAL_BIN_DIR/wirefin"
    echo "[wirefin] Linked CLI -> $EFFECTIVE_BIN"
  fi
  case ":${PATH:-}:" in
    *":$LOCAL_BIN_DIR:"*) ;;
    *)
      echo "[wirefin] Note: $LOCAL_BIN_DIR is not in your PATH."
      echo "          Add this to ~/.zshrc or ~/.bashrc:"
      echo "          export PATH=\"\$HOME/.local/bin:\$PATH\""
      ;;
  esac
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
  echo "[wirefin] Uninstalling MCP registration (mode=$MODE, client=$CLIENT)..."
  "$EFFECTIVE_BIN" mcp uninstall --mode "$MODE" --client "$CLIENT"
  exit 0
fi

INSTALL_ARGS=(mcp install --mode "$MODE" --client "$CLIENT" --port "$PORT" --binary "$EFFECTIVE_BIN")
if [[ -n "$TOKEN" ]]; then
  INSTALL_ARGS+=(--token "$TOKEN")
fi

echo "[wirefin] Installing MCP registration (mode=$MODE, client=$CLIENT, loopback port=$PORT)..."
"$EFFECTIVE_BIN" "${INSTALL_ARGS[@]}"

echo ""
echo "[wirefin] Checking status & capture readiness:"
"$EFFECTIVE_BIN" mcp status
