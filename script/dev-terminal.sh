#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUN_HOME="${BUN_INSTALL:-$HOME/.bun}"
BUN_BIN="$BUN_HOME/bin/bun"
DEV_HOME="${NUMASEC_TEST_HOME:-/tmp/numasec-dev-home}"

export BUN_INSTALL="$BUN_HOME"
export PATH="$BUN_HOME/bin:$PATH"
export NUMASEC_TEST_HOME="$DEV_HOME"
export XDG_DATA_HOME="${XDG_DATA_HOME:-$DEV_HOME/.local/share}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$DEV_HOME/.config}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-$DEV_HOME/.cache}"
export XDG_STATE_HOME="${XDG_STATE_HOME:-$DEV_HOME/.local/state}"

if [[ ! -x "$BUN_BIN" ]] && ! command -v bun >/dev/null 2>&1; then
  cat >&2 <<'EOF'
Bun nao foi encontrado.

Instale com:
  curl -fsSL https://bun.sh/install | bash

Depois rode novamente:
  ./script/dev-terminal.sh
EOF
  exit 127
fi

mkdir -p "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME"

cd "$ROOT_DIR"
exec bun dev "$@"
