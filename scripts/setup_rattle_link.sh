#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${RATTLE_HOME:-}" ]]; then
  CANDIDATE="$RATTLE_HOME"
elif [[ -d "/opt/rattle/rattle" ]]; then
  CANDIDATE="/opt/rattle/rattle"
elif [[ -d "/opt/rattle" && -f "/opt/rattle/MODULE.bazel" ]]; then
  CANDIDATE="/opt/rattle"
elif [[ -d "$HOME/Dev/rattle/rattle" ]]; then
  CANDIDATE="$HOME/Dev/rattle/rattle"
else
  echo "error: RATTLE_HOME not set and rattle SDK not found at /opt/rattle or ~/Dev/rattle/rattle" >&2
  exit 1
fi
ln -sfn "$CANDIDATE" "$ROOT/.rattle-sdk"
echo "Linked $ROOT/.rattle-sdk -> $CANDIDATE (read-only)"
