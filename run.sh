#!/data/data/com.termux/files/usr/bin/bash
# Convenience launcher: runs Negator from this script's directory.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$(command -v python3 || command -v python)"
[ -n "$PY" ] || { echo "python not found; run install.sh first" >&2; exit 1; }
cd "$SCRIPT_DIR"
exec "$PY" -m negator "$@"
