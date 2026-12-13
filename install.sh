#!/data/data/com.termux/files/usr/bin/bash
#
# Negator installer for Termux (Android, aarch64, no root).
#
# What it does:
#   1. (unless --no-upgrade) refreshes Termux packages with the SAFE dpkg
#      options: --force-confdef --force-confold  (NEVER --force-confnew).
#   2. ensures 'python' is installed.
#   3. VERIFIES every project file exists before anything uses it.
#   4. runs the test suite as an on-device smoke check.
#   5. prints exactly how to play.
#
# Usage:
#   bash install.sh               # full install (refresh + upgrade + verify + test)
#   bash install.sh --no-upgrade  # skip 'pkg update/upgrade' (offline / fast)
#   bash install.sh --no-test     # skip the smoke test
#
# The game itself is pure-Python standard library: no network, no pip deps.

set -euo pipefail

# --- locate ourselves so the script works from any directory -------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

DO_UPGRADE=1
DO_TEST=1
for arg in "$@"; do
  case "$arg" in
    --no-upgrade) DO_UPGRADE=0 ;;
    --no-test)    DO_TEST=0 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg (try --help)"; exit 2 ;;
  esac
done

say()  { printf '\n\033[1;95m==>\033[0m %s\n' "$*"; }
ok()   { printf '    \033[92mok\033[0m %s\n' "$*"; }
die()  { printf '\n\033[91mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# --- 0. sanity: are we in Termux? ----------------------------------------
IN_TERMUX=0
if [ -n "${PREFIX:-}" ] && printf '%s' "${PREFIX:-}" | grep -q 'com.termux'; then
  IN_TERMUX=1
elif command -v pkg >/dev/null 2>&1; then
  IN_TERMUX=1
fi

if [ "$IN_TERMUX" -eq 1 ]; then
  say "Termux detected."
else
  say "Not Termux (no 'pkg'). Treating this as a generic machine with python3."
  DO_UPGRADE=0
fi

# --- 1. package refresh, with SAFE conffile handling ---------------------
if [ "$DO_UPGRADE" -eq 1 ]; then
  say "Refreshing Termux packages (safe conffile mode: confdef + confold)."
  # These dpkg options keep YOUR existing config files on conflict and never
  # force the package maintainer's version. --force-confnew is deliberately
  # NOT used.
  pkg update -y \
    -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold
  pkg upgrade -y \
    -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold
  ok "packages refreshed"
else
  say "Skipping pkg update/upgrade (--no-upgrade or non-Termux)."
fi

# --- 2. ensure python --------------------------------------------------
if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
  if [ "$IN_TERMUX" -eq 1 ]; then
    say "Installing python."
    pkg install -y python \
      -o Dpkg::Options::=--force-confdef \
      -o Dpkg::Options::=--force-confold
  else
    die "python is not installed and this is not Termux; install Python 3 first."
  fi
fi

# pick an interpreter
PY="$(command -v python3 || command -v python)"
[ -n "$PY" ] || die "no python interpreter found after install"
PYVER="$("$PY" -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
ok "python interpreter: $PY (Python $PYVER)"

# require 3.8+
"$PY" - <<'PYEOF' || die "Python 3.8+ required"
import sys
raise SystemExit(0 if sys.version_info[:2] >= (3, 8) else 1)
PYEOF
ok "python version is supported (>= 3.8)"

# --- 3. VERIFY every project file exists before use ----------------------
say "Verifying project files."
REQUIRED=(
  "negator/__init__.py"
  "negator/__main__.py"
  "negator/kernel.py"
  "negator/api.py"
  "negator/overlord.py"
  "negator/principles.py"
  "negator/missions.py"
  "negator/cli.py"
  "tests/test_kernel.py"
  "tests/test_overlord.py"
  "tests/test_missions.py"
  "tests/test_cli.py"
)
missing=0
for f in "${REQUIRED[@]}"; do
  if [ -f "$SCRIPT_DIR/$f" ]; then
    ok "found $f"
  else
    printf '    \033[91mMISSING\033[0m %s\n' "$f"
    missing=1
  fi
done
[ "$missing" -eq 0 ] || die "one or more required files are missing; aborting."

# --- 3b. verify the package imports and byte-compiles --------------------
say "Byte-compiling the package."
"$PY" -m py_compile \
  "$SCRIPT_DIR"/negator/*.py "$SCRIPT_DIR"/tests/*.py \
  || die "a source file failed to compile"
ok "all sources compile"

"$PY" -c "import sys; sys.path.insert(0,'$SCRIPT_DIR'); import negator; print('    import ok: negator', negator.__version__)" \
  || die "package import failed"

# --- 4. on-device smoke test --------------------------------------------
if [ "$DO_TEST" -eq 1 ]; then
  say "Running the test suite on this device."
  ( cd "$SCRIPT_DIR" && "$PY" -m unittest discover -s tests ) \
    || die "tests failed on this device; do NOT consider the install good."
  ok "all tests passed on device"
else
  say "Skipping tests (--no-test)."
fi

# --- 5. done -------------------------------------------------------------
say "Negator is installed and verified."
cat <<EOF

  Play it:
    cd "$SCRIPT_DIR"
    $PY -m negator                 # interactive menu
    $PY -m negator --demo          # auto-play every mission
    $PY -m negator --mission 1     # one mission (attack + legit path)
    $PY -m negator --play 1        # free-play sandbox on mission 1
    ./run.sh                       # same as 'python -m negator'

  Enjoy fighting the Overlord.
EOF
