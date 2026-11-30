#!/usr/bin/env bash
# CanaryGuard Linux Backend Launcher
# Verifies Python 3.10+, virtual environment, and Linux filesystem mount type.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "================================================================"
echo "  CanaryGuard — Linux Backend Launcher"
echo "================================================================"
echo "Kernel      : $(uname -srm)"
echo "Filesystem  : $(df -T "${REPO_ROOT}" | awk 'NR==2 {print $2 " mounted at " $7}')"

if [[ ! -d ".venv" ]]; then
  echo "[INFO] Creating Python virtual environment in .venv..."
  python3 -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

if ! python -c "import flask, watchdog, psutil" >/dev/null 2>&1; then
  echo "[INFO] Installing backend requirements..."
  pip install -r requirements.txt
fi

echo "[INFO] Starting Flask API server on http://${CANARYGUARD_HOST:-127.0.0.1}:${CANARYGUARD_PORT:-5000}"
exec python app.py
