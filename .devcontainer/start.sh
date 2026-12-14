#!/usr/bin/env bash
# Runs automatically when someone opens this repository in GitHub Codespaces:
# starts the analyzer on port 8000 (Codespaces opens it in a browser tab).
cd "$(dirname "$0")/.." || exit 1
PY=python
[ -x .venv/bin/python ] && PY="$PWD/.venv/bin/python"

if curl -sf http://127.0.0.1:8000/api/health > /dev/null 2>&1; then
  echo "The analyzer is already running. Open the Ports tab and click the globe icon next to port 8000."
  exit 0
fi

cd backend || exit 1
echo "Starting the Email Threat Analyzer on port 8000..."
echo "Click 'Load sample' on the page to try it with example headers."
"$PY" -m uvicorn main:app --host 127.0.0.1 --port 8000
