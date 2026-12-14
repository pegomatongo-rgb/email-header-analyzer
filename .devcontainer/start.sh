#!/usr/bin/env bash
# Starts the analyzer on port 8000 inside GitHub Codespaces.
#   start.sh            run the server (used by postStartCommand, in the background,
#                       so it runs whether or not a browser is attached)
#   start.sh --attach   used when the editor attaches: waits for that server and
#                       prints how to open it; starts it here only if it never came up
cd "$(dirname "$0")/.." || exit 1
PY=python
[ -x .venv/bin/python ] && PY="$PWD/.venv/bin/python"
URL=http://127.0.0.1:8000/api/health

up() { curl -sf "$URL" > /dev/null 2>&1; }

if [ "$1" = "--attach" ]; then
  for _ in $(seq 1 30); do up && break; sleep 1; done
fi

if up; then
  echo "The Email Threat Analyzer is running."
  echo "If no browser tab opened, open the Ports tab and click the globe icon next to port 8000."
  echo "Then click 'Load sample' and 'Analyze Threat'."
  exit 0
fi

cd backend || exit 1
echo "Starting the Email Threat Analyzer on port 8000..."
exec "$PY" -m uvicorn main:app --host 127.0.0.1 --port 8000
