#!/usr/bin/env bash
# Starts the analyzer on port 8000 inside GitHub Codespaces.
#   start.sh --daemon   used by postStartCommand: starts the server in its own session
#                       and waits until it answers, so it keeps running whether or not
#                       a browser is attached (Codespaces kills anything a lifecycle
#                       hook leaves behind in its own session when the hook returns)
#   start.sh            run the server in the foreground
#   start.sh --attach   used when the editor attaches: waits for that server and
#                       prints how to open it; starts it here only if it never came up
cd "$(dirname "$0")/.." || exit 1
PY=python
[ -x .venv/bin/python ] && PY="$PWD/.venv/bin/python"
URL=http://127.0.0.1:8000/api/health

up() { curl -sf "$URL" > /dev/null 2>&1; }

if [ "$1" = "--daemon" ]; then
  up && exit 0
  setsid -f bash "$0" > /tmp/analyzer.log 2>&1 < /dev/null
  for _ in $(seq 1 60); do up && { echo "Analyzer is up on port 8000."; exit 0; }; sleep 1; done
  echo "Analyzer did not start; see /tmp/analyzer.log"; cat /tmp/analyzer.log; exit 0
fi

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
