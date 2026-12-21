#!/usr/bin/env bash
# Arranca backend (8000) y frontend (5173) en desarrollo. Linux / Kali / WSL / macOS.
set -e
cd "$(dirname "$0")"

if [ ! -d backend/.venv ]; then
  python3 -m venv backend/.venv
  backend/.venv/bin/pip install -r backend/requirements.txt
fi
(cd backend && .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000) &
BACK=$!
trap "kill $BACK 2>/dev/null" EXIT

cd frontend
[ -d node_modules ] || npm install
npm run dev
