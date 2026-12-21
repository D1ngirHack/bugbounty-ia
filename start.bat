@echo off
REM Arranca backend (8000) y frontend (5173) en desarrollo. Windows.
cd /d %~dp0

if not exist backend\.venv (
  python -m venv backend\.venv
  backend\.venv\Scripts\pip install -r backend\requirements.txt
)
start "BugBounty AI backend" cmd /c "cd backend && .venv\Scripts\uvicorn app.main:app --host 127.0.0.1 --port 8000"

cd frontend
if not exist node_modules call npm install
call npm run dev
