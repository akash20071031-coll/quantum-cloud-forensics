@echo off
cd /d "%~dp0"
echo Starting QCCF FastAPI Backend on http://127.0.0.1:8000 ...
set PYTHONPATH=%~dp0backend
"%~dp0.venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
