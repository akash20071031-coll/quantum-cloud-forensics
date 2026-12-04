@echo off
cd /d "%~dp0"
echo Launching Quantum-Secure Cross-Provider Cloud Forensics...
start "QCCF Backend (FastAPI)" cmd /k "%~dp0start_backend.bat"
timeout /t 2 /nobreak >nul
start "QCCF Frontend (Vite)" cmd /k "%~dp0start_frontend.bat"
echo.
echo Backend API: http://127.0.0.1:8000/docs
echo Forensic UI: http://127.0.0.1:5173
