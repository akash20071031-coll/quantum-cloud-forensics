$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Starting QCCF Backend and Frontend..." -ForegroundColor Cyan

Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; `$env:PYTHONPATH='$Root\backend'; & '$Root\.venv\Scripts\python.exe' -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Start-Sleep -Seconds 2
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\frontend'; npm run dev"

Write-Host "Forensic UI URL: http://127.0.0.1:5173" -ForegroundColor Green
Write-Host "FastAPI Docs URL: http://127.0.0.1:8000/docs" -ForegroundColor Green
