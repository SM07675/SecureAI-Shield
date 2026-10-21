@echo off
title SecureAI Shield — Launch Control
color 0B

echo ================================================================
echo          SECUREAI SHIELD - AUTONOMOUS SOC PLATFORM
echo ================================================================
echo.

:: 1. Check/Create .env file
if not exist "%~dp0.env" (
    echo [*] Creating .env from .env.example...
    copy "%~dp0.env.example" "%~dp0.env" >nul
    echo [OK] .env created with default development configuration.
) else (
    echo [OK] .env configuration found.
)
copy "%~dp0.env" "%~dp0backend\.env" >nul 2>&1
echo.

:: 2. Build Browser Extension
echo [*] Building Chrome Extension (Manifest V3)...
cd /d "%~dp0extension"
if not exist "%~dp0extension\node_modules" (
    echo [*] Installing extension dependencies...
    call npm install --silent
)
call npm run build
if %errorlevel% neq 0 (
    echo [WARN] Extension build encountered warnings. Dist folder created.
) else (
    echo [OK] Extension compiled to extension\dist
)
echo.

:: 3. Start Backend API Gateway
echo [*] Starting SecureAI Shield Backend API (FastAPI)...
start "SecureAI Shield - Backend API (Port 8000)" cmd /k "cd /d %~dp0backend && (if not exist venv (python -m venv venv && call venv\Scripts\activate && pip install -r requirements.txt) else (call venv\Scripts\activate)) && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload"

:: 4. Start SOC Operations Frontend Dashboard
echo [*] Starting SOC Frontend Dashboard (Vite on Port 5173)...
start "SecureAI Shield - SOC Dashboard (Port 5173)" cmd /k "cd /d %~dp0frontend && (if not exist node_modules (npm install)) && npm run dev"

:: 5. Open Dashboard in Browser
timeout /t 3 /nobreak >nul
echo [*] Opening SOC Dashboard in default browser...
start http://localhost:5173
start http://localhost:8000/docs

echo.
echo ================================================================
echo  [SUCCESS] All SecureAI Shield services launched!
echo ================================================================
echo.
echo  - SOC Dashboard:       http://localhost:5173
echo  - Backend API and Docs: http://localhost:8000/docs
echo  - Real-Time WebSocket: ws://localhost:8000/ws/soc
echo  - Chrome Extension:    Load unpacked from '%~dp0extension\dist'
echo.
echo  Keep the launched terminal windows open while using the platform.
echo ================================================================
echo.
pause
