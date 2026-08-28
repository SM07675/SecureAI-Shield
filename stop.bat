@echo off
title SecureAI Shield — Shutdown
color 0C

echo ================================================================
echo          SECUREAI SHIELD - SHUTTING DOWN SERVICES
echo ================================================================
echo.

echo [*] Stopping Backend (Uvicorn / Python on Port 8000)...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000') do (
    taskkill /F /PID %%a 2>nul
)

echo [*] Stopping Frontend (Vite / Node on Port 5173)...
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :5173') do (
    taskkill /F /PID %%a 2>nul
)

echo.
echo [OK] All SecureAI Shield processes stopped.
echo ================================================================
echo.
pause
