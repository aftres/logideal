@echo off
title LogiDeal
cd /d %~dp0
if "%PORT%"=="" set "PORT=8787"
echo Starting LogiDeal... the browser will open http://127.0.0.1:%PORT%/
echo Close this window to stop the server.
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js not found. Install Node.js 18+ from https://nodejs.org/ and try again.
  pause
  exit /b 1
)
start "" /min cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:%PORT%/"
node bin\logideal.js
echo.
echo Server stopped.
pause
