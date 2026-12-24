@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>&1
if errorlevel 1 (
  echo Install Node.js 24 LTS from https://nodejs.org/ and reopen this file.
  pause
  exit /b 1
)
node -e "if(process.versions.node.split('.')[0]!=='24')process.exit(1)"
if errorlevel 1 (
  echo Please use Node.js 24 LTS. Your current version:
  node -v
  pause
  exit /b 1
)
if not exist "node_modules\.package-lock.json" (
  echo Installing locked project dependencies...
  call npm ci --no-audit --no-fund
  if errorlevel 1 (
    echo Installation failed. Check your connection and run again.
    pause
    exit /b 1
  )
)
call npm run setup
if errorlevel 1 (
  pause
  exit /b 1
)
echo.
echo Starting Secure Login System...
echo Keep the server window open. Close it to stop the app.
start "Secure Login System Server" cmd /k "npm start"
timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:3000/"
endlocal
