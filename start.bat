@echo off
REM Double-click this file (Windows) to start the Online Voting System.
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js is not installed. Download it from https://nodejs.org ^(version 22.13 or newer^), then try again.
  pause
  exit /b 1
)

if not exist node_modules (
  echo First run: installing packages ^(needs internet, takes a minute^)...
  call npm install || (pause & exit /b 1)
)

echo Starting the Online Voting System...
echo Open http://localhost:3000 in your browser. Keep this window open; close it to stop.
start "" http://localhost:3000
call npm start
pause
