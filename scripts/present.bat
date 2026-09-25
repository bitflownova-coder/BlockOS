@echo off
rem BlockOS live demo. Double-click to open the web presenter (Start / Run scene / Stop, explanations, live log).
rem   present.bat                      web presenter (scripts/present_server.py) in your browser
rem   present.bat --terminal [opts]    terminal presenter (scripts/present.py): --from 6  --auto 8  --no-browser
rem The same launcher is at the project root.
setlocal
chcp 65001 >nul
cd /d "%~dp0.."
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo The BlockOS virtual environment was not found. Run scripts\bootstrap_dev.ps1 first.
  pause
  exit /b 1
)
title BlockOS - live demo
if /i "%~1"=="--terminal" (
  "%PY%" scripts\present.py %2 %3 %4 %5 %6 %7 %8 %9
) else (
  echo Opening the BlockOS presenter in your browser. Keep this window open; close it to quit.
  "%PY%" scripts\present_server.py %*
)
set "CODE=%ERRORLEVEL%"
echo.
pause
exit /b %CODE%
