@echo off
setlocal
cd /d "%~dp0"
set "report=Rootline-%RANDOM%-%RANDOM%.html"
py -3 rootline.py windows.xml --auto --html "%report%"
if errorlevel 1 (
  pause
  exit /b 1
)
start "" "%report%"
