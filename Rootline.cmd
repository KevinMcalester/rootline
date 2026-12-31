@echo off
setlocal
if "%~1"=="" (
  cd /d "%~dp0"
  py -3 "%~dp0rootline.py" --console
  if errorlevel 1 pause
) else (
  py -3 "%~dp0rootline.py" %*
)
