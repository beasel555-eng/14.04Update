@echo off
setlocal
title DM14.04 server
cd /d "%~dp0"

set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY python3 -c "import sys" >nul 2>&1 && set "PY=python3"
if not defined PY (
  echo Python 3 not found. Install it from python.org and tick "Add to PATH".
  pause
  exit /b 1
)

%PY% serve.py %*
echo.
echo server stopped.
pause
