@echo off
setlocal
rem Starts IAI ITC DLP, waits until it is up, checks that it redacts, then opens the dashboard.
rem Any arguments go straight to "src.cli start" (e.g. start.bat --mode dual_strict).
cd /d "%~dp0"
title IAI ITC DLP launcher

if not exist ".venv\Scripts\python.exe" (
    echo No .venv found. Set it up first:  py -3.12 -m venv .venv  and  .venv\Scripts\python -m pip install poetry  then  .venv\Scripts\poetry install
    exit /b 1
)

if not defined AIDLP_PROXY__PORT set "AIDLP_PROXY__PORT=8080"
if not defined AIDLP_DUAL__DASHBOARD_PORT set "AIDLP_DUAL__DASHBOARD_PORT=8081"
set "PROXY_PORT=%AIDLP_PROXY__PORT%"
set "DASH_PORT=%AIDLP_DUAL__DASHBOARD_PORT%"

powershell -NoProfile -Command "exit [int](Get-NetTCPConnection -LocalPort %PROXY_PORT% -State Listen -ErrorAction SilentlyContinue).Count" >nul 2>&1
if not errorlevel 1 goto launch
echo Port %PROXY_PORT% is already in use. Is the proxy already running? Skipping launch.
goto wait

:launch
echo [1/3] Starting the proxy in a new window...
start "IAI ITC DLP proxy" cmd /k ".venv\Scripts\python.exe -m src.cli start %*"

:wait
echo [2/3] Waiting for the proxy (port %PROXY_PORT%) and dashboard (port %DASH_PORT%)...
powershell -NoProfile -Command ^
  "$ports = %PROXY_PORT%, %DASH_PORT%; $end = (Get-Date).AddSeconds(120);" ^
  "while ((Get-Date) -lt $end) {" ^
  "  $up = @($ports | Where-Object { $c = New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1', $_); $true } catch { $false } finally { $c.Close() } });" ^
  "  if ($up.Count -eq $ports.Count) { exit 0 }; Start-Sleep 2 }; exit 1"
if errorlevel 1 (
    echo The proxy did not come up within 2 minutes. Look for errors in the "IAI ITC DLP proxy" window.
    exit /b 1
)
echo       Proxy and dashboard are up.

echo [3/3] Checking that the proxy stops a secret...
set "AIDLP_PROXY_URL=http://127.0.0.1:%PROXY_PORT%"
".venv\Scripts\python.exe" scripts\verify_local_setup.py
if errorlevel 1 (
    echo.
    echo CHECK FAILED. See the message above. ^(The check needs internet access to httpbin.org.^)
) else (
    echo.
    echo All good. The proxy is running and protecting traffic.
)

start "" "http://127.0.0.1:%DASH_PORT%/"
echo.
echo Proxy     : 127.0.0.1:%PROXY_PORT%
echo Dashboard : http://127.0.0.1:%DASH_PORT%/
echo To stop it, close the "IAI ITC DLP proxy" window.
endlocal