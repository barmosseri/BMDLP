@echo off
setlocal
rem Starts BMDLP, waits until it is up, checks that it redacts, then opens the dashboard.
rem Any arguments go straight to "src.cli start" (e.g. start.bat --mode dual_strict).
rem For many users run several proxy processes: start.bat --workers 8 (see README "Many users").
cd /d "%~dp0"
title BMDLP launcher

rem Use what setup-network.bat stored machine-wide (token, network bind, workers,
rem office subnets that need no proxy password),
rem also in a window that was opened before it ran or after the token changed.
rem Values stored under the pre-rename AIDLP_* names are still picked up.
for /f "usebackq tokens=1* delims==" %%A in (`powershell -NoProfile -Command "foreach ($n in 'BMDLP_PROXY__AUTH_TOKEN', 'BMDLP_PROXY__HOST', 'BMDLP_PROXY__WORKERS', 'BMDLP_PROXY__TRUSTED_NETWORKS') { $v = [Environment]::GetEnvironmentVariable($n, 'Machine'); if (-not $v) { $v = [Environment]::GetEnvironmentVariable('AIDLP_' + $n.Substring(6), 'Machine') }; if ($v) { '{0}={1}' -f $n, $v } }"`) do set "%%A=%%B"

if not exist ".venv\Scripts\python.exe" (
    echo No .venv found. Set it up first:  py -3.12 -m venv .venv  and  .venv\Scripts\python -m pip install poetry  then  .venv\Scripts\poetry install
    exit /b 1
)

if not defined BMDLP_PROXY__PORT set "BMDLP_PROXY__PORT=8080"
if not defined BMDLP_DUAL__DASHBOARD_PORT set "BMDLP_DUAL__DASHBOARD_PORT=8081"
set "PROXY_PORT=%BMDLP_PROXY__PORT%"
set "DASH_PORT=%BMDLP_DUAL__DASHBOARD_PORT%"

powershell -NoProfile -Command "exit @(Get-NetTCPConnection -LocalPort %PROXY_PORT% -State Listen -ErrorAction SilentlyContinue).Count" >nul 2>&1
if not errorlevel 1 goto launch
echo Port %PROXY_PORT% is already in use. Is the proxy already running? Skipping launch.
goto wait

:launch
echo [1/3] Starting the proxy in a new window...
start "BMDLP proxy" cmd /k ".venv\Scripts\python.exe -m src.cli start %*"

:wait
echo [2/3] Waiting for the proxy (port %PROXY_PORT%) and dashboard (port %DASH_PORT%)...
powershell -NoProfile -Command ^
  "$ports = %PROXY_PORT%, %DASH_PORT%; $end = (Get-Date).AddSeconds(300);" ^
  "while ((Get-Date) -lt $end) {" ^
  "  $up = @($ports | Where-Object { $c = New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1', $_); $true } catch { $false } finally { $c.Close() } });" ^
  "  if ($up.Count -eq $ports.Count) { exit 0 }; Start-Sleep 2 }; exit 1"
if errorlevel 1 (
    echo The proxy did not come up within 5 minutes. Look for errors in the "BMDLP proxy" window
    echo ^(and, with several proxy workers, in data\logs\worker-N.log^).
    exit /b 1
)
echo       Proxy and dashboard are up.

echo [3/3] Checking that the proxy stops a secret...
set "BMDLP_PROXY_URL=http://127.0.0.1:%PROXY_PORT%"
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
if "%BMDLP_PROXY__HOST%"=="0.0.0.0" echo Network   : open to other PCs; set them up with the client-setup folder ^(setup-network.bat^)
if defined BMDLP_PROXY__TRUSTED_NETWORKS echo No password: PCs in %BMDLP_PROXY__TRUSTED_NETWORKS%
if defined BMDLP_PROXY__WORKERS echo Workers   : %BMDLP_PROXY__WORKERS% ^(0 = automatic^); the proxy window lists their ports
echo To stop it, close the "BMDLP proxy" window.
endlocal