@echo off
rem Run on each client PC as the normal user (NOT "Run as administrator"): the
rem proxy setting is per user. Made by setup-network.bat on the proxy machine.
rem Points Windows (Edge, Chrome and most apps) at the proxy's auto-config
rem file, which assigns this PC one of the proxy's worker processes.
set "PAC=__PAC_URL__"
set "PROXY=__PROXY_ADDR__"
set "KEY=HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
if "%PAC%"=="" goto direct
reg add "%KEY%" /v AutoConfigURL /t REG_SZ /d "%PAC%" /f >nul
if errorlevel 1 goto failed
rem A manually entered proxy would bypass the per-PC worker assignment.
reg add "%KEY%" /v ProxyEnable /t REG_DWORD /d 0 /f >nul
echo This PC now uses the DLP proxy: %PAC%
goto done

:direct
rem The proxy's auto-config server is off (proxy.pac_port: 0): use the address directly.
reg delete "%KEY%" /v AutoConfigURL /f >nul 2>&1
reg add "%KEY%" /v ProxyServer /t REG_SZ /d "%PROXY%" /f >nul
if errorlevel 1 goto failed
reg add "%KEY%" /v ProxyOverride /t REG_SZ /d "<local>" /f >nul
reg add "%KEY%" /v ProxyEnable /t REG_DWORD /d 1 /f >nul
echo This PC now uses the DLP proxy: %PROXY%

:done
echo Restart your browsers. If one asks for a proxy password, enter the proxy token (any user name).
echo Firefox: Settings ^> Network Settings ^> "Use system proxy settings".
echo To undo: Windows Settings ^> Network ^& internet ^> Proxy, turn off the setup script / manual proxy.
pause
exit /b 0

:failed
echo Setting the proxy failed.
pause
exit /b 1
