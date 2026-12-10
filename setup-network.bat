@echo off
rem One-time setup so other PCs can use this proxy. Run it as Administrator on the proxy machine.
rem Sets the proxy token and network bind, opens the firewall, trusts the CA here,
rem and builds a "client-setup" folder to copy to the other PCs.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup_network.ps1" %*
echo.
pause
