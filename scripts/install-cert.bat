@echo off
rem Run as Administrator on each client PC, from the client-setup folder made by setup-network.bat.
rem Trusts the DLP proxy's CA certificate so browsers accept the inspected HTTPS sites.
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
    echo Run this as Administrator: right-click install-cert.bat ^> Run as administrator.
    pause
    exit /b 1
)
if not exist "dlp-ca.cer" (
    echo dlp-ca.cer is missing. Copy the whole client-setup folder from the proxy machine.
    pause
    exit /b 1
)
certutil -addstore root "dlp-ca.cer" >nul
if errorlevel 1 (
    echo Installing the certificate failed.
    pause
    exit /b 1
)
echo Certificate installed. Restart your browsers.
echo Firefox: set security.enterprise_roots.enabled = true in about:config, or import dlp-ca.cer.
pause
