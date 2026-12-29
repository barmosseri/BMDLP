# Called by setup-network.bat. Pass -NewToken to replace an existing token.
# -Workers N sets how many proxy processes serve the network (0 = automatic:
# half the logical CPUs, at most 8; 1 = a single process). About one worker
# per 100 busy users; each needs about 0.5 GB of RAM.
# -ProxyIp A.B.C.D sets the address the other PCs use (default: proxy.public_host,
# else the address of the adapter with the default route, so not a VPN/WSL one).
# -ClientSetupOnly only rebuilds the client-setup folder (no Administrator needed),
# e.g. after the IP address changed.
# -TrustedNetwork "10.10.10.0/24[,...]" sets the office subnets whose PCs use the
# proxy with no password prompt (default: this machine's subnet). "none" turns
# that off, so every PC must enter the token as the proxy password.
param([switch]$NewToken, [int]$Workers = -1, [string]$ProxyIp = "", [switch]$ClientSetupOnly,
      [string]$TrustedNetwork = "")
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin -and -not $ClientSetupOnly) {
    Write-Host "Run this as Administrator (right-click setup-network.bat > Run as administrator)." -ForegroundColor Red
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    Write-Host "No .venv found in $root. Set it up first (see README), then run this again." -ForegroundColor Red
    exit 1
}
# Variables this script manages: the machine value wins over a stale one in this window.
# Values stored under the pre-rename AIDLP_* names move to BMDLP_* (needs elevation, like the rest).
foreach ($name in "BMDLP_PROXY__AUTH_TOKEN", "BMDLP_PROXY__HOST", "BMDLP_PROXY__WORKERS", "BMDLP_PROXY__TRUSTED_NETWORKS") {
    $legacy = "AIDLP_" + $name.Substring(6)
    $old = [Environment]::GetEnvironmentVariable($legacy, "Machine")
    if ($old -and -not $ClientSetupOnly) {
        if (-not [Environment]::GetEnvironmentVariable($name, "Machine")) {
            [Environment]::SetEnvironmentVariable($name, $old, "Machine")
        }
        [Environment]::SetEnvironmentVariable($legacy, $null, "Machine")
        Write-Host "Moved $legacy to $name."
    }
    $value = [Environment]::GetEnvironmentVariable($name, "Machine")
    if (-not $value) { $value = $old }
    if ($value) { Set-Item "env:$name" $value }
}

function Get-ProxySettings {
    # The ports exactly as the proxy will see them (config.yaml + BMDLP_* variables).
    Push-Location $root
    $previous = $ErrorActionPreference
    # Python prints config notices on stderr; they must not abort this script.
    $ErrorActionPreference = "Continue"
    try {
        $json = & $python -c "import json; from src.config import config as c; p = c.proxy; print(json.dumps({'port': p.port, 'pac_port': p.pac_port, 'worker_base_port': p.worker_base_port, 'workers': p.worker_count(), 'public_host': p.public_host or '', 'trusted_networks': list(p.trusted_networks)}))" 2>$null
    } finally { $ErrorActionPreference = $previous; Pop-Location }
    if ($LASTEXITCODE -ne 0 -or -not $json) { throw "Could not read the proxy configuration (config.yaml) with $python." }
    return ($json | Select-Object -Last 1 | ConvertFrom-Json)
}

function Get-LanAddress {
    # The address Windows would send outside traffic from (same choice the PAC
    # server makes), not the first adapter listed (often Hyper-V, WSL or VPN).
    $ip = (Find-NetRoute -RemoteIPAddress "192.0.2.1" -ErrorAction SilentlyContinue |
        Where-Object IPAddress | Select-Object -First 1).IPAddress
    if (-not $ip) {
        $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
            Select-Object -First 1).IPAddress
    }
    return $ip
}

function Get-LanSubnet {
    # The network (e.g. 10.10.10.0/24) of the adapter Get-LanAddress picks.
    $ip = Get-LanAddress
    if (-not $ip) { return "" }
    $prefix = (Get-NetIPAddress -IPAddress $ip -ErrorAction SilentlyContinue | Select-Object -First 1).PrefixLength
    if (-not $prefix -or $prefix -lt 8) { $prefix = 24 }
    $bytes = ([Net.IPAddress]::Parse($ip)).GetAddressBytes()
    for ($i = 0; $i -lt 4; $i++) {
        $bits = [Math]::Min(8, [Math]::Max(0, $prefix - 8 * $i))
        $bytes[$i] = $bytes[$i] -band (256 - [Math]::Pow(2, 8 - $bits))
    }
    return "$($bytes -join '.')/$prefix"
}

if ($ClientSetupOnly) {
    Write-Host "Rebuilding only the client-setup folder (token, firewall and certificate store unchanged)."
} else {

# 1. Token and network bind (machine environment variables, read by the proxy at start).
$token = [Environment]::GetEnvironmentVariable("BMDLP_PROXY__AUTH_TOKEN", "Machine")
if (-not $token -or $NewToken) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $token = -join ($bytes | ForEach-Object { $_.ToString("x2") })
    [Environment]::SetEnvironmentVariable("BMDLP_PROXY__AUTH_TOKEN", $token, "Machine")
    Write-Host "[1/4] New proxy token created."
} else {
    Write-Host "[1/4] Keeping the existing proxy token (run with -NewToken to replace it)."
}
[Environment]::SetEnvironmentVariable("BMDLP_PROXY__HOST", "0.0.0.0", "Machine")
if ($Workers -lt 0) {
    $existing = [Environment]::GetEnvironmentVariable("BMDLP_PROXY__WORKERS", "Machine")
    $Workers = if ($existing) { [int]$existing } else { 0 }
}
[Environment]::SetEnvironmentVariable("BMDLP_PROXY__WORKERS", "$Workers", "Machine")
$env:BMDLP_PROXY__AUTH_TOKEN = $token
$env:BMDLP_PROXY__HOST = "0.0.0.0"
$env:BMDLP_PROXY__WORKERS = "$Workers"

# Office PCs in these subnets use the proxy with no password prompt (a PAC file
# cannot carry a password). Anything outside them still needs the token.
if (-not $TrustedNetwork) {
    $existing = [Environment]::GetEnvironmentVariable("BMDLP_PROXY__TRUSTED_NETWORKS", "Machine")
    $TrustedNetwork = if ($existing) { "keep" } else { Get-LanSubnet }
}
if ($TrustedNetwork -eq "none") {
    [Environment]::SetEnvironmentVariable("BMDLP_PROXY__TRUSTED_NETWORKS", $null, "Machine")
    Remove-Item env:BMDLP_PROXY__TRUSTED_NETWORKS -ErrorAction SilentlyContinue
} elseif ($TrustedNetwork -and $TrustedNetwork -ne "keep") {
    $nets = @($TrustedNetwork -split "[,; ]+" | Where-Object { $_ } | ForEach-Object { '"' + $_ + '"' })
    $value = "[" + ($nets -join ",") + "]"
    [Environment]::SetEnvironmentVariable("BMDLP_PROXY__TRUSTED_NETWORKS", $value, "Machine")
    $env:BMDLP_PROXY__TRUSTED_NETWORKS = $value
}
}

$settings = Get-ProxySettings
$proxyPort = $settings.port
$pacPort = $settings.pac_port
$workerCount = $settings.workers
if (-not $ClientSetupOnly) {
Write-Host "      Proxy workers: $workerCount (change with: setup-network.bat -Workers N)"
$trusted = @($settings.trusted_networks)
if ($trusted.Count) {
    Write-Host "      No password prompt for PCs in: $($trusted -join ', ') (change with -TrustedNetwork, or -TrustedNetwork none)"
} else {
    Write-Host "      Every PC must enter the proxy token as its password (set -TrustedNetwork to avoid the prompt)."
}

# 2. Firewall: proxy port, the extra worker ports and the PAC/setup port (if enabled).
$ports = @("$proxyPort")
if ($pacPort -gt 0) { $ports += "$pacPort" }
if ($workerCount -gt 1) { $ports += "$($settings.worker_base_port)-$($settings.worker_base_port + $workerCount - 2)" }
Get-NetFirewallRule -DisplayName "DLP Proxy" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "DLP Proxy" -Direction Inbound -Protocol TCP `
    -LocalPort $ports -Action Allow | Out-Null
Write-Host "[2/4] Firewall opened for TCP $($ports -join ', ')."
}

# 3. CA certificate: created by the proxy on its first start.
$ca = Join-Path $env:USERPROFILE ".mitmproxy\mitmproxy-ca-cert.cer"
if (-not $ClientSetupOnly) {
if (-not (Test-Path $ca)) {
    Write-Host "[3/4] No CA certificate yet ($ca)." -ForegroundColor Yellow
    Write-Host "      Run start.bat once so the proxy creates it, then run setup-network.bat again." -ForegroundColor Yellow
    exit 1
}
Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Write-Host "[3/4] CA certificate trusted on this machine."
}

# 4. Folder to copy to the other PCs (certificate + installer, never the private key).
if (-not (Test-Path $ca)) {
    Write-Host "[4/4] No CA certificate yet ($ca). Run start.bat once, then run this again." -ForegroundColor Yellow
    exit 1
}
$token = $env:BMDLP_PROXY__AUTH_TOKEN
$out = Join-Path $root "client-setup"
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item $ca (Join-Path $out "dlp-ca.cer") -Force
Copy-Item (Join-Path $PSScriptRoot "install-cert.bat") $out -Force
$ip = if ($ProxyIp) { $ProxyIp } elseif ($settings.public_host) { $settings.public_host } else { Get-LanAddress }
if (-not $ip) {
    Write-Host "[4/4] Could not find this machine's network address. Run again with -ProxyIp A.B.C.D." -ForegroundColor Red
    exit 1
}
# The PAC file gives each PC its own proxy worker (and the main port as backup),
# so the load spreads across the workers. A manually entered proxy address
# would send every PC to the first worker. Without the PAC server
# (proxy.pac_port: 0) the PCs get the proxy address directly.
$pacUrl = if ($pacPort -gt 0) { "http://${ip}:$pacPort/proxy.pac" } else { "" }
(Get-Content (Join-Path $PSScriptRoot "use-proxy.bat") -Raw).Replace("__PAC_URL__", $pacUrl).Replace(
    "__PROXY_ADDR__", "${ip}:$proxyPort") |
    Set-Content (Join-Path $out "use-proxy.bat") -Encoding ASCII -NoNewline
$hash = (Get-FileHash $ca -Algorithm SHA256).Hash
Write-Host "[4/4] Created $out (proxy address $ip; pass -ProxyIp to use another)"

Write-Host ""
$trusted = @($settings.trusted_networks)
if ($trusted.Count) {
    Write-Host "PCs in $($trusted -join ', ') use the proxy with no password." -ForegroundColor Green
    Write-Host "Proxy token (only for PCs outside those networks: any user name, token as password):"
} else {
    Write-Host "Proxy token (other PCs enter it as the proxy password, any user name):" -ForegroundColor Green
}
if ($token) { Write-Host "  $token" } else { Write-Host "  (none yet: run setup-network.bat as Administrator)" -ForegroundColor Yellow }
Write-Host "Proxy address : ${ip}:$proxyPort"
if ($pacUrl) { Write-Host "Auto-config   : $pacUrl" } else { Write-Host "Auto-config   : off (proxy.pac_port is 0)" }
Write-Host "CA SHA-256    : $hash"
Write-Host ""
Write-Host "Next:"
Write-Host "  1. Stop the running proxy (close its window) and run start.bat again."
Write-Host "  2. Copy the client-setup folder to each PC and run install-cert.bat as Administrator there."
Write-Host "  3. On each PC, run use-proxy.bat as the normal user (not as Administrator)."
if (-not $trusted.Count) {
    Write-Host "     When the browser asks for a proxy password, enter the token above (any user name)."
}
