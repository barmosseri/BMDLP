# Runs load_test.py against a separate, throw-away proxy instance (its own ports
# and data directory), so a proxy already running on this machine is not touched.
#
#   powershell -ExecutionPolicy Bypass -File scripts\run_load_test.ps1 -Users 1000 -Duration 60 -Workers 8
#
# -Workers N runs the proxy as N worker processes (ports BasePort, BasePort+10,
# BasePort+11, ...) and spreads the virtual users across them, as the PAC file
# does for real clients. -Workers 1 is the single-process proxy.
#
# The test proxy trusts the load test's self-signed upstream (upstream_insecure)
# and may forward to 127.0.0.1 (allow_internal_upstreams). Never use those two
# settings on a production proxy.
param(
    [int]$Users = 200,
    [int]$Duration = 30,
    [double]$Think = 1.0,
    [int]$Workers = 1,
    [int]$BasePort = 18080,
    [string]$Scheme = "https",
    [string]$Mix = "page=0.6,clean=0.3,sensitive=0.1",
    [string]$Json = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "No .venv found; see README (Quick start)." }

$data = Join-Path $env:TEMP ("dlp-load-data-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$env:AIDLP_DUAL__DATA_DIR = $data
$env:AIDLP_PROXY__PORT = "$BasePort"
$env:AIDLP_DUAL__DASHBOARD_PORT = "$($BasePort + 1)"
$env:AIDLP_PROXY__PAC_PORT = "$($BasePort + 2)"
$env:AIDLP_PROXY__HOST = "127.0.0.1"
$env:AIDLP_PROXY__UPSTREAM_INSECURE = "true"
$env:AIDLP_PROXY__ALLOW_INTERNAL_UPSTREAMS = "true"
$env:DIDLP_WATCH_SOURCES = "0"
$env:AIDLP_PROXY__WORKERS = "$([Math]::Max(1, $Workers))"
$env:AIDLP_PROXY__WORKER_BASE_PORT = "$($BasePort + 10)"
$ports = @($BasePort)
for ($i = 0; $i -lt [Math]::Max(1, $Workers) - 1; $i++) { $ports += $BasePort + 10 + $i }
$log = Join-Path $data "proxy.log"
New-Item -ItemType Directory -Force $data | Out-Null

Write-Host "Starting a test proxy on 127.0.0.1 port(s) $($ports -join ', ') (data: $data)..."
$proc = Start-Process -FilePath $python -ArgumentList "-m", "src.cli", "start" -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err"
try {
    $deadline = (Get-Date).AddSeconds(300)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) { Get-Content "$log.err" -Tail 30; throw "The test proxy exited (code $($proc.ExitCode))." }
        $up = $true
        foreach ($port in $ports) {
            $c = New-Object Net.Sockets.TcpClient
            try { $c.Connect("127.0.0.1", $port) } catch { $up = $false } finally { $c.Close() }
        }
        if ($up) { break }
        Start-Sleep 2
    }
    if (-not $up) { throw "The test proxy did not start within 5 minutes; see $log and $data\logs" }
    Start-Sleep 5  # let the engines finish loading
    $ltArgs = @("load_test.py", "--users", $Users, "--duration", $Duration, "--think", $Think,
        "--proxy", (($ports | ForEach-Object { "http://127.0.0.1:$_" }) -join ","), "--scheme", $Scheme, "--mix", $Mix)
    if ($Json) { $ltArgs += @("--json", $Json) }
    & $python @ltArgs
    $rc = $LASTEXITCODE
} finally {
    # Stop the proxy and every process it started.
    $tree = @($proc.Id)
    for ($i = 0; $i -lt $tree.Count; $i++) {
        $tree += @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($tree[$i])" | ForEach-Object { $_.ProcessId })
    }
    [array]::Reverse($tree)
    foreach ($id in $tree) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    Write-Host "Test proxy stopped. Logs: $log"
}
exit $rc
