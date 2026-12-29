"""Automatic client setup: a tiny read-only PAC/WPAD server.

Serves, on the proxy's address (default port 8082):

    /proxy.pac, /wpad.dat   proxy auto-config: everything to the DLP proxy,
                            except local names and private addresses
    /ca.cer                 the proxy's public CA certificate (for HTTPS inspection)
    /setup.ps1              client setup (CA, PAC, and the notification tray agent); run it
                            with the hash-verified one-liner from the console's Settings page
    /remove.ps1             undo it
    /agent.ps1              the tray agent alone (desktop notifications)

and the end-user portal:

    /api/notifications?since=N   this computer's DLP notices (polled by the agent,
                                 which also reports &host=<computer>&user=<whoami>
                                 &device=<MachineGuid>: unverified hints only)
    /n/<token>                   details of one decision; confirm a warning or
                                 request an exception (POST .../confirm, .../request)
    /signin                      sign in (password or SSO) to link this computer's
                                 IP address to a verified identity; POST /signout
    /signin/oidc, /signin/callback   the OIDC (Entra ID / SSO) code flow with PKCE
    /whoami                      who the proxy thinks this computer's user is (JSON)

Nothing secret is served: the CA *certificate* is public, its private key
never leaves the proxy's confdir. Notices and tokens are only served to the
same client IP the request came from.
"""

from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

logger = logging.getLogger("dlp_proxy")
MAX_POST = 8192
# The server can face the whole LAN: an idle or trickling connection is cut
# after IDLE_TIMEOUT, and at most MAX_CONNECTIONS are served at once
# (one thread each), so slow clients cannot exhaust threads.
IDLE_TIMEOUT = 15
MAX_CONNECTIONS = 64


class _BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, max_connections: int = MAX_CONNECTIONS, **kwargs):
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


PAC_TYPE = "application/x-ns-proxy-autoconfig"
_PRIVATE = (
    ("10.0.0.0", "255.0.0.0"),
    ("172.16.0.0", "255.240.0.0"),
    ("192.168.0.0", "255.255.0.0"),
    ("127.0.0.0", "255.0.0.0"),
    ("169.254.0.0", "255.255.0.0"),
)


def build_pac(proxy: str | list[str], bypass: list[str] | None = None, fallback_direct: bool = False) -> str:
    """PAC file sending all Internet traffic to `proxy` ("host:port"). A
    list is tried in order (the browser moves on when one is down)."""
    proxies = [proxy] if isinstance(proxy, str) else list(dict.fromkeys(proxy))
    target = "; ".join(f"PROXY {p}" for p in proxies) + ("; DIRECT" if fallback_direct else "")
    proxy_host = proxies[0].rsplit(":", 1)[0].strip("[]").lower()
    patterns = ["localhost", "*.local", "*.localhost", proxy_host] + [b.strip().lower() for b in bypass or [] if b.strip()]
    lines = [
        "// BMDLP: proxy auto-config",
        "function FindProxyForURL(url, host) {",
        "  host = host.toLowerCase();",
        '  if (isPlainHostName(host)) return "DIRECT";',
    ]
    for p in dict.fromkeys(patterns):
        lines.append(f"  if (shExpMatch(host, {json.dumps(p)})) return \"DIRECT\";")
    lines.append('  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host)) {')
    for net, mask in _PRIVATE:
        lines.append(f'    if (isInNet(host, "{net}", "{mask}")) return "DIRECT";')
    lines += ["  }", f"  return {json.dumps(target)};", "}", ""]
    return "\n".join(lines)


def setup_script(base: str, ca_sha256: str = "", agent_sha256: str = "") -> str:
    """`ca_sha256` / `agent_sha256` pin what the script downloads next, so a
    network attacker cannot swap the CA or the agent on the way; the script
    itself is pinned by the verified one-liner (`verified_command`)."""
    return f"""# BMDLP client setup. Run it in PowerShell. Run as Administrator to trust the CA for all users.
$ErrorActionPreference = "Stop"
$base = "{base}"
function Assert-Hash($path, $expected, $what) {{
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if (-not $expected -or $actual -ne $expected) {{
        Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
        throw "$what failed integrity verification (expected $expected, got $actual); nothing was installed."
    }}
}}
$cer = Join-Path $env:TEMP "dual-dlp-ca.cer"
Invoke-WebRequest "$base/ca.cer" -OutFile $cer -UseBasicParsing
Assert-Hash $cer "{ca_sha256}" "CA certificate"
$dir = Join-Path $env:APPDATA "DualDLP"
New-Item -ItemType Directory -Force $dir | Out-Null
$agent = Join-Path $dir "agent.ps1"
Invoke-WebRequest "$base/agent.ps1" -OutFile $agent -UseBasicParsing
Assert-Hash $agent "{agent_sha256}" "Notification agent"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$store = if ($admin) {{ "Cert:\\LocalMachine\\Root" }} else {{ "Cert:\\CurrentUser\\Root" }}
Import-Certificate -FilePath $cer -CertStoreLocation $store | Out-Null
Remove-Item $cer
$key = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
Set-ItemProperty $key -Name AutoConfigURL -Value "$base/proxy.pac"
Set-ItemProperty $key -Name ProxyEnable -Value 0
# Desktop notification agent, started at every logon.
$startup = Join-Path ([Environment]::GetFolderPath("Startup")) "DualDLP-agent.cmd"
Set-Content $startup ('@start "" /min powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $agent + '"')
Start-Process powershell -WindowStyle Hidden -ArgumentList "-NoProfile","-ExecutionPolicy","Bypass","-File","`"$agent`""
Write-Host "DLP proxy configured: CA trusted in $store, auto-config $base/proxy.pac, notification agent installed. Restart your browser."
"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def verified_command(base: str, script: bytes) -> str:
    """One-liner that runs setup.ps1 only if it is byte-for-byte the script
    this server generated. Plain HTTP cannot be trusted on its own (a network
    attacker could serve any script, CA or agent), so the hash travels out of
    band: from the admin console to the person running the command."""
    return (
        f"$s = (Invoke-WebRequest {base}/setup.ps1 -UseBasicParsing).Content; "
        "if ($s -is [string]) { $s = [Text.Encoding]::UTF8.GetBytes($s) }; "
        "$h = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($s) | ForEach-Object { $_.ToString('X2') }); "
        f"if ($h -ne '{sha256_hex(script)}') {{ throw 'setup.ps1 failed integrity verification' }}; "
        "iex ([Text.Encoding]::UTF8.GetString($s))"
    )


def agent_script(base: str) -> str:
    """Tray agent: polls this computer's notices and shows desktop notifications."""
    return f"""# BMDLP desktop notification agent (tray icon).
$base = "{base}"
$created = $false
$mutex = New-Object System.Threading.Mutex($true, "Local\\DualDlpAgent", [ref]$created)
if (-not $created) {{ exit }}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$icon = New-Object System.Windows.Forms.NotifyIcon
$icon.Icon = [System.Drawing.SystemIcons]::Shield
$icon.Text = "Data Loss Prevention"
$icon.Visible = $true
$global:dlpUrl = ""
$icon.add_BalloonTipClicked({{ if ($global:dlpUrl) {{ Start-Process $global:dlpUrl }} }})
$since = -1
# Lets the DLP console show which computer and user is behind this IP address.
# These are hints only: the proxy never treats them as a verified identity.
$hn = [uri]::EscapeDataString($env:COMPUTERNAME)
$who = [uri]::EscapeDataString([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)
$dev = ""
try {{ $dev = [uri]::EscapeDataString([string](Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -ErrorAction Stop).MachineGuid) }} catch {{ }}
while ($true) {{
    try {{
        $r = Invoke-RestMethod "$base/api/notifications?since=$since&host=$hn&user=$who&device=$dev" -TimeoutSec 10 -UseBasicParsing
        if ($since -lt 0) {{ $since = [int]$r.latest }}
        else {{
            foreach ($n in @($r.notices)) {{
                $since = [Math]::Max($since, [int]$n.seq)
                $tip = switch ($n.kind) {{ "block" {{ "Error" }} "review" {{ "Error" }} "mask" {{ "Info" }} default {{ "Warning" }} }}
                # Only ever open this server's own notice pages: the poll is plain
                # HTTP, so the URL is not trusted to be anything else.
                $global:dlpUrl = if ([string]$n.url -cmatch ('^' + [regex]::Escape("$base/n/") + '[A-Za-z0-9_-]+$')) {{ [string]$n.url }} else {{ "" }}
                $icon.ShowBalloonTip(15000, $n.title, $n.message, $tip)
            }}
        }}
    }} catch {{ }}
    for ($i = 0; $i -lt 50; $i++) {{ [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100 }}
}}
"""


def remove_script() -> str:
    return """# BMDLP: removes the automatic proxy setting. The CA stays trusted; remove it in certlm.msc / certmgr.msc.
$key = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
Remove-ItemProperty $key -Name AutoConfigURL -ErrorAction SilentlyContinue
Remove-Item (Join-Path ([Environment]::GetFolderPath("Startup")) "DualDLP-agent.cmd") -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like "*DualDLP*agent.ps1*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -ErrorAction SilentlyContinue }
Remove-Item (Join-Path $env:APPDATA "DualDLP") -Recurse -ErrorAction SilentlyContinue
Write-Host "Automatic DLP proxy setting and notification agent removed. Restart your browser."
"""


class PacServer:
    def __init__(self, host: str, port: int, proxy_port: int, confdir: str,
                 public_host: str | None = None, bypass: list[str] | None = None,
                 fallback_direct: bool = False, runtime=None, proxy_ports: list[int] | None = None):
        self.host, self.port, self.proxy_port = host, port, proxy_port
        # Several proxy worker processes: each client gets a fixed one.
        self.proxy_ports = list(proxy_ports or [proxy_port])
        self.confdir = os.path.expanduser(confdir or "~/.mitmproxy")
        self.public_host = public_host
        self.bypass = list(bypass or [])
        self.fallback_direct = fallback_direct
        self.server: ThreadingHTTPServer | None = None
        self.runtime = runtime

    def ca_path(self) -> str:
        return os.path.join(self.confdir, "mitmproxy-ca-cert.cer")

    def _ca_bytes(self) -> bytes | None:
        try:
            with open(self.ca_path(), "rb") as f:
                return f.read()
        except OSError:
            return None

    def setup_bytes(self, base: str) -> bytes:
        ca = self._ca_bytes()
        return setup_script(
            base, sha256_hex(ca) if ca else "", sha256_hex(agent_script(base).encode())
        ).encode()

    def setup_command(self, base: str) -> str:
        return verified_command(base, self.setup_bytes(base))

    def port_for(self, client: str) -> int:
        """The worker port for a client: a stable hash of its address, so a
        client always uses the same worker (its connections, sign-in and
        pending confirmations stay together) and clients spread evenly."""
        ports = self.proxy_ports
        if len(ports) == 1:
            return ports[0]
        digest = hashlib.sha256((client or "").encode()).digest()
        return ports[int.from_bytes(digest[:4], "big") % len(ports)]

    def _address(self, handler: BaseHTTPRequestHandler) -> str:
        """The proxy address as this client can reach it."""
        host = self.public_host or handler.connection.getsockname()[0]
        if host.startswith("::ffff:"):
            host = host[7:]
        return f"[{host}]" if ":" in host else host

    def respond(self, handler: BaseHTTPRequestHandler) -> tuple[int, str, bytes]:
        path = handler.path.split("?", 1)[0].lower()
        if self.runtime is not None and path in ("/signin", "/signin/oidc", "/signin/callback", "/whoami"):
            return self.signin_get(handler, path)
        addr = self._address(handler)
        base = f"http://{addr}:{handler.server.server_address[1]}"
        if path in ("/proxy.pac", "/wpad.dat"):
            # The assigned worker first, then the main port if it is down.
            port = self.port_for(self._client(handler))
            body = build_pac([f"{addr}:{port}", f"{addr}:{self.proxy_port}"], self.bypass, self.fallback_direct)
            return 200, PAC_TYPE, body.encode()
        if path == "/ca.cer":
            ca = self._ca_bytes()
            if ca is None:
                return 404, "text/plain", b"CA certificate not generated yet"
            return 200, "application/x-x509-ca-cert", ca
        if path == "/setup.ps1":
            return 200, "text/plain; charset=utf-8", self.setup_bytes(base)
        if path == "/remove.ps1":
            return 200, "text/plain; charset=utf-8", remove_script().encode()
        if path == "/agent.ps1":
            return 200, "text/plain; charset=utf-8", agent_script(base).encode()
        if self.runtime is not None and (path == "/api/notifications" or path.startswith("/n/")):
            return self.portal(handler, None)
        if path == "/":
            text = (f"BMDLP client setup\n\nPAC: {base}/proxy.pac\nCA:  {base}/ca.cer\n"
                    "Setup (PowerShell): use the verified command from the DLP console's Settings page;\n"
                    "it checks the script's SHA-256 before running it.\n")
            if self._resolver() is not None and self._resolver().portal_methods:
                text += (f"\nSign in so the proxy knows who's using this computer: {base}/signin\n"
                         f"Check who the proxy thinks you are: {base}/whoami\n")
            return 200, "text/plain; charset=utf-8", text.encode()
        return 404, "text/plain", b"not found"

    # ------------------------------------------------------------ sign-in

    def _resolver(self):
        res = getattr(self.runtime, "identity_resolver", None)
        return res if res is not None and res.enabled else None

    def _base(self, handler) -> str:
        base = getattr(self.runtime, "pac_base", "") or ""
        if base:
            return base.rstrip("/")
        return f"http://{self._address(handler)}:{handler.server.server_address[1]}"

    def signin_get(self, handler, path: str) -> tuple:
        res = self._resolver()
        client = self._client(handler)
        if path == "/whoami":
            return self._whoami(res, client)
        if res is None or not res.portal_methods:
            return _html(404, "Sign-in isn't enabled",
                         "<p>Your organization hasn't turned on sign-in for this proxy.</p>")
        query = parse_qs(handler.path.partition("?")[2])
        if path == "/signin/oidc":
            try:
                url = res.begin_oidc(client, self._base(handler) + "/signin/callback")
            except Exception as e:
                logger.warning("SSO sign-in could not start", extra={"error": type(e).__name__})
                return _html(503, "Single sign-on isn't available",
                             "<p>The identity provider couldn't be reached. Try again in a few minutes.</p>")
            return 302, "text/plain", b"redirecting", {**_SIGNIN_HEADERS, "Location": url}
        if path == "/signin/callback":
            identity, status = res.finish_oidc(client, query.get("state", [""])[0], query.get("code", [""])[0],
                                               query.get("error", [""])[0])
            if identity is None:
                return _html(401 if status != "locked" else 429, "Sign-in failed", (
                    f"<p>{html.escape(_SIGNIN_ERRORS.get(status, _SIGNIN_ERRORS['sso']))}</p>"
                    "<p><a href='/signin'>Try again</a></p>"))
            return self._signed_in(res, identity, client)
        return self._signin_page(res, client)

    def _whoami(self, res, client: str) -> tuple:
        from src.dual.runtime import minimize_identity

        if res is None:
            body = {"verified": False, "source_ip": client, "message": "Identity verification isn't enabled."}
        else:
            identity = res.resolve(None, client)
            body = {"verified": bool(identity.get("verified")), "source_ip": client}
            if identity.get("verified"):
                body["identity"] = minimize_identity(identity, res.cfg)
                body["expires"] = identity.get("expires")
            else:
                body["message"] = "You aren't signed in on this computer."
                if res.portal_methods:
                    body["signin"] = "/signin"
        return 200, "application/json", json.dumps(body).encode(), {"Cache-Control": "no-store"}

    def _signin_page(self, res, client: str, error: str = "", status: int = 200) -> tuple:
        methods = res.portal_methods
        parts = []
        if error:
            parts.append(f"<p style='color:#cf222e'>{html.escape(error)}</p>")
        current = res.session_for(client)
        if current:
            parts.append(_current_html(current) + _signout_form(res.issue_csrf(client)))
            parts.append("<p>Not you? Sign in below as yourself.</p>")
        if "oidc" in methods:
            parts.append("<p><a href='/signin/oidc' style='display:inline-block;background:#0969da;color:#fff;"
                         "padding:8px 16px;border-radius:6px;text-decoration:none'>"
                         "Sign in with your organization account (SSO)</a></p>")
        passwords = [m for m in methods if m in ("local", "ldap")]
        if passwords:
            if not _is_local(client):
                parts.append(
                    "<p style='background:#fff8c5;border:1px solid #d4a72c;padding:8px 12px;border-radius:6px'>"
                    "This page isn't encrypted. Only type your password here on your organization's trusted "
                    "network." + (" Single sign-on is the safer choice." if "oidc" in methods else "")
                    + "</p>")
            parts.append(_password_form(passwords, res.issue_csrf(client)))
        return _html(status, "Sign in to the DLP proxy", (
            "<p>Signing in tells the proxy who's using this computer, so web activity is linked to you "
            "and not to someone else.</p>" + "".join(parts)))

    def _signed_in(self, res, identity: dict, client: str) -> tuple:
        return _html(200, "You're signed in", _current_html(identity) + _signout_form(res.issue_csrf(client)))

    def signin_post(self, handler, form: dict, path: str) -> tuple:
        res = self._resolver()
        client = self._client(handler)
        if res is None or not res.portal_methods:
            return _html(404, "Sign-in isn't enabled", "<p>Your organization hasn't turned on sign-in.</p>")

        def field(name: str) -> str:
            return (form.get(name, [""])[0] or "")[:512]

        if not res.check_csrf(client, field("csrf")):
            return self._signin_page(res, client, "This form expired. Please try again.", 400)
        if path == "/signout":
            res.signout(client, actor=client)
            return _html(200, "You're signed out", "<p>This computer is no longer linked to your account.</p>"
                         "<p><a href='/signin'>Sign in again</a></p>")
        methods = [m for m in res.portal_methods if m in ("local", "ldap")]
        method = field("method") or (methods[0] if methods else "")
        identity, status = res.portal_signin(field("username").strip(), field("password"), method, client)
        if identity is None:
            code = {"locked": 429, "error": 503, "method_disabled": 400}.get(status, 401)
            return self._signin_page(res, client, _SIGNIN_ERRORS.get(status, _SIGNIN_ERRORS["bad_credentials"]), code)
        return self._signed_in(res, identity, client)

    # ------------------------------------------------------------ user portal

    def _client(self, handler) -> str:
        from src.dual.runtime import canonical_client

        return canonical_client(handler.client_address[0])

    def _notifications(self, client: str, query: str) -> tuple[int, str, bytes]:
        """Polled by the client agent: notices for this computer since `since`."""
        rt = self.runtime
        params = parse_qs(query)
        try:
            since = int(params.get("since", ["0"])[0])
        except ValueError:
            since = 0
        if hasattr(rt, "identities"):
            # Unverified hints: computer name, Windows user and device ID.
            rt.identities.report(client, params.get("host", [""])[0], params.get("user", [""])[0],
                                 params.get("device", [""])[0])
        body = {"latest": rt.notices.latest(), "notices": rt.notices.for_client(client, since)}
        return 200, "application/json", json.dumps(body).encode()

    def portal(self, handler, form: dict | None) -> tuple[int, str, bytes]:
        """End-user pages. `form` is the parsed POST body (None for GET)."""
        rt = self.runtime
        client = self._client(handler)
        raw_path, _, query = handler.path.partition("?")
        if form is not None and raw_path.lower() in ("/signin", "/signout"):
            return self.signin_post(handler, form, raw_path.lower())
        if raw_path.lower() == "/api/notifications" and form is None:
            return self._notifications(client, query)
        parts = raw_path.split("/")  # "", "n", token[, op]
        if len(parts) not in (3, 4) or parts[1] != "n":
            return 404, "text/plain", b"not found"
        token, op = parts[2], (parts[3] if len(parts) == 4 else "")
        t = rt.notices.get(token, client)
        if t is None:
            return 404, "text/html; charset=utf-8", _page(
                "Not found", "<p>This link has expired or belongs to another computer.</p>").encode()
        if form is None and op == "":
            return 200, "text/html; charset=utf-8", _details(t, token).encode()
        if form is None:
            return 405, "text/plain", b"method not allowed"
        justification = (form.get("justification", [""])[0] or "").strip()
        if not justification:
            return 400, "text/html; charset=utf-8", _page(
                "Justification required", "<p>Go back and explain why.</p>").encode()
        if op == "confirm":
            waiting = t.get("held") and t.get("status") == "pending"
            analysis = _justify(rt, t["event"], justification, "confirm") if waiting else None
            if analysis and analysis.get("hold"):
                # An insufficient justification doesn't release the warning on its
                # own: it goes to the security team as an exception request.
                case = rt.request_exception(token, client, justification, analysis=analysis)
                if case is None:
                    return 404, "text/plain", b"not found"
                why = "".join(f"<li>{html.escape(r)}</li>" for r in analysis["reasons"][:4])
                return 202, "text/html; charset=utf-8", _page("More detail needed", (
                    "<p>This explanation doesn't say enough about the business purpose to release the "
                    f"request automatically:</p><ul>{why}</ul><p>The security team will review it (case "
                    f"<b>{html.escape(case['id'])}</b>). A clear purpose and a ticket or approval reference "
                    "help.</p>")).encode()
            minutes = float(rt.intel().get("confirm_valid_minutes", 10))
            if rt.notices.confirm(token, client, justification, minutes) is None:
                return 409, "text/html; charset=utf-8", _page(
                    "Already handled", "<p>This request isn't waiting for confirmation.</p>").encode()
            logger.info(f"User confirmed warning {t['event'].get('id')} from {client}")
            rt.siem.audit("user_warning_confirmed", src=client, dlpEventId=t["event"].get("id"),
                          dhost=t["event"].get("destination"), justification=justification[:300])
            return 200, "text/html; charset=utf-8", _page("Confirmed", (
                f"<p>Send your request again within {minutes:g} minutes and it'll go through. "
                "Your justification has been recorded for the security team.</p>")).encode()
        if op == "request":
            case = rt.request_exception(token, client, justification)
            if case is None:
                return 404, "text/plain", b"not found"
            return 200, "text/html; charset=utf-8", _page("Request sent", (
                f"<p>The security team received your request (case <b>{html.escape(case['id'])}</b>). "
                "You'll be able to send this data once it's approved.</p>")).encode()
        return 404, "text/plain", b"not found"

    def start(self) -> None:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "DualDLP-PAC"
            sys_version = ""
            timeout = IDLE_TIMEOUT

            def _send(self, result: tuple, cache: str, body_out: bool = True) -> None:
                status, ctype, body = result[:3]
                extra = result[3] if len(result) > 3 else {}
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", extra.get("Cache-Control", cache))
                for name, value in extra.items():
                    if name != "Cache-Control":
                        self.send_header(name, value)
                self.end_headers()
                if body_out:
                    self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                self._send(owner.respond(self), "no-cache")

            def do_POST(self):  # noqa: N802
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = -1
                if owner.runtime is None or not 0 <= length <= MAX_POST:
                    result = (413 if length > MAX_POST else 404, "text/plain", b"rejected")
                else:
                    form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
                    result = owner.portal(self, form)
                self._send(result, "no-store")

            def do_HEAD(self):  # noqa: N802
                self._send(owner.respond(self), "no-cache", body_out=False)

            def log_message(self, *args):
                pass

        bind = "" if self.host in ("0.0.0.0", "::", "*") else self.host  # nosec B104
        self.server = _BoundedHTTPServer((bind, self.port), Handler)
        threading.Thread(target=self.server.serve_forever, name="pac-server", daemon=True).start()
        shown = self.public_host or (self.host if bind else "<this-pc-ip>")
        logger.info(f"Client auto-setup: http://{shown}:{self.port}/proxy.pac  "
                    "(verified one-line setup: see the DLP console's Settings page)")

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


_TITLES = {
    "block": "Blocked", "review": "Held for security review", "mask": "Sent with sensitive data removed",
    "warn": "Sent with a warning", "alert": "Sent (reported to the security team)", "allow": "Sent",
}


def _justify(rt, event: dict, text: str, kind: str) -> dict | None:
    """NLP analysis of a user's justification (behavioural AI), or None."""
    behavioral = getattr(rt, "behavioral", None)
    bcfg = getattr(getattr(rt, "cfg", None), "behavioral_ai", None)
    if behavioral is None or bcfg is None or not (bcfg.enabled and bcfg.justification.enabled):
        return None
    try:
        analysis = behavioral.justification_review(event, text, kind)
    except Exception:
        logger.exception("justification analysis failed")
        return None
    event["justification_analysis"] = {k: analysis[k] for k in ("verdict", "quality", "risk_delta", "reasons")}
    return analysis


def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Data Loss Prevention</title></head>"
        "<body style='font-family:Segoe UI,Arial,sans-serif;background:#f6f8fa;margin:0'>"
        "<div style='max-width:680px;margin:60px auto;background:#fff;border:1px solid #d0d7de;"
        "border-top:6px solid #0969da;border-radius:8px;padding:24px 32px'>"
        f"<h2 style='margin-top:0'>{html.escape(title)}</h2>{body}</div></body></html>"
    )


_SIGNIN_ERRORS = {
    "bad_credentials": "That username or password isn't right.",
    "locked": "Too many failed attempts. Wait a few minutes, then try again.",
    "error": "Your sign-in couldn't be checked right now (the directory isn't reachable). Try again shortly.",
    "method_disabled": "That sign-in method isn't enabled.",
    "sso": "Single sign-on didn't complete. Please try again.",
    "idp_unreachable": "The identity provider couldn't be reached. Try again in a few minutes.",
}
_SIGNIN_HEADERS = {"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                   "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'"}


def _html(status: int, title: str, body: str) -> tuple:
    return status, "text/html; charset=utf-8", _page(title, body).encode(), dict(_SIGNIN_HEADERS)


def _is_local(ip: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _current_html(identity: dict) -> str:
    until = time.strftime("%H:%M", time.localtime(identity.get("expires") or 0))
    who = identity.get("whoami") or identity.get("username") or identity.get("email") or ""
    return (f"<p>Signed in as <b>{html.escape(who)}</b> on this computer until {until}.</p>"
            "<p>Requests from this computer are now linked to this account. If someone else uses it, "
            "sign out first.</p>")


def _signout_form(csrf: str) -> str:
    return ("<form method='post' action='/signout'>"
            f"<input type='hidden' name='csrf' value='{html.escape(csrf)}'>"
            "<p><button style='padding:8px 16px'>Sign out</button></p></form>")


def _password_form(methods: list[str], csrf: str) -> str:
    labels = {"ldap": "Directory account (Active Directory / LDAP)", "local": "Local proxy account"}
    if len(methods) > 1:
        options = "".join(f"<option value='{m}'>{labels[m]}</option>" for m in methods)
        chooser = f"<p><label>Account type<br><select name='method'>{options}</select></label></p>"
    else:
        chooser = f"<input type='hidden' name='method' value='{methods[0]}'>"
    field = "style='width:100%;padding:6px;box-sizing:border-box'"
    return ("<form method='post' action='/signin' autocomplete='off'>"
            f"<input type='hidden' name='csrf' value='{html.escape(csrf)}'>{chooser}"
            f"<p><label>Username (for example CORP\\jdoe or jdoe@corp.example)<br>"
            f"<input name='username' required maxlength='256' {field}></label></p>"
            f"<p><label>Password<br><input name='password' type='password' required maxlength='256' {field}>"
            "</label></p><p><button style='padding:8px 16px'>Sign in</button></p></form>")


def _details(t: dict, token: str) -> str:
    from src.dual.notices import types_of

    ev = t["event"]
    held = t["held"] and t["status"] == "pending"
    title = "Confirm before sending" if held else _TITLES.get(ev.get("action"), "DLP decision")
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["created"]))
    rows = [("Destination", ev.get("destination") or ""), ("Detected", ", ".join(types_of(ev)) or "policy"),
            ("Time", when), ("Reference", ev.get("case_id") or ev.get("id") or "")]
    ai = ev.get("ai") or {}
    if ai.get("rationale"):
        rows.append(("Why", ai["rationale"]))
    body = "<table style='border-collapse:collapse'>" + "".join(
        f"<tr><td style='padding:4px 16px 4px 0;color:#57606a'>{html.escape(k)}</td>"
        f"<td style='padding:4px 0'>{html.escape(str(v))}</td></tr>" for k, v in rows) + "</table>"
    form = ("<form method='post' action='/n/{token}/{op}'><p>{label}</p>"
            "<textarea name='justification' rows='3' required maxlength='1000' style='width:100%'></textarea>"
            "<p><button style='padding:8px 16px'>{button}</button></p></form>")
    if held:
        body = ("<p>Nothing has been sent yet. This request contains sensitive data, and your organization's "
                "policy asks you to confirm that sending it is necessary.</p>" + body
                + form.format(token=html.escape(token), op="confirm", button="Confirm and allow resend",
                              label="Why do you need to send this? (recorded for the security team)"))
    elif t["status"] == "confirmed":
        body = "<p>You confirmed this request. Send it again to proceed.</p>" + body
    elif t["status"] == "exception_requested":
        body += "<p>You've asked the security team for an exception. They'll review it.</p>"
    elif ev.get("action") in ("block", "review", "mask"):
        body += form.format(token=html.escape(token), op="request", button="Request an exception",
                            label="Think this is a mistake or a legitimate business need? Explain to the security team:")
    return _page(title, body)
