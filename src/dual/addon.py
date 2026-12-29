"""mitmproxy addon for BMDLP.

Subclasses the hardened bmdlp `DLPAddon`, so everything before inspection
is unchanged: proxy authentication, bind policy, SSRF / destination checks
with DNS pinning, WebSocket/TCP/UDP refusal, streamed-body refusal,
content-encoding allow-list, size limit, fail-closed error handling.

Only the inspection step is replaced, according to the runtime mode:

* rules       - the rules engine (built-ins, Presidio, terms, custom rules)
                and the policy.
* dual_strict - the same rules engine and Gemma, correlation, policy.

Then verified masking and the original residual (encoded / obfuscated data)
check as an extra gate. Responses get a deterministic check too.

Nothing is forwarded unless the decision is ALLOW, ALERT (forwarded; the
security team is alerted), WARN (with `warn_style: confirm` held until the
user confirms on the portal page, then forwarded on the retry; with
`notify` forwarded with an X-DLP-Warning header and an HTML banner), or MASK
and the masked request was rebuilt and verified. Users get a desktop
notification (tray agent) and a details link for every decision that
affects them.

In monitor-only mode every decision is recorded and alerted but nothing is
masked, blocked or changed.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
from dataclasses import dataclass, field

from mitmproxy import http

from src.config import config
from src.dual import cdr, watermark
from src.dual.activity import classify as classify_activity
from src.dual.activity import extract_prompt, upload_files
from src.dual.apps import AppCatalogue
from src.dual.masking import MaskingError, verify_body
from src.dual.models import Action, Category, Decision
from src.dual.normalize import normalize
from src.dual.policy import _relevant, escalate
from src.dual.runtime import DualRuntime
from src.proxy_core import (
    MAX_BODY_BYTES,
    PROXY_AUTH_HEADER,
    PROXY_AUTHENTICATE_HEADER,
    DLPAddon,
    ExtractionError,
    UninspectableRequest,
    _block,
    _cors_headers,
    _kill,
    credential_matches,
    is_loopback_host,
    logger,
)

BLOCK_STATUS = {Action.BLOCK: 403, Action.REVIEW: 403}
IDENTITY_REALM = 'Basic realm="BMDLP"'


def _wants_html(req: http.Request) -> bool:
    """A top-level page load gets the HTML block page; fetch/XHR calls from
    a web app get JSON so the app can show an error instead of breaking."""
    h = req.headers
    mode = h.get("Sec-Fetch-Mode", "").lower()
    dest = h.get("Sec-Fetch-Dest", "").lower()
    if mode == "navigate" or dest in ("document", "iframe", "frame"):
        return True
    if mode or dest or h.get("X-Requested-With", "").lower() == "xmlhttprequest":
        return False
    return "text/html" in h.get("Accept", "")


def _download_name(disposition: str, path: str) -> str:
    """The file name of a download (Content-Disposition, else the URL path)."""
    m = re.search(r"filename\*\s*=\s*[^']*'[^']*'([^;]+)", disposition or "", re.I)
    if m:
        from urllib.parse import unquote
        name = unquote(m.group(1).strip().strip('"'))
    else:
        m = re.search(r'filename\s*=\s*"?([^";]+)', disposition or "", re.I)
        name = m.group(1).strip() if m else path.partition("?")[0].rsplit("/", 1)[-1]
    return re.sub(r"[\x00-\x1f/\\]", "_", name)[:200]


def _deny(flow: http.HTTPFlow, action: Action, event: dict, status: int | None = None,
          url: str = "", held: bool = False) -> None:
    if held:
        code, message = "dlp_confirmation_required", "Confirm before sending: this request contains sensitive data"
    elif action == Action.REVIEW:
        code, message = "dlp_review_required", "Request held for security review by the DLP policy"
    else:
        code, message = "dlp_blocked", "Request blocked by the DLP policy"
    body = {"error": {"message": message, "code": code, "event_id": event.get("id"),
                      "detected": _types(event)}}
    if event.get("case_id"):
        body["error"]["case_id"] = event["case_id"]
    if url:
        body["error"]["details_url"] = url
        if held:
            body["error"]["confirm_url"] = url
    status = status or BLOCK_STATUS.get(action, 403)
    if _wants_html(flow.request):
        flow.response = http.Response.make(
            status, _block_page(message, event, url, held).encode(),
            {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"}
        )
    else:
        flow.response = http.Response.make(
            status, json.dumps(body).encode(), {"Content-Type": "application/json", **_cors_headers(flow)}
        )
    flow.metadata["dual_dlp_blocked"] = True


def _types(event: dict) -> list[str]:
    out: list[str] = []
    for f in event.get("findings", []):
        out += [t for t in f.get("types", []) if t not in out]
    return out


def _block_page(message: str, event: dict, url: str = "", held: bool = False) -> str:
    ref = html.escape(str(event.get("case_id") or event.get("id") or ""))
    types = html.escape(", ".join(_types(event)) or "policy")
    color = "#bf8700" if held else "#cf222e"
    if held:
        what = ("<p>Your request contains data the organization's policy asks you to double-check. "
                "Open the details, confirm with a short justification, then send it again.</p>")
    else:
        what = ("<p>This request contained data that your organization's Data Loss Prevention policy "
                "doesn't allow to leave the network.</p>")
    link = (f"<p><a href='{html.escape(url)}' style='display:inline-block;background:{color};color:#fff;"
            "padding:8px 16px;border-radius:6px;text-decoration:none'>"
            f"{'Review and confirm' if held else 'Details / request an exception'}</a></p>") if url else (
        "<p>Think this is a mistake? Contact your security team and give them the reference.</p>")
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Blocked by DLP</title></head>"
        "<body style='font-family:Segoe UI,Arial,sans-serif;background:#f6f8fa;margin:0'>"
        "<div style='max-width:640px;margin:80px auto;background:#fff;border:1px solid #d0d7de;"
        f"border-top:6px solid {color};border-radius:8px;padding:24px 32px'>"
        f"<h2 style='margin-top:0;color:{color}'>{html.escape(message)}</h2>"
        f"{what}<p><b>Detected:</b> {types}<br><b>Reference:</b> {ref}</p>{link}"
        "</div></body></html>"
    )


def _identity_proxy_auth(cfg) -> bool:
    ident = getattr(cfg, "identity", None)
    return bool(ident is not None and ident.enabled and ident.proxy_auth != "off")


def _signin_page(message: str, signin_url: str) -> str:
    if signin_url:
        link = (f"<p><a href='{html.escape(signin_url)}' style='display:inline-block;background:#0969da;color:#fff;"
                "padding:8px 16px;border-radius:6px;text-decoration:none'>Sign in</a></p>")
    else:
        link = "<p>Ask your IT or security team how to sign in to the DLP proxy.</p>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Sign in required</title></head>"
        "<body style='font-family:Segoe UI,Arial,sans-serif;background:#f6f8fa;margin:0'>"
        "<div style='max-width:640px;margin:80px auto;background:#fff;border:1px solid #d0d7de;"
        "border-top:6px solid #0969da;border-radius:8px;padding:24px 32px'>"
        f"<h2 style='margin-top:0'>{html.escape(message)}</h2>"
        "<p>Your organization needs to know who's using the web from this computer before your "
        "requests can go through. Sign in with your work account, then reload this page.</p>"
        f"{link}</div></body></html>"
    )


def _warning_banner(event: dict) -> bytes:
    types = html.escape(", ".join(_types(event)) or "sensitive data")
    ref = html.escape(str(event.get("id") or ""))
    return (
        "<div id='dlp-warning' style='position:relative;z-index:2147483647;background:#fff8c5;"
        "color:#1f2328;border-bottom:2px solid #d4a72c;padding:10px 16px;"
        "font:14px Segoe UI,Arial,sans-serif'>&#9888; <b>Data Loss Prevention warning:</b> "
        f"your request contained {types}. It was sent and logged (reference {ref}). "
        "Make sure you're allowed to share this data.</div>"
    ).encode()


def _lan_ip() -> str:
    """This machine's primary LAN address (no packet is sent)."""
    import socket

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
    except OSError:
        return "<this-pc-ip>"


# ------------------------------------------------------- traffic control

@dataclass
class TrafficContext:
    """Who/what a request is: the event-contract fields plus what the
    activity and GenAI policies need."""

    host: str
    app: str
    category: str
    activity: str = "other"
    files: list = field(default_factory=list)
    channel: str = "web"
    label: str | None = None
    tenant: dict | None = None

    def extra(self, bytes_out: int, bytes_in: int | None = None) -> dict:
        out = {"channel": self.channel, "activity": self.activity, "app": self.app,
               "app_category": self.category, "bytes_out": bytes_out, "files": self.files}
        if bytes_in is not None:
            out["bytes_in"] = bytes_in
        if self.tenant:
            out["tenant"] = self.tenant
        return out


def _with_reason(decision: Decision, target: Action, reason: str) -> Decision:
    """Escalate to `target` and always record why, even if the decision was
    already at least that strict."""
    decision = escalate(decision, target, reason)
    if reason not in decision.reason_codes:
        decision.reason_codes.append(reason)
    return decision


def activity_action(cfg, category: str, activity: str) -> str:
    """inspect | allow | alert | block for this app category and activity
    (an explicit category entry wins over the "*" default)."""
    rules = getattr(cfg, "activity_policy", None) or {}
    for key in (category, "*"):
        action = (rules.get(key) or {}).get(activity)
        if action:
            return action
    return "inspect"


def _apply_activity_policy(cfg, ctx: TrafficContext, decision: Decision) -> Decision:
    action = activity_action(cfg, ctx.category, ctx.activity)
    name = ctx.activity.upper()
    if action == "allow":
        # The activity is derived from the client's own request (method, path),
        # so "allow" may only waive soft outcomes; it never releases content
        # the policy would mask or block (e.g. a POST to attacker.example/login).
        if decision.action.rank >= Action.MASK.rank:
            if f"ACTIVITY_{name}_ALLOW_OVERRIDDEN" not in decision.reason_codes:
                decision.reason_codes.append(f"ACTIVITY_{name}_ALLOW_OVERRIDDEN")
            return decision
        return Decision(Action.ALLOW, decision.reason_codes + [f"ACTIVITY_{name}_ALLOWED"], decision.findings, [])
    if action == "alert":
        return _with_reason(decision, Action.ALERT, f"ACTIVITY_{name}_ALERT")
    if action == "block":
        return _with_reason(decision, Action.BLOCK, f"ACTIVITY_{name}_BLOCKED")
    return decision


def genai_sanctioned(genai, ctx: TrafficContext) -> bool:
    keys = {ctx.app.lower(), ctx.host.lower()}
    if keys & {a.strip().lower() for a in genai.blocked_apps}:
        return False
    allowed = {a.strip().lower() for a in genai.allowed_apps}
    return not allowed or bool(keys & allowed)


def _apply_genai_policy(cfg, ctx: TrafficContext, decision: Decision, policy) -> Decision:
    genai = getattr(cfg, "genai", None)
    if genai is None or ctx.category != "genai":
        return decision
    if not genai_sanctioned(genai, ctx):
        decision = _with_reason(decision, Action(genai.unsanctioned_action), "GENAI_UNSANCTIONED_APP")
    if ctx.activity == "prompt" and genai.block_sensitive_prompts:
        sensitive = any(
            _relevant(policy, c) and policy.finding_action(c.category, c.entity_types) != Action.ALLOW
            for c in decision.findings
        )
        if sensitive:
            decision = _with_reason(decision, Action.BLOCK, "GENAI_SENSITIVE_PROMPT")
    return decision


def _apply_label_policy(detection, ctx: TrafficContext, norm, decision: Decision) -> Decision:
    """Sensitivity labels on outgoing files: keep a label the file already
    carries, auto-label the rest from what was found in it, then apply the
    label policy for this destination category."""
    uploads = [f for f in (getattr(norm, "files", None) or []) if "_data" in f]
    if detection is None or not uploads or not detection.cfg.labels.enabled:
        return decision
    locations = {s.id: s.location for s in norm.segments}
    by_name = {f.get("name"): f for f in ctx.files}
    for f in uploads:
        where = f.get("label") or ""
        found = [c for c in decision.findings if locations.get(c.segment_id, "").startswith(where)]
        res = detection.labeler.label_file(f.get("name") or "", f["_data"], found, apply=False)
        if not res.label:
            continue
        target = by_name.get(f.get("name"))
        if target is not None:
            target["sensitivity"], target["label_source"] = res.label, res.source
        if ctx.label is None or detection.labeler.rank(res.label) > detection.labeler.rank(ctx.label):
            ctx.label = res.label
        action = detection.label_decision(res.label, ctx.category)
        if action:
            decision = _with_reason(decision, Action(action), detection.label_reason(res.label, ctx.category, action))
    return decision


def traffic_adjuster(cfg, ctx: TrafficContext, detection=None, norm=None):
    """The `adjust` hook runtime.inspect applies after the content policy."""
    def adjust(decision: Decision, policy) -> Decision:
        decision = _apply_activity_policy(cfg, ctx, decision)
        decision = _apply_genai_policy(cfg, ctx, decision, policy)
        return _apply_label_policy(detection, ctx, norm, decision)
    return adjust


def _merge_files(files: list, norm) -> list:
    """Add what content inspection learnt about each file (true type, type
    mismatch, label) when the normalizer provides it."""
    extra = getattr(norm, "files", None) or []
    if not extra:
        return files
    by_name = {f.get("name"): f for f in files}
    for item in extra:
        info = item if isinstance(item, dict) else dict(getattr(item, "__dict__", {}))
        target = by_name.get(info.get("name"))
        if target is None:
            files.append({k: v for k, v in info.items() if not k.startswith("_")})
        else:
            target.update({k: v for k, v in info.items() if v is not None and not k.startswith("_")})
    return files


def _safe_content(message) -> bytes:
    try:
        return message.content or b""
    except ValueError:
        return b""


class _ResponseTooLarge(ValueError):
    pass


def _ws_text(content: bytes, is_text: bool, max_binary: int) -> str | None:
    """The message as text, or None when it cannot be inspected as text."""
    if not is_text and len(content) > max_binary:
        return None
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _ws_notice(event: dict) -> bytes:
    return json.dumps({"dlp": {"blocked": True, "code": "dlp_blocked", "event_id": event.get("id"),
                               "message": "A message was blocked by the DLP policy"}}).encode()


class DualDLPAddon(DLPAddon):
    def __init__(self, dlp_engine=None, runtime: DualRuntime | None = None):
        super().__init__(dlp_engine)
        self.runtime = runtime or DualRuntime(config.dual, self.dlp_engine)
        self.pac = None
        self.apps = AppCatalogue(getattr(self.runtime.cfg, "apps", None) or [])
        self.websocket_block_notice = getattr(config.proxy, "websocket_block_notice", False)
        self.websocket_max_binary = getattr(config.proxy, "websocket_max_binary", 65536)
        if _identity_proxy_auth(self.runtime.cfg) != _identity_proxy_auth(getattr(config, "dual", None)):
            # The bind policy ran in DLPAddon.__init__ with the global config.
            self.apply_bind_policy(self.listen_host)

    # ------------------------------------------------------------- identity

    def _resolver(self):
        res = getattr(getattr(self, "runtime", None), "identity_resolver", None)
        return res if res is not None and res.enabled else None

    def apply_bind_policy(self, listen_host: str) -> None:
        """Directory credentials (identity.proxy_auth) authenticate callers
        too, so a routable listener without auth_token isn't an open relay."""
        runtime = getattr(self, "runtime", None)
        cfg = runtime.cfg if runtime is not None else getattr(config, "dual", None)
        if not self.auth_token and not is_loopback_host(listen_host) and _identity_proxy_auth(cfg):
            self.listen_host, self.auth_required, self.deny_all = listen_host, True, False
            logger.info("Proxy callers sign in with their directory credentials (identity.proxy_auth).")
            return
        super().apply_bind_policy(listen_host)

    async def _preauth(self, flow) -> None:
        """Check directory credentials off the event loop (an LDAP bind can
        take a while); reject_unauthenticated() then uses the result."""
        try:
            res = self._resolver()
            header = flow.request.headers.get(PROXY_AUTH_HEADER, "")
            if res is None or not res.proxy_auth_enabled or not header or self.deny_all or self.unsafe_options:
                return
            if self.auth_token and credential_matches(header, self.auth_token):
                return
            result = await asyncio.to_thread(res.authenticate_proxy, header, self._client_id(flow), _client(flow))
            flow.metadata["dual_preauth"] = (header, result)
        except Exception as e:
            logger.warning("Proxy credential pre-check failed", extra={"error": type(e).__name__})

    async def http_connect(self, flow: http.HTTPFlow):
        await self._preauth(flow)
        await super().http_connect(flow)

    async def request(self, flow: http.HTTPFlow):
        await self._preauth(flow)
        await super().request(flow)

    def reject_unauthenticated(self, flow: http.HTTPFlow) -> bool:
        res = self._resolver()
        if res is None or not (res.proxy_auth_enabled or res.require_identity):
            return super().reject_unauthenticated(flow)
        if self.unsafe_options or self.deny_all or not res.proxy_auth_enabled:
            if super().reject_unauthenticated(flow):
                return True
        elif self._identity_auth_rejects(flow, res):
            return True
        if res.require_identity:
            identity = self._current_identity(flow, res)
            if not identity.get("verified"):
                self._identity_required(flow, res)
                return True
        return False

    def _identity_auth_rejects(self, flow, res) -> bool:
        """Shared token or directory credentials; True when answered."""
        cid, ip = self._client_id(flow), _client(flow)
        header = flow.request.headers.get(PROXY_AUTH_HEADER, "")
        pre = flow.metadata.pop("dual_preauth", None)
        if header:
            # Our credential is never forwarded upstream.
            del flow.request.headers[PROXY_AUTH_HEADER]
            if self.auth_token and credential_matches(header, self.auth_token):
                if cid is not None:
                    self._authenticated_clients.add(cid)
                return False
            identity, status = pre[1] if pre and pre[0] == header else res.authenticate_proxy(header, cid, ip)
            if identity is None:
                if cid is not None:
                    self._authenticated_clients.discard(cid)
                self._identity_challenge(flow, status)
                return True
            flow.metadata["dual_identity"] = identity
            if cid is not None:
                self._authenticated_clients.add(cid)
            return False
        # Browsers only send credentials after a challenge, so proxy_auth always asks.
        if self.is_trusted_client(flow):
            return False
        if cid is not None and cid in self._authenticated_clients:
            return False
        self._identity_challenge(flow, "required")
        return True

    @staticmethod
    def _identity_challenge(flow, status: str) -> None:
        if status == "locked":
            _block(flow, 403, "proxy_auth_locked",
                   "Too many failed sign-in attempts. Wait a few minutes, then try again.")
        elif status == "error":
            _block(flow, 503, "identity_unavailable",
                   "Your sign-in couldn't be checked right now (the directory isn't reachable). Try again shortly.")
        else:
            body = {"error": {"message": "Proxy authentication required: sign in with your organization account",
                              "code": "proxy_auth_required"}}
            flow.response = http.Response.make(
                407, json.dumps(body).encode(),
                {"Content-Type": "application/json", PROXY_AUTHENTICATE_HEADER: IDENTITY_REALM},
            )

    def _identity_required(self, flow, res) -> None:
        if res.proxy_auth_enabled:
            self._identity_challenge(flow, "required")
            return
        signin = f"{self.runtime.pac_base}/signin" if self.runtime.pac_base else ""
        message = "Sign in to use the Internet from this computer"
        if _wants_html(flow.request):
            flow.response = http.Response.make(
                403, _signin_page(message, signin).encode(),
                {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"},
            )
        else:
            body = {"error": {"message": message, "code": "identity_required"}}
            if signin:
                body["error"]["signin_url"] = signin
            flow.response = http.Response.make(
                403, json.dumps(body).encode(), {"Content-Type": "application/json", **_cors_headers(flow)}
            )
        flow.metadata["dual_dlp_blocked"] = True

    def _current_identity(self, flow, res) -> dict:
        identity = flow.metadata.get("dual_identity")
        if not identity or not identity.get("verified"):
            identity = res.resolve(self._client_id(flow), _client(flow))
            flow.metadata["dual_identity"] = identity
        return identity

    def _request_identity(self, flow, check_headers: bool = True) -> tuple[dict | None, dict]:
        """The verified identity (or unverified device context) for a flow,
        plus event fields for client identity headers that were ignored."""
        res = self._resolver()
        if res is None:
            return None, {}
        ignored = res.ignored_headers(flow.request.headers) if check_headers else []
        if ignored and res.cfg.strip_client_identity_headers:
            for name in ignored:
                del flow.request.headers[name]
        identity = self._current_identity(flow, res)
        if check_headers:
            res.note_request(identity, ignored)
        extra = {"identity_headers_ignored": ignored, "identity_reasons": ["IDENTITY_HEADER_IGNORED"]} if ignored else {}
        return identity, extra

    def client_disconnected(self, client):
        super().client_disconnected(client)
        res = self._resolver()
        if res is not None:
            res.release_connection(getattr(client, "id", None))

    @property
    def fail_open(self) -> bool:
        return getattr(self.runtime.cfg, "failure_mode", "fail_closed") == "fail_open"

    def running(self):
        super().running()
        try:
            from mitmproxy import ctx

            options = ctx.options
        except Exception:
            return  # not under mitmproxy (tests)
        self.start_pac(getattr(options, "listen_host", "") or config.proxy.host,
                       getattr(options, "listen_port", None) or config.proxy.port,
                       getattr(options, "confdir", "~/.mitmproxy"))

    def start_pac(self, listen_host: str, proxy_port: int, confdir: str) -> None:
        """Serve proxy.pac / wpad.dat / ca.cer / setup.ps1 for automatic client setup."""
        p = config.proxy
        if self.pac or not p.pac_port or not getattr(self.runtime, "serves_pac", True):
            return
        from src.dual.pac import PacServer

        try:
            self.pac = PacServer(listen_host or "0.0.0.0", p.pac_port, proxy_port, confdir,  # nosec B104
                                 p.public_host, p.pac_bypass, p.pac_fallback_direct, runtime=self.runtime)
            self.pac.start()
        except OSError as e:
            self.pac = None
            logger.warning(f"Client auto-setup server not started on port {p.pac_port}: {e}")
            return
        host = p.public_host or (_lan_ip() if listen_host in ("", "0.0.0.0", "::") else listen_host)  # nosec B104
        self.runtime.pac_base = f"http://{host}:{p.pac_port}"
        self.runtime.pac_server = self.pac

    def done(self):
        if self.pac:
            self.pac.stop()
            self.pac = None
        rollup = getattr(self.runtime, "rollup", None)
        if rollup is not None:
            rollup.save()
        events = getattr(self.runtime, "events", None)
        if hasattr(events, "flush"):
            try:
                events.flush(compact=True)
            except Exception:
                logger.exception("event journal write failed")
        super().done()

    # ------------------------------------------------------------- requests

    async def process_request(
        self,
        flow: http.HTTPFlow,
        inspect_body: bool = True,
        inspect_query: bool = False,
        inspect_metadata: bool = False,
    ):
        await self._dual_request(flow)

    async def _dual_request(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        request_id = req.headers.get("X-Request-ID", "unknown")
        ctx = self._base_context(req.host)
        try:
            # Before normalizing: stripped headers must not shift header masks.
            identity, id_extra = self._request_identity(flow)
            # OCR and archive extraction are CPU-bound: keep them off the proxy loop.
            norm = await asyncio.to_thread(self._normalize_request, req)
            ctx = self._request_context(req, norm)
            flow.metadata["dual_ctx"] = ctx
            result = await self.runtime.inspect(
                norm, request_id, req.host, _client(flow),
                extra={**ctx.extra(len(req.raw_content or b"")), **id_extra},  # nosec B610
                adjust=traffic_adjuster(self.runtime.cfg, ctx, getattr(self.runtime, "detection", None), norm),
                identity=identity,
            )
            if ctx.label:
                result.event["label"] = ctx.label
        except Exception as e:
            self._request_pipeline_failed(flow, request_id, ctx, e)
            return
        try:
            await self._enforce(flow, norm, result, request_id)
            if flow.response is None:
                self._tenant_restrictions(flow.request)
        finally:
            # After enforcement, so the alert and the notice report the final action.
            self.runtime.finalize(result)

    @staticmethod
    def _normalize_request(req: http.Request):
        path = req.path.partition("?")[0]
        norm = normalize(
            path,
            list(req.query.items(multi=True)),
            list(req.headers.items(multi=True)),
            req.content,
            req.headers.get("Content-Type", ""),
        )
        if req.trailers and not norm.unsupported:
            norm.unsupported = "http_trailers"
        return norm

    def _base_context(self, host: str, channel: str = "web") -> TrafficContext:
        app, category = self.apps.classify(host)
        return TrafficContext(host=host, app=app, category=category, channel=channel)

    def _request_context(self, req: http.Request, norm) -> TrafficContext:
        ctx = self._base_context(req.host)
        path, _, query = req.path.partition("?")
        ctype = req.headers.get("Content-Type", "")
        body = _safe_content(req)
        files = upload_files(req.headers, ctype, body, query)
        ctx.activity = classify_activity(req.method, req.host, path, query, req.headers, ctype,
                                         norm.body_kind, ctx.app, files=files)
        if ctx.activity == "upload" and not files:
            files = upload_files(req.headers, ctype, body, query, activity="upload")
        if (ctx.category == "genai" and ctx.activity not in ("upload", "login", "share")
                and req.method in ("POST", "PUT", "PATCH") and extract_prompt(ctype, body)):
            ctx.activity = "prompt"
        ctx.files = _merge_files(files, norm)
        ctx.tenant = self._tenant(req, path, query)
        return ctx

    def _tenant(self, req: http.Request, path: str, query: str) -> dict | None:
        """CASB: which cloud tenant / account this request is for (corporate
        vs personal vs another organisation), from host, path, query and
        tenant headers."""
        bcfg = getattr(self.runtime.cfg, "behavioral_ai", None)
        if bcfg is None or not (bcfg.enabled and bcfg.casb.enabled):
            return None
        try:
            from src.dual import tenants
            return tenants.detect(req.host, path, req.headers, query, bcfg.casb.tenant_headers)
        except Exception:
            logger.exception("tenant detection failed")
            return None

    def _tenant_restrictions(self, req: http.Request) -> None:
        """Inject tenant-restriction headers (e.g. Microsoft Restrict-Access-To-Tenants,
        Google X-GoogApps-Allowed-Domains) so the service itself refuses personal
        or foreign tenants."""
        bcfg = getattr(self.runtime.cfg, "behavioral_ai", None)
        if bcfg is None or not (bcfg.enabled and bcfg.casb.enabled and bcfg.casb.restrictions.enabled):
            return
        try:
            from src.dual.tenants import TenantPolicy
            for k, v in TenantPolicy(bcfg.casb).restriction_headers(req.host).items():
                req.headers[k] = v
        except Exception:
            logger.exception("tenant restriction headers failed")

    def _failure_event(self, direction: str, flow, request_id: str, ctx: TrafficContext, exc: Exception,
                       extra: dict) -> dict:
        """Record an inspection pipeline crash as an event, per failure_mode."""
        reasons = [f"ENGINE_FAILURE:pipeline:{type(exc).__name__}"]
        action = Action.BLOCK
        if self.fail_open:
            action = Action.ALERT
            reasons.append("FAIL_OPEN")
        logger.error("Inspection pipeline failed",
                     extra={"error": type(exc).__name__, "direction": direction, "fail_open": self.fail_open})
        event = self.runtime.record(
            direction=direction, request_id=request_id, destination=ctx.host, decision=Decision(action, reasons),
            engines={}, latency_ms=0.0, client=_client(flow), extra=extra,
            identity=self._flow_identity(flow),
        )
        self.runtime.alerts.notify(event)
        return event

    def _flow_identity(self, flow) -> dict | None:
        try:
            return self._request_identity(flow, check_headers=False)[0]
        except Exception:
            return None

    def _request_pipeline_failed(self, flow, request_id: str, ctx: TrafficContext, exc: Exception) -> None:
        try:
            event = self._failure_event("request", flow, request_id, ctx, exc,
                                        ctx.extra(len(flow.request.raw_content or b"")))  # nosec B610
        except Exception:
            event = {"enforced": True}
        if self.fail_open or not event.get("enforced", True):
            return
        _deny(flow, Action.BLOCK, event)

    async def _enforce(self, flow: http.HTTPFlow, norm, result, request_id: str) -> None:
        action = result.decision.action
        if not result.event.get("enforced", True):
            return  # monitor-only: recorded and alerted, forwarded unchanged

        url = self.runtime.user_url(result.token)
        if result.held:
            _deny(flow, Action.WARN, result.event, status=403, url=url, held=True)
            return

        if action == Action.WARN:
            flow.metadata["dual_dlp_warn"] = result.event

        if action in (Action.BLOCK, Action.REVIEW):
            rbi = self._rbi_url(flow, result.event)
            if rbi:
                flow.metadata["dual_dlp_blocked"] = True
                flow.response = http.Response.make(302, b"", {"Location": rbi, "Cache-Control": "no-store"})
                return
            _deny(flow, action, result.event, url=url)
            return

        self._apply_cdr(flow, norm, result.event)
        await self._watermark_upload(flow, norm, result.event)

        if action == Action.MASK:
            try:
                self._apply_masks(flow, norm, result.replacements)
            except MaskingError as e:
                self.runtime.masking_failed(result, e.code)
                _deny(flow, Action.BLOCK, result.event, url=url)
                return

        # The original residual check: terms hidden by encoding, escapes,
        # base64, compression or invisible characters in what will actually
        # be forwarded. Skipped when the policy lets terms through anyway.
        term_action = self.runtime.policy.finding_action(Category.CONFIDENTIAL, ["CONFIDENTIAL_TERM"])
        if term_action.rank < Action.MASK.rank or "CONFIDENTIAL_TERM" in result.event.get("excepted_types", ()):
            return
        try:
            await self._residual_check(
                flow, request_id, body_skipped=norm.body_kind in ("document", "binary")
            )
        except (UninspectableRequest, ExtractionError) as e:
            result.event["action"] = "block"
            result.event["reasons"] = result.event["reasons"] + [f"RESIDUAL_CHECK:{e.code}"]
            flow.metadata.pop("dual_dlp_warn", None)
            _deny(flow, Action.BLOCK, result.event, url=url)
            return

    def _apply_cdr(self, flow: http.HTTPFlow, norm, event: dict) -> None:
        """Content disarm and reconstruction of uploaded files, when enabled."""
        if not self.runtime.cfg.cdr_enabled:
            return
        try:
            cleaned = cdr.apply_to_request(flow.request, norm)
            if cleaned:
                event["cdr"] = cleaned
        except Exception as e:
            logger.warning("CDR failed; forwarding the file as is", extra={"error": type(e).__name__})

    def _rbi_url(self, flow: http.HTTPFlow, event: dict) -> str:
        """Remote browser isolation: an isolated session's navigation to an
        unapproved destination opens in the isolation service instead."""
        session = (event.get("behavioral") or {}).get("session") or {}
        tmpl = self.runtime.cfg.behavioral_ai.microactions.rbi_url
        if not (session.get("rbi") and tmpl and flow.request.method in ("GET", "HEAD")):
            return ""
        from urllib.parse import quote
        return tmpl.replace("{url}", quote(flow.request.pretty_url, safe=""))

    async def _watermark_upload(self, flow: http.HTTPFlow, norm, event: dict) -> None:
        """Watermark micro-action on uploads of tracked or sensitive documents."""
        bcfg = self.runtime.cfg.behavioral_ai
        mcfg = bcfg.microactions
        b = event.get("behavioral") or {}
        if not (bcfg.enabled and mcfg.enabled and mcfg.watermark_uploads and "watermark" in mcfg.auto_allowed
                and getattr(norm, "files", None) and b.get("phase") != "monitor"):
            return
        lin = b.get("lineage") or {}
        if not lin.get("doc_id") and int((b.get("components") or {}).get("sensitivity") or 0) < mcfg.watermark_min_sensitivity:
            return
        try:
            name = str((norm.files[0] or {}).get("name") or "")
            classification = str(lin.get("origin") or "confidential")
            ref = await asyncio.to_thread(self.runtime.behavioral.upload_watermark, event.get("user_key") or "",
                                          name, event.get("id") or "", flow.request.host, classification)
            if not ref:
                return
            done = watermark.apply_to_request(flow.request, norm, ref, classification, mcfg.watermark_visible)
            if done:
                event["watermark"] = {"ref": ref, "files": done}
        except Exception as e:
            logger.warning("upload watermarking failed; forwarding the file as is", extra={"error": type(e).__name__})

    @staticmethod
    def _apply_masks(flow: http.HTTPFlow, norm, replacements: dict[str, str]) -> None:
        req = flow.request
        query = norm.masked_query(replacements)
        new_path = norm.masked_path(replacements)
        if new_path is not None:
            original_query = list(req.query.items(multi=True))
            req.path = new_path
            if query is None and original_query:
                req.query = original_query
        if query is not None:
            req.query = query

        header_changes = norm.masked_headers(replacements)
        if header_changes:
            fields = list(req.headers.fields)
            for idx, value in header_changes.items():
                fields[idx] = (fields[idx][0], value.encode("utf-8", "surrogateescape"))
            req.headers.fields = tuple(fields)

        body = norm.masked_body(replacements)
        verify_body(norm.body_kind, body)
        if body is not None:
            req.content = body

        # Every replacement must land somewhere that is actually rebuilt.
        path_ids = {norm._path_segment} if new_path is not None else set()
        query_ids = set(norm._query_ids.values()) if query is not None else set()
        header_ids = {sid for sid, (idx, _) in norm._header_ids.items() if idx in header_changes}
        other = set(norm._query_ids.values()) | set(norm._header_ids) | {norm._path_segment}
        body_ids = (
            {s.id for s in norm.segments if s.id not in other} if body is not None else set()
        )
        if not set(replacements) <= (path_ids | query_ids | header_ids | body_ids):
            raise MaskingError("replacement_not_applied")

    # ------------------------------------------------------------ responses

    async def response(self, flow: http.HTTPFlow):
        try:
            await self._handle_response(flow)
        except Exception as e:
            if not isinstance(e, _ResponseTooLarge) and self._response_failed_open(flow, e):
                return
            logger.error("Error inspecting response; blocking it", extra={"error": type(e).__name__})
            flow.response = http.Response.make(
                502,
                b'{"error": {"message": "Response blocked by the DLP policy", "code": "dlp_response_blocked"}}',
                {"Content-Type": "application/json", **_cors_headers(flow)},
            )

    def _response_failed_open(self, flow: http.HTTPFlow, exc: Exception) -> bool:
        """Record the failure; True when failure_mode lets the response through."""
        try:
            ctx = self._response_context(flow)
            extra = ctx.extra(len(flow.request.raw_content or b""), len((flow.response.raw_content or b"")))  # nosec B610
            self._failure_event("response", flow, flow.request.headers.get("X-Request-ID", "unknown"),
                                ctx, exc, extra)
        except Exception:
            logger.warning("Could not record the response failure event", exc_info=True)
        return self.fail_open

    async def _handle_response(self, flow: http.HTTPFlow):
        if flow.metadata.get("dual_dlp_blocked") or flow.response is None:
            return
        await self._inspect_response(flow)
        warn = flow.metadata.get("dual_dlp_warn")
        if warn and not flow.metadata.get("dual_dlp_blocked"):
            _add_warning(flow.response, warn)

    async def _inspect_response(self, flow: http.HTTPFlow):
        if self.runtime.cfg.response_policy == "off":
            return
        resp = flow.response
        if flow.request.headers.get("X-Request-ID") is None:
            return  # health probe or a response we generated
        content = resp.content or b""
        ctx = self._response_context(flow)
        if (getattr(self.runtime.cfg, "response_scope", "genai") == "genai"
                and ctx.category != "genai" and ctx.activity != "download"):
            return
        if len(content) > MAX_BODY_BYTES:
            raise _ResponseTooLarge("response too large to inspect")
        extra = ctx.extra(len(flow.request.raw_content or b""), len(resp.raw_content or b""))  # nosec B610
        request_id = flow.request.headers.get("X-Request-ID", "unknown")
        host, client, identity = flow.request.host, _client(flow), self._flow_identity(flow)
        ctype = resp.headers.get("Content-Type", "")
        download = ctx.activity == "download"
        if download:
            extra["download_name"] = _download_name(resp.headers.get("Content-Disposition", ""), flow.request.path)

        def check():
            # Decoding and scanning a page is CPU work: keep it off the event loop.
            norm = normalize("", [], [], content, ctype)
            return (norm, *self.runtime.inspect_response(norm, request_id, host, client, extra=extra,
                                                         identity=identity, body=content if download else None))

        norm, action, replacements, event = await asyncio.to_thread(check)
        if not event.get("enforced", True):
            return
        wm = (event.get("download_intel") or {}).get("watermark")
        if action == Action.ALLOW and wm:
            marked = await asyncio.to_thread(watermark.apply, content, extra.get("download_name") or "", wm["ref"],
                                             wm.get("classification", ""), bool(wm.get("visible")))
            if marked:
                resp.content = marked
                event["watermark"] = {"ref": wm["ref"]}
            return
        if action == Action.BLOCK:
            _deny(flow, Action.BLOCK, event, status=502)
        elif action == Action.MASK:
            body = norm.masked_body(replacements)
            verify_body(norm.body_kind, body)
            if body is None:
                _deny(flow, Action.BLOCK, event, status=502)
            else:
                resp.content = body

    def _response_context(self, flow: http.HTTPFlow) -> TrafficContext:
        """The request's context; a file served as an attachment (or a
        file-like GET) makes the pair a download."""
        req, resp = flow.request, flow.response
        base = flow.metadata.get("dual_ctx")
        ctx = TrafficContext(**vars(base)) if base else self._base_context(req.host)
        path, _, query = req.path.partition("?")
        if resp is not None and classify_activity(
            req.method, req.host, path, query, req.headers, req.headers.get("Content-Type", ""),
            "", ctx.app, response_headers=resp.headers,
        ) == "download":
            ctx.activity = "download"
        elif base is None:
            ctx.activity = classify_activity(req.method, req.host, path, query, req.headers,
                                             req.headers.get("Content-Type", ""), "", ctx.app)
        return ctx

    # ----------------------------------------------------------- websockets

    def _websocket_upgrade_allowed(self) -> bool:
        return self.websocket_mode != "block"

    def websocket_start(self, flow):
        if self.websocket_mode == "block":
            super().websocket_start(flow)

    async def websocket_message(self, flow):
        """Inspect each client-to-server message; on a block only that
        message is dropped, the connection and later messages carry on."""
        if self.websocket_mode == "allow":
            return
        if self.websocket_mode == "block":
            _kill(flow)
            return
        msg = flow.websocket.messages[-1]
        if not msg.from_client or msg.dropped:
            return
        ctx = self._base_context(flow.request.host, channel="websocket")
        ctx.activity = "prompt" if ctx.category == "genai" else "send_message"
        request_id = f"{flow.request.headers.get('X-Request-ID', 'unknown')}:ws{len(flow.websocket.messages)}"
        try:
            await self._inspect_ws_message(flow, msg, ctx, request_id)
        except Exception as e:
            try:
                self._failure_event("request", flow, request_id, ctx, e, ctx.extra(len(msg.content or b"")))  # nosec B610
            except Exception:
                logger.warning("Could not record the WebSocket failure event", exc_info=True)
            if not self.fail_open:
                msg.drop()

    async def _inspect_ws_message(self, flow, msg, ctx: TrafficContext, request_id: str) -> None:
        content = msg.content or b""
        text = _ws_text(content, msg.is_text, self.websocket_max_binary)
        if text is None:
            norm = normalize("", [], [], b"", "text/plain")
            norm.unsupported = "websocket_binary"
        else:
            stripped = text.lstrip()
            ctype = "application/json" if stripped[:1] in ("{", "[") else "text/plain"
            norm = normalize("", [], [], text.encode("utf-8"), ctype)
        result = await self.runtime.inspect(
            norm, request_id, flow.request.host, _client(flow),
            extra=ctx.extra(len(content)), adjust=traffic_adjuster(self.runtime.cfg, ctx),  # nosec B610
            identity=self._flow_identity(flow),
        )
        try:
            self._enforce_ws(flow, msg, norm, result)
        finally:
            self.runtime.finalize(result)

    def _enforce_ws(self, flow, msg, norm, result) -> None:
        if not result.event.get("enforced", True):
            return
        action = result.decision.action
        if result.held or action in (Action.BLOCK, Action.REVIEW):
            self._drop_ws(flow, msg, result.event)
        elif action == Action.MASK:
            body = norm.masked_body(result.replacements)
            try:
                verify_body(norm.body_kind, body)
            except MaskingError as e:
                self.runtime.masking_failed(result, e.code)
                body = None
            if body is None:
                self._drop_ws(flow, msg, result.event)
            else:
                msg.content = body

    def _drop_ws(self, flow, msg, event: dict) -> None:
        msg.drop()
        if not self.websocket_block_notice:
            return
        try:
            from mitmproxy import ctx

            ctx.master.commands.call("inject.websocket", flow, True, _ws_notice(event), True)
        except Exception as e:  # no master (tests) or the connection is gone
            logger.debug("WebSocket block notice not sent", extra={"error": type(e).__name__})

    # ------------------------------------------------------- selective TLS

    def on_tls_bypass(self, host: str, reason: str) -> None:
        super().on_tls_bypass(host, reason)
        self.runtime.count("tls_bypassed")


def _client(flow: http.HTTPFlow) -> str:
    try:
        return str(flow.client_conn.peername[0])
    except (AttributeError, IndexError, TypeError):
        return ""


_BODY_TAG = re.compile(rb"<body\b[^>]*>", re.I)


def _add_warning(resp: http.Response, event: dict) -> None:
    """Tell the client its request was let through with a warning: always a
    header; on HTML pages also a visible banner."""
    types = ",".join(_types(event))[:300] or "sensitive_data"
    resp.headers["X-DLP-Warning"] = f'event={event.get("id")}; types={types}'
    ctype = resp.headers.get("Content-Type", "")
    if "text/html" not in ctype.lower():
        return
    try:
        content = resp.content or b""  # decoded (gzip/br/...) by mitmproxy
    except ValueError:
        return  # unknown content-encoding: header only
    if len(content) > MAX_BODY_BYTES:
        return
    banner = _warning_banner(event)
    m = _BODY_TAG.search(content)
    resp.content = content[: m.end()] + banner + content[m.end():] if m else banner + content
