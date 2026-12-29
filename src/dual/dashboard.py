"""Built-in security dashboard and analyst console.

Runs inside the proxy process on its own thread (uvicorn), bound to
127.0.0.1 by default. No database, no Prometheus: it reads the runtime's
in-memory events, cases and stats, and writes settings to the encrypted
settings file.

Security:
* One admin account. The password comes from BMDLP_ADMIN_PASSWORD on first
  start (or a random one printed once to the console) and is stored as an
  scrypt hash in the encrypted settings file.
* Signed, HttpOnly, SameSite=Strict session cookie with an expiry, backed by
  a server-side session id that logout revokes.
* Host-header allowlist (DNS rebinding), nosniff, no-referrer.
* CSRF token on every state-changing form.
* Login attempts are rate-limited.
* The Gemma API key is write-only: it is never rendered back.
* Non-local model endpoints need an explicit acknowledgement.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import logging
import os
import secrets
import sys
import threading
import time
import urllib.parse
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from markupsafe import Markup, escape

from src.dual.dlp_detector import BUILTIN_PATTERNS, PRESIDIO_MAP, VALIDATORS
from src.dual import analytics, charts, dashboard_behavioral, dashboard_ueba, providers
from src.dual.gemma import GemmaAnalyzer, GemmaSettings
from src.dual.learning import SCOPES
from src.dual.alerts import ALERT_ACTIONS, CHANNELS, DEFAULTS, SECRET_FIELDS
from src.dual import siem as siem_mod
from src.dual.models import ACTIONS, Category, Severity
from src.dual.runtime import MODES, DualRuntime
from src.dual.store import LABELS

logger = logging.getLogger("dual_dlp")
TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
LIVE_JS = Path(__file__).parent / "static" / "live.js"


def _when(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return str(ts or "-")


def _duration(seconds) -> str:
    try:
        s = int(float(seconds))
    except (TypeError, ValueError):
        return str(seconds)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m {s}s"


def _softbreak(value) -> Markup:
    """Escape, then allow line breaks after the separators in machine codes like DLP_ONLY:PII:EMAIL+PHONE->mask."""
    out = str(escape(value))
    for sep in ("+", ":", "-&gt;", ","):
        out = out.replace(sep, sep + "<wbr>")
    return Markup(out)  # nosec B704 - escaped above; only <wbr> is added


def _server_addresses() -> set[str]:
    """IPs of the machine the proxy runs on; its own traffic isn't a user."""
    import socket
    own = set()
    for name in {socket.gethostname(), socket.getfqdn()}:
        try:
            own.update(i[4][0].split("%")[0] for i in socket.getaddrinfo(name, None))
        except OSError:
            pass
    return own


def _is_server(ip: str, own: set[str]) -> bool:
    ip = (ip or "").removeprefix("::ffff:")
    try:
        if ipaddress.ip_address(ip).is_loopback:
            return True
    except ValueError:
        return False
    return ip in own


TEMPLATES.env.filters["when"] = _when
TEMPLATES.env.filters["duration"] = _duration
TEMPLATES.env.filters["softbreak"] = _softbreak
TEMPLATES.env.filters["bytes"] = charts.human_bytes
TEMPLATES.env.filters["describe"] = analytics.describe
TEMPLATES.env.globals["action_names"] = {"allow": "Allowed", "alert": "Alerted", "warn": "Warned", "mask": "Masked",
                                         "review": "Review", "block": "Blocked"}
COOKIE = "bmdlp_session"
SESSION_TTL = 8 * 3600
LOGIN_WINDOW, LOGIN_MAX = 300, 10


EXTERNAL_REFUSED = (
    "This AI provider is outside your network, so it would receive the inspected (possibly sensitive) content. "
    "It stays off until you tick both 'Allow a cloud / non-local AI provider' and 'I understand...' and press Save."
)


def hash_password(password: str, salt: bytes | None = None) -> dict:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return {"salt": salt.hex(), "hash": digest.hex()}


def check_password(password: str, record: dict) -> bool:
    try:
        expected = hash_password(password, bytes.fromhex(record["salt"]))["hash"]
    except (KeyError, ValueError):
        return False
    return hmac.compare_digest(expected, record["hash"])


def ensure_admin(runtime: DualRuntime) -> str | None:
    """Create the admin account if missing. BMDLP_ADMIN_PASSWORD, when set,
    always (re)sets the password. Returns a generated password (to show
    once) or None."""
    password = os.environ.get("BMDLP_ADMIN_PASSWORD")
    if runtime.settings.get("admin") and not password:
        return None
    generated = None
    if not password:
        password = generated = secrets.token_urlsafe(14)
    runtime.settings.update("admin", {"user": "admin", **hash_password(password)})
    return generated


def _proxy_cfg():
    from src.config import config

    return config.proxy


def _host_allowed(host_header: str, allowed: set[str]) -> bool:
    """Host-header check against DNS rebinding: an attacker's page whose
    name re-resolves to 127.0.0.1 still sends its own name as Host. IP
    literals cannot be rebound, so they are always fine."""
    host = (host_header or "").strip().lower()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host.rstrip(".") in allowed


def default_allowed_hosts(bind_host: str = "") -> set[str]:
    import socket

    from src.config import config

    names = {"localhost", socket.gethostname(), socket.getfqdn(), bind_host, config.proxy.public_host or ""}
    names.update(os.environ.get("BMDLP_ALLOWED_HOSTS", "").split(","))
    return {n.strip().lower().rstrip(".") for n in names if n and n.strip()}


# mccabe adds every nested route handler to this factory's score; each handler
# is small, and the closures share the app's session state by design.
def create_app(  # noqa: C901
    runtime: DualRuntime, secure_cookie: bool = False, allowed_hosts: set[str] | None = None
) -> FastAPI:
    """`allowed_hosts`: names accepted in the Host header (IP literals always
    are); None disables the check (tests). `start_dashboard` always sets it."""
    app = FastAPI(title="BMDLP", docs_url=None, redoc_url=None, openapi_url=None)
    secret = runtime.settings.get("session_secret")
    if not secret:
        secret = secrets.token_hex(32)
        runtime.settings.update("session_secret", secret)
    signer = URLSafeTimedSerializer(secret, salt="bmdlp-session")
    attempts: dict[str, list[float]] = {}
    # Server-side session ids: logout revokes the cookie even though its
    # signature and max-age are still valid. Kept (hashed) in the encrypted
    # settings so a restart, e.g. after a source change, keeps admins signed in.
    now = time.time()
    stored = runtime.settings.get("dashboard_sessions") or {}
    active: dict[str, float] = {
        k: float(v) for k, v in stored.items() if isinstance(v, (int, float)) and v > now
    } if isinstance(stored, dict) else {}
    lock = threading.Lock()

    def sid_key(sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()

    def persist_sessions() -> None:
        runtime.settings.update("dashboard_sessions", dict(active))

    def session(request: Request) -> dict | None:
        raw = request.cookies.get(COOKIE)
        if not raw:
            return None
        try:
            s = signer.loads(raw, max_age=SESSION_TTL)
        except BadSignature:
            return None
        with lock:
            expires = active.get(sid_key(str(s.get("sid", "")))) if isinstance(s, dict) else None
        return s if expires and expires > time.time() else None

    def require(request: Request) -> dict:
        s = session(request)
        if s is None:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return s

    def check_csrf(s: dict, token: str) -> None:
        if not hmac.compare_digest(s.get("csrf", ""), token or ""):
            raise HTTPException(status_code=403, detail="invalid CSRF token")

    def nav_badges() -> dict:
        """Small counts shown next to rail links so pending work is visible from every page."""
        out = {}
        try:
            out["/cases"] = len(runtime.cases.list("open"))
        except Exception:
            logger.debug("Open-case badge count failed", exc_info=True)
        try:
            hub = getattr(runtime, "behavioral", None)
            if hub is not None and hub.cfg.enabled:
                a = hub.attention()
                out["/behavioral"] = a["high_risk"] + a["tuning"] + a["discovery"] + a["models"]
        except Exception:
            logger.debug("Behavioral badge count failed", exc_info=True)
        return out

    def render(request: Request, name: str, s: dict | None, **ctx):
        resp = TEMPLATES.TemplateResponse(
            request, name, {"session": s, "mode": runtime.mode, "monitor": runtime.monitor_only,
                            "all_actions": ACTIONS, "badges": nav_badges() if s else {}, **ctx}
        )
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'unsafe-inline'"
        return resp

    def held_events() -> list[dict]:
        return runtime.events.recent(runtime.events.capacity or 5000)

    def server_filter():
        """`hide(ip)`: True for the proxy server's own addresses, which are never a user."""
        own = _server_addresses()
        return lambda ip: _is_server(ip, own)

    def profile_key(f: dict) -> dict:
        """Filters with a profile pseudonym (`user_key=user-xxxxxx`) turned into the real key."""
        if "user_key" not in f:
            return f
        return {**f, "user_key": runtime.ueba._resolve(f["user_key"])}

    @app.middleware("http")
    async def _audit(request: Request, call_next):
        if allowed_hosts is not None and not _host_allowed(request.headers.get("host", ""), allowed_hosts):
            return PlainTextResponse("invalid Host header", status_code=400)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        path = request.url.path
        if request.method == "POST" and path != "/login" and not path.startswith("/api/context/"):
            s = session(request) or {}
            outcome = "success" if response.status_code < 400 and s else "failure"
            runtime.siem.audit("logout" if path == "/logout" else "admin_change", user=s.get("user", ""),
                               src=request.client.host if request.client else "", outcome=outcome,
                               resource=path, httpStatus=response.status_code)
        return response

    @app.exception_handler(HTTPException)
    async def _redirects(request: Request, exc: HTTPException):
        if exc.status_code == 303:
            return RedirectResponse(exc.headers["Location"], status_code=303)
        return PlainTextResponse(str(exc.detail), status_code=exc.status_code)

    # ---------------------------------------------------------------- auth

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request):
        return render(request, "login.html", None, error=None)

    @app.post("/login")
    async def login(request: Request, username: str = Form(...), password: str = Form(...)):
        client = request.client.host if request.client else "?"
        now = time.time()
        with lock:
            recent = [t for t in attempts.get(client, []) if now - t < LOGIN_WINDOW]
            attempts[client] = recent
            if len(recent) >= LOGIN_MAX:
                runtime.siem.audit("login", user=username[:100], src=client, outcome="failure", reason="locked_out")
                return render(request, "login.html", None, error="Too many attempts; wait a few minutes.")
            recent.append(now)
        admin = runtime.settings.get("admin") or {}
        # Bytes: compare_digest rejects non-ASCII str with a TypeError (a 500).
        ok = hmac.compare_digest(username.encode("utf-8"), str(admin.get("user", "")).encode("utf-8")) \
            and check_password(password, admin)
        if not ok:
            runtime.siem.audit("login", user=username[:100], src=client, outcome="failure", reason="bad_credentials")
            return render(request, "login.html", None, error="Invalid username or password.")
        runtime.siem.audit("login", user=username, src=client)
        with lock:
            attempts.pop(client, None)
            now = time.time()
            for k in [k for k, exp in active.items() if exp <= now]:
                active.pop(k)
            sid = secrets.token_urlsafe(24)
            active[sid_key(sid)] = now + SESSION_TTL
            persist_sessions()
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(
            COOKIE,
            signer.dumps({"user": username, "csrf": secrets.token_urlsafe(24), "sid": sid}),
            max_age=SESSION_TTL, httponly=True, samesite="strict", secure=secure_cookie,
        )
        return resp

    @app.post("/logout")
    async def logout(request: Request, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        with lock:
            active.pop(sid_key(str(s.get("sid", ""))), None)
            persist_sessions()
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(COOKIE)
        return resp

    # ---------------------------------------------------------------- live

    @app.get("/live.js")
    async def live_js():
        return Response(LIVE_JS.read_bytes(), media_type="text/javascript",
                        headers={"Cache-Control": "no-cache"})

    @app.get("/api/live")
    async def live(request: Request):
        """Fingerprint of everything live pages show; it changes when they need re-rendering."""
        require(request)
        cases = runtime.cases.list(None)
        v = f"{getattr(runtime.events, 'version', 0)}-{len(cases)}-{sum(c['status'] == 'closed' for c in cases)}"
        return JSONResponse({"v": v}, headers={"Cache-Control": "no-store"})

    # --------------------------------------------------------------- pages

    @app.get("/", response_class=HTMLResponse)
    async def overview(request: Request, range: str = "24h"):
        s = require(request)
        ov = analytics.overview(
            held_events(), range, capacity=runtime.events.capacity, rollup=getattr(runtime, "rollup", None),
            hide=server_filter(), cases=runtime.cases.list(None), label_status=runtime.detection.labels_status(),
        )
        return render(
            request, "overview.html", s, ov=ov,
            stats=runtime.stats.snapshot(),
            open_cases=len(runtime.cases.list("open")),
            gemma=runtime.gemma_settings(),
            recent=runtime.events.recent(10),
        )

    @app.get("/events", response_class=HTMLResponse)
    async def events(request: Request):
        s = require(request)
        f = analytics.clean_filters(request.query_params)
        held = held_events()
        matched = analytics.filter_events(held, profile_key(f))
        return render(
            request, "events.html", s, events=matched[:300], f=f, chip_list=analytics.chips(f),
            matched=len(matched), held=len(held), capacity=runtime.events.capacity,
            page=analytics.events_page(matched, f), options=_event_options(held), classes=analytics.CLASSES,
            engines=analytics.ENGINES, severities=analytics.SEVERITIES, ranges=charts.RANGE_LABELS,
            order=charts.ACTION_ORDER, colors=charts.COLORS, query=urllib.parse.urlencode(f),
        )

    @app.get("/events/{event_id}", response_class=HTMLResponse)
    async def event_detail(request: Request, event_id: str):
        s = require(request)
        event = runtime.events.get(event_id)
        if event is None:
            raise HTTPException(404, "event not found")
        key = event.get("user_key") or ""
        profile = runtime.ueba.pseudonym(key) if key and runtime.ueba.risk(key) is not None else ""
        return render(request, "event.html", s, event=event, profile=profile,
                      type_label=dashboard_ueba.type_label)

    @app.get("/cases", response_class=HTMLResponse)
    async def cases(request: Request, status: str | None = "open", msg: str | None = None):
        s = require(request)
        status = status if status in ("open", "closed") else None
        return render(
            request, "cases.html", s, cases=runtime.cases.list(status), status=status,
            cp=analytics.cases_page(runtime.cases.list(None)), labels=LABELS, feedback=runtime.cases.feedback_count(), scopes=SCOPES, msg=msg,
        )

    @app.post("/cases/{case_id}/resolve")
    async def resolve(
        request: Request, case_id: str, label: str = Form(...), note: str = Form(""), csrf: str = Form("")
    ):
        s = require(request)
        check_csrf(s, csrf)
        try:
            runtime.resolve_case(case_id, label, note, s["user"])
        except KeyError as exc:
            raise HTTPException(404, "case not found") from exc
        except ValueError as exc:
            raise HTTPException(400, "unknown label") from exc
        return RedirectResponse("/cases", status_code=303)

    @app.post("/cases/{case_id}/exception")
    async def case_exception(
        request: Request, case_id: str, scope: str = Form("destination"), days: float = Form(30),
        note: str = Form(""), csrf: str = Form(""),
    ):
        s = require(request)
        check_csrf(s, csrf)
        if scope not in SCOPES:
            raise HTTPException(400, "unknown scope")
        try:
            exc = runtime.approve_exception(case_id, scope, max(0.0, min(days, 3650)), s["user"], note)
        except KeyError as err:
            raise HTTPException(404, "case not found") from err
        except ValueError as e:
            return RedirectResponse(f"/cases?msg={_q(str(e))}", status_code=303)
        return RedirectResponse(f"/cases?msg={_q('Exception ' + exc['id'] + ' approved (' + scope + ')')}",
                                status_code=303)

    @app.get("/users", response_class=HTMLResponse)
    async def users(request: Request):
        s = require(request)
        stats = {c["client"]: c for c in runtime.behavior.top(10000)}
        rows = [{**r, **{k: stats.get(r["ip"], {}).get(k) for k in ("requests_24h", "sensitive_24h", "blocked_24h")}}
                for r in runtime.identities.all()]
        known = {r["ip"] for r in rows}
        rows += [{"ip": ip, **runtime.identities.lookup(ip), **{k: c.get(k) for k in
                  ("requests_24h", "sensitive_24h", "blocked_24h")}} for ip, c in stats.items() if ip not in known]
        hide = server_filter()
        rows = [r for r in rows if not hide(r["ip"])]
        held = held_events()
        return render(request, "users.html", s, rows=rows, pac_base=runtime.pac_base,
                      up=analytics.users_page(held, hide), held=len(held))

    # ------------------------------------------------- AI, behaviour, learning

    @app.get("/intelligence", response_class=HTMLResponse)
    async def intelligence(request: Request, msg: str | None = None):
        s = require(request)
        return render(
            request, "intelligence.html", s, msg=msg, intel=runtime.intel(), gemma=runtime.gemma_settings(),
            exceptions=runtime.learning.active_exceptions(), stats=runtime.learning.rule_stats(),
            suggestions=runtime.learning.suggestions,
            clients=[{**c, **runtime.identities.lookup(c["client"])} for c in runtime.behavior.top()],
            examples=len(runtime.learning.examples), feedback=len(runtime.learning.feedback),
            actions_cap=("alert", "warn", "review", "block"), pac_base=runtime.pac_base,
            ai=analytics.ai_page(held_events(), runtime.cases.list(None), list(runtime.learning.feedback)),
            sync=runtime.detection.sync_status(), sync_pending=runtime.detection.sync_items("pending"),
            sync_learned=runtime.detection.sync_items("active"), sync_observing=runtime.detection.sync_items("observing"),
        )

    @app.post("/intelligence")
    async def intelligence_save(request: Request):
        s = require(request)
        form = await request.form()
        check_csrf(s, str(form.get("csrf", "")))

        def num(key, lo, hi):
            try:
                return max(lo, min(int(str(form.get(key, "")).strip()), hi))
            except ValueError as exc:
                raise HTTPException(400, f"{key} must be a number") from exc

        cap = str(form.get("ai_max_action", "block"))
        style = str(form.get("warn_style", "confirm"))
        if cap not in ("alert", "warn", "review", "block") or style not in ("notify", "confirm"):
            raise HTTPException(400, "invalid value")
        runtime.settings.update("intelligence", {
            "org_context": str(form.get("org_context", ""))[:4000],
            "share_rules_with_ai": form.get("share_rules_with_ai") is not None,
            "ai_enforcement": form.get("ai_enforcement") is not None,
            "ai_min_risk": num("ai_min_risk", 0, 100),
            "ai_max_action": cap,
            "behavior_enabled": form.get("behavior_enabled") is not None,
            "behavior_alert_score": num("behavior_alert_score", 1, 100),
            "behavior_block_score": num("behavior_block_score", 0, 100),
            "behavior_burst": num("behavior_burst", 2, 1000),
            "warn_style": style,
            "confirm_valid_minutes": num("confirm_valid_minutes", 1, 1440),
            "keep_excerpts": form.get("keep_excerpts") is not None,
            "ai_examples": num("ai_examples", 0, 30),
        })
        return RedirectResponse("/intelligence?msg=Saved", status_code=303)

    @app.post("/intelligence/exceptions/{exc_id}/revoke")
    async def exception_revoke(request: Request, exc_id: str, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        ok = runtime.learning.revoke_exception(exc_id)
        return RedirectResponse(f"/intelligence?msg={_q('Revoked ' + exc_id if ok else 'Not found')}#exceptions", 303)

    @app.post("/intelligence/review")
    async def intelligence_review(request: Request, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        try:
            items = await runtime.ai_review_rules()
            msg = f"The AI proposed {len(items)} change(s); review them below."
        except ValueError as e:
            msg = f"Rule review not run: {str(e)[:200]}"
        except Exception as e:
            msg = f"Rule review failed: {type(e).__name__}: {str(e)[:200]}"
        return RedirectResponse(f"/intelligence?msg={_q(msg)}#review", status_code=303)

    @app.post("/intelligence/suggestions/{sug_id}")
    async def intelligence_suggestion(request: Request, sug_id: str, csrf: str = Form(""), op: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        if op == "dismiss":
            runtime.learning.pop_suggestion(sug_id)
            return RedirectResponse("/intelligence?msg=Dismissed#review", status_code=303)
        try:
            sug = runtime.apply_suggestion(sug_id)
            msg = f"Applied: {sug['rule']} {sug['change']} = {sug['value']} (active now)"
        except KeyError:
            msg = "Suggestion not found"
        except ValueError as e:
            msg = f"Not applied: {e}"
        return RedirectResponse(f"/intelligence?msg={_q(msg)}#review", status_code=303)

    @app.get("/intelligence/dataset.jsonl")
    async def intelligence_dataset(request: Request):
        require(request)
        return PlainTextResponse(
            runtime.learning.dataset_jsonl(runtime.system_prompt()), media_type="application/x-ndjson",
            headers={"Content-Disposition": "attachment; filename=dlp_finetune.jsonl"},
        )

    @app.get("/intelligence/Modelfile")
    async def intelligence_modelfile(request: Request):
        require(request)
        g = runtime.gemma_settings()
        return PlainTextResponse(
            runtime.learning.modelfile(g.model or g.spec.default_model, runtime.system_prompt()),
            headers={"Content-Disposition": "attachment; filename=Modelfile"},
        )

    @app.get("/feedback.jsonl")
    async def feedback(request: Request):
        require(request)
        return PlainTextResponse(
            runtime.cases.export_jsonl(), media_type="application/x-ndjson",
            headers={"Content-Disposition": "attachment; filename=feedback.jsonl"},
        )

    def settings_view(request: Request, s: dict, msg=None, models=None):
        g = runtime.gemma_settings()
        return render(
            request, "settings.html", s, gemma=g, has_key=bool(g.api_key),
            local=not g.external, modes=MODES, msg=msg, spec=g.spec,
            base_url=g.base_url if (g.base_url or "").strip() != g.spec.base_url else "",
            providers=list(providers.PROVIDERS.values()), models=models,
            pac_base=runtime.pac_base, pac_setup=runtime.pac_setup(), trusted=_proxy_cfg().trusted_networks,
            token_set=bool(_proxy_cfg().auth_token), health=component_health(runtime),
            relay=getattr(runtime, "mail_relay", None), scanner=getattr(runtime, "rest_scanner", None),
            idn=dashboard_ueba.identity_status(runtime),
        )

    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request, msg: str | None = None):
        s = require(request)
        return settings_view(request, s, msg=msg)

    @app.post("/settings/models", response_class=HTMLResponse)
    async def settings_models(request: Request, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        g = runtime.gemma_settings()
        refusal = GemmaAnalyzer(GemmaSettings(**{**vars(g), "enabled": True})).refusal()
        if refusal:
            return settings_view(request, s, msg=f"Can't list models: {refusal}")
        try:
            models = await providers.list_models(g.spec, g.endpoint, g.api_key)
        except Exception as e:
            return settings_view(request, s, msg=f"Can't list models: {type(e).__name__}: {str(e)[:200]}")
        return settings_view(request, s, msg=f"{len(models)} model(s) available at {g.endpoint}", models=models)

    @app.post("/settings")
    async def save_settings(
        request: Request,
        csrf: str = Form(""),
        mode: str = Form(...),
        enabled: str | None = Form(None),
        provider: str = Form(""),
        base_url: str = Form(""),
        model: str = Form(""),
        api_key: str = Form(""),
        clear_key: str | None = Form(None),
        timeout: float = Form(30.0),
        json_mode: str | None = Form(None),
        allow_external: str | None = Form(None),
        acknowledge: str | None = Form(None),
        monitor_only: str | None = Form(None),
    ):
        s = require(request)
        check_csrf(s, csrf)
        if mode not in MODES:
            raise HTTPException(400, "unknown mode")
        base_url = base_url.strip()
        if base_url and not base_url.startswith(("http://", "https://")):
            return RedirectResponse("/settings?msg=Endpoint+must+be+http(s)", status_code=303)
        current = runtime.settings.get("gemma") or {}
        old = runtime.gemma_settings()
        provider = provider.strip().lower() or old.provider
        if provider not in providers.PROVIDERS:
            raise HTTPException(400, "unknown provider")
        if base_url in (old.spec.base_url, providers.get(provider).base_url):
            base_url = ""  # blank = the provider's default endpoint
        if provider == "custom" and not base_url:
            return RedirectResponse("/settings?msg=A+custom+provider+needs+a+base+URL", status_code=303)
        new = {
            "enabled": enabled is not None,
            "provider": provider,
            "base_url": base_url,
            "model": model.strip() if provider != old.provider or model.strip() else old.model,
            "timeout": max(1.0, min(timeout, 300.0)),
            "json_mode": json_mode is not None,
            "allow_external_ai_runtime": allow_external is not None and acknowledge is not None,
        }
        if allow_external is not None and acknowledge is None:
            return RedirectResponse(
                "/settings?msg=Tick+the+acknowledgement+to+allow+an+external+model+runtime",
                status_code=303,
            )
        if clear_key:
            new["api_key"] = None
        elif api_key:
            new["api_key"] = api_key
        elif "api_key" in current:
            new["api_key"] = current["api_key"]
        runtime.settings.update("gemma", new)
        runtime.settings.update("mode", mode)
        runtime.settings.update("monitor_only", monitor_only is not None)
        saved = runtime.gemma_settings()
        msg = "Saved"
        if saved.enabled and saved.external and not saved.allow_external_ai_runtime:
            msg += ". " + EXTERNAL_REFUSED
        return RedirectResponse("/settings?msg=" + _q(msg), status_code=303)

    # -------------------------------------------------------------- alerts

    @app.get("/alerts", response_class=HTMLResponse)
    async def alerts_page(request: Request, msg: str | None = None):
        s = require(request)
        cfg = runtime.alerts.config()
        has_secret = {ch: {f: bool(cfg[ch].get(f)) for f in SECRET_FIELDS.get(ch, ())} for ch in CHANNELS}
        for ch, fields in SECRET_FIELDS.items():
            for f in fields:
                cfg[ch][f] = ""
        return render(
            request, "alerts.html", s, msg=msg, cfg=cfg, has_secret=has_secret,
            alert_actions=ALERT_ACTIONS, history=list(runtime.alerts.history),
            dropped=runtime.alerts.dropped, ap=analytics.alerts_page(list(runtime.alerts.history), runtime.events.get),
        )

    @app.post("/alerts/{channel}")
    async def alerts_save(request: Request, channel: str):
        s = require(request)
        form = await request.form()
        check_csrf(s, str(form.get("csrf", "")))
        if channel not in CHANNELS:
            raise HTTPException(404, "unknown channel")
        values: dict = {"enabled": form.get("enabled") is not None,
                        "actions": [a for a in form.getlist("actions") if a in ALERT_ACTIONS]}
        for key, default in DEFAULTS[channel].items():
            if key in ("enabled", "actions") or key not in form:
                continue
            raw = str(form.get(key, "")).strip()
            if isinstance(default, int):
                try:
                    values[key] = max(1, min(int(raw or default), 65535))
                except ValueError:
                    return RedirectResponse(f"/alerts?msg={_q(key + ' must be a number')}#{channel}", 303)
            else:
                values[key] = raw
        for secret in SECRET_FIELDS.get(channel, ()):
            if form.get(f"clear_{secret}") is not None:
                values[secret] = None
        runtime.alerts.save(channel, values)
        return RedirectResponse(f"/alerts?msg={_q(channel + ' saved')}#{channel}", status_code=303)

    @app.post("/alerts/{channel}/test")
    async def alerts_test(request: Request, channel: str, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        if channel not in CHANNELS:
            raise HTTPException(404, "unknown channel")
        ok, detail = await asyncio.to_thread(runtime.alerts.send_test, channel)
        msg = f"Test {channel}: " + ("sent" if ok else f"failed: {detail}")
        return RedirectResponse(f"/alerts?msg={_q(msg)}#{channel}", status_code=303)

    # ---------------------------------------------------------------- SIEM

    @app.get("/siem", response_class=HTMLResponse)
    async def siem_page(request: Request, msg: str | None = None, edit: str = "", new: str = ""):
        s = require(request)
        dests = [{**siem_mod.public(d), "status": runtime.siem.status(d["id"])} for d in runtime.siem.destinations()]
        form_dest = None
        if edit:
            form_dest = runtime.siem.destination(edit)
        elif new in siem_mod.PLATFORMS:
            form_dest = siem_mod.normalize({"platform": new})
        preview = runtime.siem.preview(dest=form_dest) if form_dest else ""
        return render(
            request, "siem.html", s, msg=msg, dests=dests, status=runtime.siem.status(),
            history=list(runtime.siem.history), names={d["id"]: d["name"] for d in dests},
            platforms=siem_mod.PLATFORMS, form=siem_mod.public(form_dest) if form_dest else None,
            platform=siem_mod.PLATFORMS[form_dest["platform"]] if form_dest else None, preview=preview,
            levels=siem_mod.LEVELS, decision_actions=siem_mod.DECISION_ACTIONS,
            sentinel_schema=siem_mod.sentinel_table_schema(), hostname=siem_mod.HOSTNAME,
            sp=analytics.siem_page(held_events(), list(runtime.siem.history), hide=server_filter()),
        )

    @app.post("/siem/destination")
    async def siem_save(request: Request):
        s = require(request)
        form = await request.form()
        check_csrf(s, str(form.get("csrf", "")))
        dest_id = str(form.get("id", "")).strip()
        platform = siem_mod.PLATFORMS.get(str(form.get("platform", "")))
        back = f"/siem?edit={_q(dest_id)}" if dest_id else f"/siem?new={_q(platform.key if platform else '')}"
        if platform is None:
            return RedirectResponse(f"/siem?msg={_q('Pick a SIEM platform')}", 303)
        values: dict = {
            "platform": platform.key,
            "name": str(form.get("name", "")).strip(),
            "enabled": form.get("enabled") is not None,
            "decision_actions": [a for a in form.getlist("decision_actions")],
            "include_clean": form.get("include_clean") is not None,
            "audit": form.get("audit") is not None,
            "system": form.get("system") is not None,
            "system_level": str(form.get("system_level", "WARNING")),
        }
        for f in platform.fields:
            raw = form.get(f.key)
            if f.kind == "checkbox":
                values[f.key] = raw is not None
            elif f.kind == "number":
                try:
                    values[f.key] = int(str(raw or 514))
                except ValueError:
                    return RedirectResponse(f"{back}&msg={_q(f.label + ' must be a number')}", 303)
            elif f.kind == "secret" and form.get(f"clear_{f.key}") is not None:
                values[f.key] = None
            elif raw is not None:
                values[f.key] = str(raw).strip()
        if values.get("ca_file") and not os.path.isfile(values["ca_file"]):
            return RedirectResponse(f"{back}&msg={_q('That CA file isn’t on the proxy server')}", 303)
        try:
            runtime.siem.save_destination(values, dest_id or None)
        except ValueError as e:
            return RedirectResponse(f"{back}&msg={_q(str(e))}", 303)
        return RedirectResponse(f"/siem?msg={_q('Saved ' + (values['name'] or platform.label))}", 303)

    @app.post("/siem/destination/delete")
    async def siem_delete(request: Request, csrf: str = Form(""), id: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        try:
            runtime.siem.delete_destination(id)
        except ValueError as e:
            return RedirectResponse(f"/siem?msg={_q(str(e))}", 303)
        return RedirectResponse(f"/siem?msg={_q('Destination removed')}", 303)

    @app.post("/siem/test")
    async def siem_test(request: Request, csrf: str = Form(""), id: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        ok, detail = await asyncio.to_thread(runtime.siem.send_test, id)
        return RedirectResponse(f"/siem?msg={_q(('Test event ' + detail) if ok else 'Test failed: ' + detail)}", 303)

    @app.post("/settings/test")
    async def test_gemma(request: Request, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        settings: GemmaSettings = runtime.gemma_settings()
        analyzer = GemmaAnalyzer(settings, runtime._gemma_transport)
        try:
            ok, detail = await analyzer.test_connection()
        finally:
            await analyzer.aclose()
        if detail == "gemma_external_runtime_not_allowed":
            detail = EXTERNAL_REFUSED
        msg = ("Connection OK: " if ok else "Connection failed: ") + detail
        return RedirectResponse("/settings?msg=" + _q(msg), status_code=303)

    # ---------------------------------------------- DLP pattern configuration

    def terms_file() -> str | None:
        cfg = getattr(runtime.detector.legacy, "config", None)
        provider = getattr(getattr(cfg, "secrets_provider", None), "type", "file")
        return getattr(cfg, "static_terms_file", None) if provider == "file" else None

    def read_terms() -> list[str]:
        path = terms_file()
        if not path or not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return [t.strip() for t in f if t.strip() and not t.startswith("#")]

    def back(msg: str, anchor: str = "") -> RedirectResponse:
        return RedirectResponse(f"/rules?msg={_q(msg)}{anchor}", status_code=303)

    def rules_page(request: Request, s: dict, msg=None, edit=None, test=None, test_text=""):
        rules = runtime.active_rules
        disabled = runtime.disabled_builtins()
        builtins = []
        for p in BUILTIN_PATTERNS:
            if p.name not in [b["name"] for b in builtins]:
                builtins.append({
                    "name": p.name, "category": p.category.value, "severity": p.severity.name,
                    "pattern": p.regex.pattern, "validator": getattr(p.validator, "__name__", ""),
                    "enabled": p.name not in disabled,
                })
        for etype, (cat, sev) in PRESIDIO_MAP.items():
            if etype not in [b["name"] for b in builtins]:
                builtins.append({
                    "name": etype, "category": cat.value, "severity": sev.name,
                    "pattern": "(Presidio recognizer / NER)", "validator": "",
                    "enabled": etype not in disabled,
                })
        return render(
            request, "rules.html", s, msg=msg, rules=rules, builtins=builtins,
            edit_idx=edit, edit_rule=rules[edit] if edit is not None and 0 <= edit < len(rules) else None,
            categories=[c.value for c in Category], severities=[v.name for v in Severity],
            validators=list(VALIDATORS), actions=runtime.policy.category_actions,
            pattern_actions=runtime.policy.pattern_actions,
            min_severity=runtime.policy.min_severity.name, terms="\n".join(read_terms()),
            terms_path=terms_file(), test=test, test_text=test_text,
            overridden=runtime.settings.get("custom_rules") is not None,
            pp=analytics.patterns_page(held_events(), runtime.learning.rule_stats()),
            edm=runtime.detection.edm_datasets(), fingerprints=runtime.detection.fingerprint_documents(),
            label_rules=runtime.detection.label_rules(), label_policy=runtime.detection.label_policy(),
            label_status=runtime.detection.labels_status(), labels_on=runtime.cfg.labels.enabled,
        )

    @app.get("/rules", response_class=HTMLResponse)
    async def rules_get(request: Request, msg: str | None = None, edit: int | None = None):
        s = require(request)
        return rules_page(request, s, msg=msg, edit=edit)

    @app.post("/rules/save")
    async def rules_save(
        request: Request, csrf: str = Form(""), idx: str = Form(""), name: str = Form(...),
        pattern: str = Form(...), category: str = Form("CUSTOM"), severity: str = Form("HIGH"),
        validator: str = Form(""), group: int = Form(0), ignore_case: str | None = Form(None),
        confidence: float = Form(0.9), action: str = Form(""),
    ):
        s = require(request)
        check_csrf(s, csrf)
        rule = {
            "name": name, "pattern": pattern, "category": category, "severity": severity,
            "group": group, "ignore_case": ignore_case is not None,
            "confidence": max(0.0, min(confidence, 1.0)),
        }
        if validator:
            rule["validator"] = validator
        rules = list(runtime.active_rules)
        if idx.isdigit() and int(idx) < len(rules):
            rules[int(idx)] = rule
        else:
            rules.append(rule)
        try:
            runtime.save_rules(rules=rules)
        except ValueError as e:
            return rules_page(request, s, msg=f"Not saved: {e}", edit=int(idx) if idx.isdigit() else None)
        saved = runtime.active_rules[int(idx)] if idx.isdigit() and int(idx) < len(rules) else runtime.active_rules[-1]
        overrides = dict(runtime.policy.pattern_actions)
        if action:
            overrides[saved["name"]] = action
        else:
            overrides.pop(saved["name"], None)
        try:
            runtime.save_rules(pattern_actions=overrides)
        except ValueError as e:
            return back(f"Pattern saved, action not saved: {e}", "#custom")
        return back(f"Saved pattern {saved['name']}; active now.", "#custom")

    @app.post("/rules/delete")
    async def rules_delete(request: Request, csrf: str = Form(""), idx: int = Form(...)):
        s = require(request)
        check_csrf(s, csrf)
        rules = list(runtime.active_rules)
        if not 0 <= idx < len(rules):
            raise HTTPException(404, "rule not found")
        removed = rules.pop(idx)
        runtime.save_rules(rules=rules)
        return back(f"Deleted pattern {removed['name']}.", "#custom")

    @app.post("/rules/builtins")
    async def rules_builtins(request: Request):
        s = require(request)
        form = await request.form()
        check_csrf(s, str(form.get("csrf", "")))
        enabled = set(form.getlist("enabled"))
        runtime.save_rules(disabled=set(runtime.builtin_names()) - enabled)
        return back("Built-in detectors updated.", "#builtin")

    @app.post("/rules/actions")
    async def rules_actions(request: Request):
        s = require(request)
        form = await request.form()
        check_csrf(s, str(form.get("csrf", "")))
        actions = {c.value: str(form.get(f"action_{c.value}", "block")) for c in Category}
        try:
            runtime.save_rules(actions=actions)
        except ValueError as e:
            return back(f"Not saved: {e}", "#actions")
        return back("Category actions saved.", "#actions")

    @app.post("/rules/pattern-actions")
    async def rules_pattern_actions(request: Request, csrf: str = Form(""), data: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        overrides = {}
        for line in data.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, sep, act = line.partition("=")
            if not sep:
                return back(f"Not saved: expected NAME=action, got {line!r}", "#pattern-actions")
            overrides[name.strip().upper()] = act.strip().lower()
        try:
            runtime.save_rules(pattern_actions=overrides)
        except ValueError as e:
            return back(f"Not saved: {e}", "#pattern-actions")
        return back(f"Per-pattern actions saved ({len(overrides)}).", "#pattern-actions")

    @app.post("/rules/import")
    async def rules_import(
        request: Request, csrf: str = Form(""), data: str = Form(...), replace_all: str | None = Form(None)
    ):
        s = require(request)
        check_csrf(s, csrf)
        try:
            imported = import_patterns(data)
            cat_actions, pat_actions = import_actions(data)
            cat_actions = {**runtime.policy.category_actions, **cat_actions}
            if not replace_all:
                pat_actions = {**runtime.policy.pattern_actions, **pat_actions}
            runtime.save_rules(
                rules=imported if replace_all else runtime.active_rules + imported,
                actions=cat_actions, pattern_actions=pat_actions,
            )
        except ValueError as e:
            return back(f"Import failed: {e}", "#import")
        return back(f"Imported {len(imported)} pattern(s).", "#custom")

    @app.get("/rules/export.json")
    async def rules_export(request: Request):
        require(request)
        body = json.dumps({
            "patterns": runtime.active_rules,
            "category_actions": runtime.policy.category_actions,
            "pattern_actions": runtime.policy.pattern_actions,
            "disabled_builtins": sorted(runtime.disabled_builtins()),
        }, indent=2, ensure_ascii=False)
        return PlainTextResponse(
            body, media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=dlp_patterns.json"},
        )

    @app.post("/rules/terms")
    async def rules_terms(request: Request, csrf: str = Form(""), terms: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        path = terms_file()
        if not path:
            return back("No terms file is configured.", "#terms")
        from src.cli import write_terms_atomically

        items = list(dict.fromkeys(t.strip() for t in terms.splitlines() if t.strip()))
        write_terms_atomically(path, items)
        legacy = runtime.detector.legacy
        if legacy is not None and hasattr(legacy, "reload_config"):
            try:
                legacy.reload_config(force=True)
            except Exception as e:
                return back(f"Terms saved but not loaded: {e}", "#terms")
        return back(f"Saved {len(items)} term(s); active now.", "#terms")

    @app.post("/rules/test", response_class=HTMLResponse)
    async def rules_test(request: Request, csrf: str = Form(""), text: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        result = await runtime.preview(text[:20000])
        return rules_page(request, s, test=result, test_text=text[:20000])

    @app.post("/rules/reset")
    async def rules_reset(request: Request, csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        runtime.reset_rules()
        return back("Reverted to the rules in config.yaml.")

    # ------------------------------------- detection admin (EDM, fingerprints, sync, mail, at-rest)

    async def admin_form(request: Request) -> tuple[dict, object]:
        s = require(request)
        form = await request.form()
        check_csrf(s, str(form.get("csrf", "")))
        return s, form

    async def upload_bytes(form, field: str = "file") -> tuple[bytes, str]:
        f = form.get(field)
        if f is None or isinstance(f, str):
            return b"", ""
        try:
            return await f.read(), getattr(f, "filename", "") or ""
        finally:
            await f.close()  # the upload is spooled to a temp file; don't leave it to the GC

    @app.post("/rules/edm/upload")
    async def edm_upload(request: Request):
        _, form = await admin_form(request)
        data, filename = await upload_bytes(form)
        name = str(form.get("name", "")).strip() or Path(filename).stem
        if not data or not name:
            return back("Choose a CSV file and give the dataset a name.", "#edm")
        try:
            ds = await asyncio.to_thread(runtime.detection.edm_load, data, name, None,
                                         str(form.get("category", "PII")), str(form.get("severity", "HIGH")))
        except (ValueError, KeyError) as e:
            return back(f"Couldn't load {name}: {e}", "#edm")
        return back(f"Loaded {ds.get('records', 0)} records into {name}.", "#edm")

    @app.post("/rules/edm/remove")
    async def edm_remove(request: Request):
        _, form = await admin_form(request)
        name = str(form.get("name", ""))
        removed = runtime.detection.edm_remove(name)
        return back(f"Removed {name}." if removed else f"No dataset called {name}.", "#edm")

    @app.post("/rules/fingerprint/register")
    async def fingerprint_register(request: Request):
        _, form = await admin_form(request)
        data, filename = await upload_bytes(form)
        name = str(form.get("name", "")).strip() or Path(filename).stem
        if not data or not name:
            return back("Choose a document and give it a name.", "#fingerprints")
        try:
            await asyncio.to_thread(runtime.detection.fingerprint_register, name, data, filename,
                                    str(form.get("category", "INTELLECTUAL_PROPERTY")),
                                    str(form.get("severity", "HIGH")))
        except (ValueError, KeyError) as e:
            return back(f"Couldn't register {name}: {e}", "#fingerprints")
        return back(f"Registered {name}. Copies and large excerpts of it are now detected.", "#fingerprints")

    @app.post("/rules/fingerprint/remove")
    async def fingerprint_remove(request: Request):
        _, form = await admin_form(request)
        name = str(form.get("name", ""))
        removed = runtime.detection.fingerprint_remove(name)
        return back(f"Removed {name}." if removed else f"No document called {name}.", "#fingerprints")

    @app.post("/intelligence/sync/{item_id}/{verdict}")
    async def sync_verdict(request: Request, item_id: str, verdict: str):
        s, form = await admin_form(request)
        actions = {"approve": runtime.detection.sync_approve, "reject": runtime.detection.sync_reject}
        if verdict not in actions:
            raise HTTPException(404, "unknown action")
        try:
            actions[verdict](item_id, s["user"], str(form.get("note", ""))[:300])
        except (KeyError, ValueError) as e:
            return RedirectResponse(f"/intelligence?msg={_q('Not changed: ' + str(e))}#sync", 303)
        done = "approved: the DLP engine now detects it" if verdict == "approve" else "rejected"
        return RedirectResponse(f"/intelligence?msg={_q('Learned item ' + item_id + ' ' + done)}#sync", 303)

    @app.post("/settings/mail/{hold_id}/{verdict}")
    async def mail_verdict(request: Request, hold_id: str, verdict: str):
        await admin_form(request)
        relay = getattr(runtime, "mail_relay", None)
        if relay is None or verdict not in ("release", "discard"):
            raise HTTPException(404, "no mail relay")
        try:
            await asyncio.to_thread(getattr(relay, verdict), hold_id)
        except KeyError:
            return RedirectResponse(f"/settings?msg={_q('That message is no longer held.')}#mail", 303)
        msg = "Message released for delivery." if verdict == "release" else "Message discarded."
        return RedirectResponse(f"/settings?msg={_q(msg)}#mail", 303)

    @app.post("/settings/at-rest/run")
    async def at_rest_run(request: Request):
        await admin_form(request)
        scanner = getattr(runtime, "rest_scanner", None)
        if scanner is None:
            return RedirectResponse(f"/settings?msg={_q('The at-rest scanner is not enabled.')}#at-rest", 303)
        result = await asyncio.to_thread(scanner.run_once)
        msg = (f"Scan finished: {result.get('files_scanned', 0)} files checked, "
               f"{result.get('sensitive', 0)} sensitive.") if "files_scanned" in result else "A scan is already running."
        return RedirectResponse(f"/settings?msg={_q(msg)}#at-rest", 303)

    # ----------------------------------------------------------------- API

    @app.get("/api/health")
    async def health():
        return {"status": "ok", "mode": runtime.mode}

    @app.get("/api/stats")
    async def api_stats(request: Request):
        require(request)
        return JSONResponse(runtime.stats.snapshot())

    @app.get("/api/events")
    async def api_events(request: Request, limit: int = 100):
        """Same filters as /events (user, ip, destination, app, type, category, engine, action, range...)."""
        require(request)
        f = analytics.clean_filters(request.query_params)
        return JSONResponse(analytics.filter_events(held_events(), profile_key(f))[:max(1, min(limit, 1000))])

    dashboard_ueba.register(app, runtime, require, render, check_csrf, held_events)
    dashboard_behavioral.register(app, runtime, require, render, check_csrf)
    return app


def _event_options(events: list[dict]) -> dict:
    """Values for the /events filter drop-downs, from the events held in memory."""
    apps, types = set(), set()
    for e in events:
        if e.get("app"):
            apps.add(e["app"])
        for f in e.get("findings") or []:
            types.update(f.get("types") or [])
    return {"app": sorted(apps)[:100], "type": sorted(types)[:200]}


def _row(name: str, state: str, detail: str, href: str = "") -> dict:
    return {"name": name, "state": state, "detail": detail, "href": href}


def _ocr_health(cfg) -> dict:
    from src.dual import ocr
    if not cfg.ocr_enabled:
        return _row("OCR engine (RapidOCR)", "off", "Turned off (dual.ocr_enabled). Text in images is not read.")
    if getattr(ocr, "_engine_error", None):
        return _row("OCR engine (RapidOCR)", "bad", f"Failed to load: {ocr._engine_error}")
    if getattr(ocr, "_engine", None) is not None:
        return _row("OCR engine (RapidOCR)", "ok", "Loaded. Text inside images and scanned PDFs is inspected.")
    if importlib.util.find_spec("rapidocr_onnxruntime") is None:
        return _row("OCR engine (RapidOCR)", "bad", "Enabled, but the rapidocr_onnxruntime package is not installed.")
    return _row("OCR engine (RapidOCR)", "ok", "Installed. It loads on the first image it has to read.")


def _mail_health(runtime, cfg) -> dict:
    relay = getattr(runtime, "mail_relay", None)
    if relay is None:
        state = "bad" if cfg.smtp.enabled else "off"
        return _row("SMTP relay", state, "Enabled in config but not running." if cfg.smtp.enabled
                    else "Off (dual.smtp.enabled). Outgoing email is not inspected.", "#mail")
    st = relay.status()
    where = f"{st.get('host')}:{st.get('port')}"
    detail = (f"Listening on {where}" if st.get("listening") else f"Not listening on {where}") + (
        f", next hop {st.get('next_hop')}, {st.get('queued', 0)} queued, {st.get('held', 0)} held for review.")
    return _row("SMTP relay", "ok" if st.get("listening") else "bad", detail, "#mail")


def _rest_health(runtime, cfg) -> dict:
    scanner = getattr(runtime, "rest_scanner", None)
    if scanner is None:
        state = "bad" if cfg.at_rest.enabled else "off"
        return _row("At-rest scanner", state, "Enabled in config but not running." if cfg.at_rest.enabled
                    else "Off (dual.at_rest.enabled). Files on disk and shares are not scanned.", "#at-rest")
    st = scanner.status()
    last = st.get("last_run") or {}
    when = _when(last["finished"]) if last.get("finished") else "never"
    detail = ("Scanning now. " if st.get("running") else "") + (
        f"{len(st.get('targets') or [])} target(s), last run {when}, {st.get('sensitive_files', 0)} sensitive files known.")
    return _row("At-rest scanner", "ok", detail, "#at-rest")


def component_health(runtime) -> list[dict]:
    """Status of every inspection component for the Settings page."""
    cfg = runtime.cfg
    proxy = _proxy_cfg()
    tls = proxy.tls_decrypt
    unsc = cfg.policy.unscannable
    g = cfg.genai
    sync = runtime.detection.sync_status()
    lab = runtime.detection.labels_status()
    gemma = runtime.gemma_settings()
    stats = runtime.stats.snapshot()
    rows = [
        _row("DLP engine (Engine A)", "ok", f"Built-in detectors and patterns, mode {runtime.mode}. "
             f"Extended detectors: {', '.join(runtime.extended_detector_names()) or 'none'}.", "/rules"),
        _row("AI engine (Engine B)", "ok" if gemma.enabled else "off",
             f"{gemma.spec.label}, model {gemma.model or gemma.spec.default_model}" if gemma.enabled
             else "Off. Only the DLP engine inspects traffic.", "#ai"),
        _ocr_health(cfg), _mail_health(runtime, cfg), _rest_health(runtime, cfg),
        _row("TLS decryption", "ok", f"Mode {tls.mode}" + (f", categories {', '.join(tls.decrypt_categories)}"
             if tls.mode == "selective" else "") + (f". Never decrypted: {', '.join(tls.bypass_hosts)}"
             if tls.bypass_hosts else ". No bypass hosts.")),
        _row("Failure mode", "ok" if cfg.failure_mode == "fail_closed" else "warn",
             "Fail closed: an engine error blocks the request." if cfg.failure_mode == "fail_closed"
             else "Fail open: an engine error lets the request through (logged as FAIL_OPEN)."),
        _row("Unscannable files", "ok", f"Encrypted: {unsc.encrypted or 'allow'}, oversized: {unsc.oversized or 'allow'}, "
             f"corrupted: {unsc.corrupted or 'allow'}, unsupported: {unsc.unsupported or 'allow'}. "
             f"File type mismatch: {getattr(cfg.policy, 'on_file_type_mismatch', '') or 'allow'}."),
        _row("GenAI policy", "ok", ("Sensitive prompts are blocked" if g.block_sensitive_prompts
                                    else "Sensitive prompts follow the normal policy")
             + f". Unsanctioned AI apps: {g.unsanctioned_action}. Allowed apps: {', '.join(g.allowed_apps) or 'any'}. "
             f"Blocked apps: {', '.join(g.blocked_apps) or 'none'}.", "/events?app_category=genai"),
        _row("Sensitivity labels", "ok" if cfg.labels.enabled else "off",
             f"{lab.get('rules', 0)} rules, auto-labelling {'on' if lab.get('auto_label') else 'off'}, "
             f"{lab.get('auto', 0)} auto and {lab.get('manual', 0)} manual labels seen." if cfg.labels.enabled
             else "Off (dual.labels.enabled).", "/rules#labels"),
        _row("AI to DLP sync", "warn" if sync.get("pending_approvals") else "ok",
             f"{sync.get('learned_items', 0)} learned items active, {sync.get('pending_approvals', 0)} waiting for "
             f"approval, {sync.get('reconcile_failures', 0)} reconcile failures.", "/intelligence#sync"),
        _row("Event buffer", "ok", f"{len(runtime.events.recent(runtime.events.capacity or 5000))} of "
             f"{runtime.events.capacity} events in memory, uptime {_duration(stats.get('uptime_s', 0))}.", "/events"),
    ]
    return rows


def _q(text: str) -> str:
    import urllib.parse

    return urllib.parse.quote_plus(text[:300])


# Categories used by the original inline-dlp-proxy dlp_patterns.json.
_IMPORT_CATEGORIES = {
    "CREDENTIALS": "CREDENTIAL", "DATABASE": "CREDENTIAL", "FINANCIAL": "FINANCIAL",
    "LEGAL": "CONFIDENTIAL", "LOCATION": "PII", "NETWORK": "PII", "TELECOM": "PII",
    "FILE TRANSFER": "CUSTOM",
}


def import_patterns(data: str) -> list[dict]:
    """Accept {"patterns": [...]} (this app's export or the original
    dlp_patterns.json) or a bare list of {name, pattern, severity, category}."""
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError as e:
        raise ValueError(f"not valid JSON: {e}") from e
    items = parsed.get("patterns") if isinstance(parsed, dict) else parsed
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise ValueError('expected a list of patterns or {"patterns": [...]}')
    out = []
    for item in items:
        rule = {k: v for k, v in item.items() if k in (
            "name", "pattern", "category", "severity", "confidence", "group", "ignore_case", "validator")}
        cat = str(rule.get("category", "CUSTOM")).strip().upper()
        rule["category"] = _IMPORT_CATEGORIES.get(cat, cat)
        rule["severity"] = str(rule.get("severity", "HIGH")).upper()
        out.append(rule)
    return out


def import_actions(data: str) -> tuple[dict[str, str], dict[str, str]]:
    """category_actions and pattern_actions from an imported JSON object."""
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        return {}, {}
    out = []
    for key in ("category_actions", "pattern_actions"):
        value = parsed.get(key) or {}
        if not isinstance(value, dict):
            raise ValueError(f"{key} must be an object")
        out.append({str(k).strip().upper(): str(v).strip().lower() for k, v in value.items()})
    return out[0], out[1]


def start_dashboard(runtime: DualRuntime, host: str, port: int) -> threading.Thread:
    """Serve the dashboard on a daemon thread with its own event loop."""
    import uvicorn

    generated = ensure_admin(runtime)
    if generated:
        print(
            f"[BMDLP] Dashboard admin password (shown once): {generated}\n"
            "  Set BMDLP_ADMIN_PASSWORD before the first start to choose it yourself.",
            file=sys.stderr,
            flush=True,
        )
    app = create_app(runtime, allowed_hosts=default_allowed_hosts(host))
    server = uvicorn.Server(
        uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False, lifespan="off")
    )

    def run():
        asyncio.run(server.serve())

    thread = threading.Thread(target=run, name="bmdlp-dashboard", daemon=True)
    thread.start()
    print(f"[BMDLP] Dashboard: http://{host}:{port}/", file=sys.stderr, flush=True)
    return thread
