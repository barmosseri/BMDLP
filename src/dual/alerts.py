"""Alerting: e-mail, Microsoft Teams, generic webhook, syslog/SIEM and the
Windows Event Log.

Each channel has its own on/off switch and its own set of actions that
trigger it (block / review / warn / mask), configured from the dashboard and
stored encrypted with the other settings.

Alerts are sent from one background thread, so a slow SMTP server or
webhook never delays proxied traffic. They carry metadata only (action,
reasons, entity types, destination, client IP, event id), never the
detected values.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import smtplib
import socket
import subprocess  # nosec B404 - only used with fixed argument lists
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from email.message import EmailMessage

import httpx

logger = logging.getLogger("dual_dlp.alerts")

CHANNELS = ("email", "teams", "webhook", "syslog", "eventlog")
ALERT_ACTIONS = ("block", "review", "warn", "mask", "alert")
# Write-only fields: never rendered back to the dashboard.
SECRET_FIELDS = {"email": ("password",), "teams": ("url",), "webhook": ("url", "auth_header")}

DEFAULTS = {
    "email": {"enabled": False, "actions": ["block", "review", "alert"], "host": "", "port": 587,
              "security": "starttls", "username": "", "password": "", "sender": "", "to": ""},  # nosec B105 - not a credential
    "teams": {"enabled": False, "actions": ["block", "review", "alert"], "url": ""},
    "webhook": {"enabled": False, "actions": ["block", "review", "warn", "alert"], "url": "", "auth_header": ""},
    "syslog": {"enabled": False, "actions": list(ALERT_ACTIONS), "host": "", "port": 514,
               "protocol": "udp", "format": "cef"},
    "eventlog": {"enabled": False, "actions": ["block", "review"]},
}
# Per channel, at most this many alerts per minute; the rest are counted as dropped.
RATE_PER_MINUTE = 60

_SYSLOG_SEVERITY = {"block": 3, "review": 4, "warn": 4, "mask": 5, "alert": 4}
_CEF_SEVERITY = {"block": 9, "review": 7, "warn": 5, "mask": 3, "alert": 6}
_COLOR = {"block": "attention", "review": "warning", "warn": "warning", "mask": "accent", "alert": "warning"}


def summarize(event: dict, dashboard_url: str = "") -> dict:
    """What an alert says about an event. Metadata only."""
    types, categories = [], []
    for f in event.get("findings", []):
        types += [t for t in f.get("types", []) if t not in types]
        if f.get("category") and f["category"] not in categories:
            categories.append(f["category"])
    out = {
        "event_id": event.get("id"),
        "time": datetime.fromtimestamp(event.get("ts", time.time()), timezone.utc).isoformat(),
        "action": event.get("action"),
        "enforced": event.get("enforced", True),
        "direction": event.get("direction"),
        "mode": event.get("mode"),
        "client": event.get("client") or "",
        "client_host": event.get("host") or "",
        "client_user": event.get("user") or "",
        "identity_source": _identity_label(event.get("identity_source")),
        "destination": event.get("destination"),
        "entity_types": types,
        "categories": categories,
        "reasons": list(event.get("reasons", []))[:10],
        "case_id": event.get("case_id"),
        "host": socket.gethostname(),
    }
    if dashboard_url and out["event_id"]:
        out["link"] = f"{dashboard_url.rstrip('/')}/events/{out['event_id']}"
    return out


def _identity_label(source) -> str:
    if source == "agent":
        return "agent (self-reported, unverified)"
    return source or ""


def title(a: dict) -> str:
    verb = a["action"].upper() if a.get("enforced", True) else f"MONITOR (would {a['action']})"
    user = a.get("client_user")
    if user and (a.get("identity_source") or "").startswith("agent"):
        user += " (self-reported)"
    who = " / ".join(x for x in (user, a.get("client_host"), a.get("client")) if x)
    who = f" from {who}" if who else ""
    return f"[DLP] {verb}: {a['direction']} to {a['destination']}{who}"


def text(a: dict) -> str:
    lines = [title(a), ""]
    for key in ("time", "action", "enforced", "mode", "client", "client_host", "client_user", "identity_source",
                "destination",
                "case_id", "event_id", "link"):
        if a.get(key) not in (None, ""):
            lines.append(f"{key}: {a[key]}")
    lines.append("entity types: " + (", ".join(a["entity_types"]) or "-"))
    lines.append("categories: " + (", ".join(a["categories"]) or "-"))
    lines.append("reasons: " + "; ".join(a["reasons"]))
    return "\n".join(lines)


# ------------------------------------------------------------------ senders


def send_email(c: dict, a: dict) -> None:
    if not (c.get("host") and c.get("sender") and c.get("to")):
        raise ValueError("SMTP host, sender and recipients are required")
    msg = EmailMessage()
    msg["Subject"] = title(a)
    msg["From"] = c["sender"]
    msg["To"] = ", ".join(t.strip() for t in str(c["to"]).replace(";", ",").split(",") if t.strip())
    msg.set_content(text(a))
    port = int(c.get("port") or 0)
    if c.get("security") == "ssl":
        server = smtplib.SMTP_SSL(c["host"], port or 465, timeout=15)
    else:
        server = smtplib.SMTP(c["host"], port or 587, timeout=15)
    with server:
        if c.get("security") == "starttls":
            server.starttls()
        if c.get("username"):
            server.login(c["username"], c.get("password") or "")
        server.send_message(msg)


def _post(url: str, payload: dict, headers: dict | None = None) -> None:
    if not str(url).startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://")
    # trust_env=False: never route alerts through a system proxy (possibly this one).
    with httpx.Client(timeout=15, trust_env=False) as client:
        r = client.post(url, json=payload, headers=headers or {})
    if r.status_code >= 300:
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")


def send_teams(c: dict, a: dict) -> None:
    """Adaptive card; accepted by Teams "Workflows" webhooks and the older
    Incoming Webhook connector."""
    facts = [{"title": k, "value": str(a[k])} for k in (
        "action", "enforced", "client", "client_host", "client_user", "destination", "mode", "case_id",
        "event_id", "time")
        if a.get(k) not in (None, "")]
    facts.append({"title": "entity types", "value": ", ".join(a["entity_types"]) or "-"})
    facts.append({"title": "reasons", "value": "; ".join(a["reasons"]) or "-"})
    body = [
        {"type": "TextBlock", "text": title(a), "weight": "Bolder", "size": "Medium", "wrap": True,
         "color": _COLOR.get(a["action"], "default")},
        {"type": "FactSet", "facts": facts},
    ]
    card = {"type": "AdaptiveCard", "version": "1.4", "body": body,
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json"}
    if a.get("link"):
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in dashboard", "url": a["link"]}]
    _post(c.get("url", ""), {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]})


def send_webhook(c: dict, a: dict) -> None:
    headers = {}
    auth = (c.get("auth_header") or "").strip()
    if auth:
        name, sep, value = auth.partition(":")
        headers = {name.strip(): value.strip()} if sep else {"Authorization": auth}
    _post(c.get("url", ""), {"source": "dual-intelligence-dlp", "alert": a}, headers)


def _cef_escape(v) -> str:
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")


def syslog_message(c: dict, a: dict) -> bytes:
    pri = 16 * 8 + _SYSLOG_SEVERITY.get(a["action"], 5)  # facility local0
    if c.get("format") == "json":
        msg = json.dumps(a)
    else:
        ext = {
            "act": a["action"], "src": a.get("client") or "", "shost": a.get("client_host") or "",
            "suser": a.get("client_user") or "", "dhost": a.get("destination") or "",
            "cs1Label": "entityTypes", "cs1": ",".join(a["entity_types"]),
            "cs2Label": "reasons", "cs2": ";".join(a["reasons"]),
            "cs3Label": "eventId", "cs3": a.get("event_id") or "",
            "cs4Label": "enforced", "cs4": str(a.get("enforced", True)).lower(),
            "deviceDirection": "1" if a.get("direction") == "request" else "0",
        }
        head = "|".join(["CEF:0", "DualIntelligence", "DLP", "1.0", f"dlp_{a['action']}",
                         f"DLP {a['action']} {a.get('direction')}", str(_CEF_SEVERITY.get(a["action"], 3))])
        msg = head + "|" + " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items() if v != "")
    line = f"<{pri}>1 {a['time']} {a['host']} bmdlp - - - {msg}"
    return line.encode("utf-8")


def send_syslog(c: dict, a: dict) -> None:
    host, port = c.get("host"), int(c.get("port") or 514)
    if not host:
        raise ValueError("syslog host is required")
    data = syslog_message(c, a)
    if c.get("protocol") == "tcp":
        with socket.create_connection((host, port), timeout=10) as s:
            s.sendall(data + b"\n")
    else:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(data[:8000], (host, port))


def send_eventlog(c: dict, a: dict) -> None:
    if sys.platform != "win32":
        raise RuntimeError("the Windows Event Log is only available on Windows")
    level = "ERROR" if a["action"] == "block" else ("WARNING" if a["action"] in ("review", "warn", "alert") else "INFORMATION")
    event_id = {"block": 101, "review": 102, "warn": 103, "mask": 104, "alert": 105}.get(a["action"], 100)
    message = text(a)[:30000]
    try:
        import win32evtlog  # type: ignore
        import win32evtlogutil  # type: ignore

        etype = {"ERROR": win32evtlog.EVENTLOG_ERROR_TYPE, "WARNING": win32evtlog.EVENTLOG_WARNING_TYPE}.get(
            level, win32evtlog.EVENTLOG_INFORMATION_TYPE)
        win32evtlogutil.ReportEvent("DualIntelligenceDLP", event_id, eventType=etype, strings=[message])
        return
    except ImportError:
        pass
    # eventcreate ships with Windows; creating the source needs admin rights once.
    # Absolute path: a bare name would resolve through PATH and the working directory.
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "eventcreate.exe")
    r = subprocess.run(  # nosec B603 - fixed executable, argument list, no shell
        [exe, "/T", level, "/ID", str(event_id), "/L", "APPLICATION",
         "/SO", "DualIntelligenceDLP", "/D", message],
        capture_output=True, text=True, timeout=15,
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or f"eventcreate exit {r.returncode}")


SENDERS = {"email": send_email, "teams": send_teams, "webhook": send_webhook,
           "syslog": send_syslog, "eventlog": send_eventlog}


# --------------------------------------------------------------- dispatcher


class AlertDispatcher:
    def __init__(self, settings, dashboard_url: str = "", senders: dict | None = None):
        self.settings = settings
        self.dashboard_url = dashboard_url
        self.senders = dict(SENDERS, **(senders or {}))
        self._queue: queue.Queue = queue.Queue(maxsize=1000)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._sent: dict[str, deque] = {ch: deque() for ch in CHANNELS}
        self.history: deque[dict] = deque(maxlen=50)
        self.dropped = 0

    def config(self) -> dict:
        stored = self.settings.get("alerts") or {}
        out = {}
        for ch, default in DEFAULTS.items():
            c = dict(default)
            c.update({k: v for k, v in (stored.get(ch) or {}).items() if k in default})
            c["actions"] = [x for x in c.get("actions") or [] if x in ALERT_ACTIONS]
            out[ch] = c
        return out

    def save(self, channel: str, values: dict) -> None:
        if channel not in CHANNELS:
            raise ValueError(f"unknown channel {channel!r}")
        stored = self.settings.get("alerts") or {}
        current = self.config()[channel]
        new = {k: v for k, v in values.items() if k in DEFAULTS[channel]}
        if "actions" in new:
            new["actions"] = [x for x in new["actions"] if x in ALERT_ACTIONS]
        for secret in SECRET_FIELDS.get(channel, ()):
            if secret in new and new[secret] is None:
                new[secret] = ""  # explicitly cleared
            elif not new.get(secret):
                new[secret] = current.get(secret, "")  # blank = keep the stored value
        stored[channel] = {**current, **new}
        self.settings.update("alerts", stored)

    def notify(self, event: dict) -> None:
        """Queue alerts for every enabled channel subscribed to the event's action."""
        action = event.get("action")
        if action not in ALERT_ACTIONS:
            return
        targets = [ch for ch, c in self.config().items() if c["enabled"] and action in c["actions"]]
        if not targets:
            return
        alert = summarize(event, self.dashboard_url)
        for ch in targets:
            try:
                self._queue.put_nowait((ch, alert))
            except queue.Full:
                self.dropped += 1
        self._ensure_worker()

    def send_test(self, channel: str) -> tuple[bool, str]:
        """Synchronous test send, regardless of the channel's on/off switch."""
        event = {"id": "test", "ts": time.time(), "action": "block", "direction": "request",
                 "mode": "test", "client": "127.0.0.1", "destination": "example.com",
                 "reasons": ["TEST_ALERT"], "findings": [{"types": ["TEST"], "category": "CUSTOM"}]}
        return self._send(channel, self.config()[channel], summarize(event, self.dashboard_url))

    def _send(self, channel: str, c: dict, alert: dict) -> tuple[bool, str]:
        try:
            self.senders[channel](c, alert)
            ok, detail = True, "sent"
        except Exception as e:
            ok, detail = False, f"{type(e).__name__}: {e}"[:300]
            logger.warning("alert via %s failed: %s", channel, detail)
        self.history.appendleft({"ts": time.time(), "channel": channel, "event_id": alert.get("event_id"),
                                 "action": alert.get("action"), "ok": ok, "detail": detail})
        return ok, detail

    def _allowed(self, channel: str) -> bool:
        now = time.time()
        sent = self._sent[channel]
        while sent and now - sent[0] > 60:
            sent.popleft()
        if len(sent) >= RATE_PER_MINUTE:
            return False
        sent.append(now)
        return True

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._run, name="bmdlp-alerts", daemon=True)
                self._thread.start()

    def _run(self) -> None:
        while True:
            channel, alert = self._queue.get()
            try:
                if not self._allowed(channel):
                    self.dropped += 1
                    continue
                c = self.config()[channel]
                if c["enabled"]:
                    self._send(channel, c, alert)
            except Exception:
                logger.exception("alert worker error")
            finally:
                self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait for queued alerts (tests, shutdown). True when all were handled."""
        end = time.time() + timeout
        while self._queue.unfinished_tasks and time.time() < end:
            time.sleep(0.02)
        return not self._queue.unfinished_tasks
