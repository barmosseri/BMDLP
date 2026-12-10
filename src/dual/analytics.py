"""Dashboard analytics: event filters, aggregations and a persisted hourly rollup.

Everything here reads the event dicts written by `DualRuntime.record` and
returns plain data or chart Markup for the templates. Fields that are missing
on an event (older events, other channels) are simply not counted; nothing is
estimated or made up.

Drill-down: every chart element links to `/events` with query filters that
`clean_filters` / `filter_events` understand, so a click shows exactly the
events behind the number.

History: the event log is in memory and capped, so `Rollup` keeps hourly
totals (counts by decision, bytes, data classes, GenAI and engine counters;
no users, hosts or content) in `<data dir>/analytics_rollup.json` for
ROLLUP_DAYS. The 7 and 30 day views read it, so they survive restarts.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

from markupsafe import Markup

from src.dual import charts
from src.dual.models import ACTIONS

ROLLUP_DAYS = 35
ROLLUP_FILE = "analytics_rollup.json"
ROLLUP_SAVE_EVERY = 30.0

CLASSES = (
    ("pii", "PII (personal information)"),
    ("pci", "PCI (credit card data)"),
    ("ip", "Intellectual property"),
    ("secrets", "API keys & secrets"),
    ("credentials", "Credentials"),
    ("financial", "Financial information"),
    ("confidential", "Confidential documents"),
    ("other", "Other"),
)
CLASS_LABELS = dict(CLASSES)
CLASS_COLORS = {"pii": "#2f5d8a", "pci": "#c8102e", "ip": "#6b3fa0", "secrets": "#e0670b",
                "credentials": "#8a5a00", "financial": "#2e6b3f", "confidential": "#121212", "other": "#8a8a8a"}
ENGINES = {"dlp": "DLP engine found it", "ai": "AI engine found it", "both": "Both engines agreed",
           "dlp_only": "Only the DLP engine", "ai_only": "Only the AI engine"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
SEVERITY_COLORS = {"CRITICAL": "#c8102e", "HIGH": "#e0670b", "MEDIUM": "#f2cc0c", "LOW": "#2f5d8a", "NONE": "#8a8a8a"}
SENSITIVITY = ("Public", "Internal", "Confidential", "Highly Confidential")
SENSITIVITY_COLORS = {"Public": "#2e6b3f", "Internal": "#2f5d8a", "Confidential": "#e0670b",
                      "Highly Confidential": "#c8102e"}
FILTERS = {
    "user": "User", "user_key": "Profile", "user_id": "User ID", "device": "Device", "department": "Department",
    "ip": "IP address", "destination": "Destination", "app": "App", "app_category": "App type",
    "type": "Data type", "category": "Data class", "severity": "Severity", "engine": "Engine", "action": "Action",
    "activity": "Activity", "channel": "Channel", "label": "Label", "reason": "Reason", "sensitive": "Sensitive",
    "range": "Range", "since": "From", "until": "Until",
}
INCIDENT = ("alert", "warn", "mask", "review", "block")
_PCI = ("CREDIT_CARD", "CARD_NUMBER", "PAN")
_SECRET_HINTS = ("_KEY", "TOKEN", "SECRET", "PRIVATE_KEY", "CONNECTION_STRING", "JWT")
_IP_TYPES = {"PATENT_MARKER", "PROJECT_CODENAME", "DOC_FINGERPRINT", "SOURCE_CODE"}
_CONF_TYPES = {"CONFIDENTIALITY_MARKING", "CONFIDENTIAL_TERM"}


# ------------------------------------------------------------ classification

def bucket_of(finding: dict) -> str:
    """Map one finding to a sensitive-data class (see CLASSES)."""
    types = {str(t).upper() for t in finding.get("types") or []}
    cat = str(finding.get("category") or "").upper()
    if any(p in t for t in types for p in _PCI):
        return "pci"
    if any(h in t for t in types for h in _SECRET_HINTS) and "PASSWORD" not in "".join(types):
        return "secrets"
    if cat == "CREDENTIAL" or any("PASSWORD" in t for t in types):
        return "credentials"
    if cat == "SECRET":
        return "secrets"
    if cat in ("INTELLECTUAL_PROPERTY", "SOURCE_CODE") or types & _IP_TYPES:
        return "ip"
    if cat == "CONFIDENTIAL" or types & _CONF_TYPES:
        return "confidential"
    if cat == "FINANCIAL":
        return "financial"
    if cat in ("PII", "HEALTH"):
        return "pii"
    return "other"


def event_classes(e: dict) -> set[str]:
    return {bucket_of(f) for f in e.get("findings") or []}


def engine_tags(f: dict) -> set[str]:
    """Which engines found a finding: dlp, ai, plus both / dlp_only / ai_only."""
    src = {"ai" if s == "gemma" else str(s) for s in f.get("sources") or []}
    tags = src & {"dlp", "ai"}
    if f.get("status") in ("agreed", "both") or {"dlp", "ai"} <= tags:
        tags |= {"dlp", "ai", "both"}
    elif tags == {"dlp"}:
        tags.add("dlp_only")
    elif "ai" in tags:
        tags.add("ai_only")
    return tags


def max_severity(e: dict) -> str:
    sev = {str(f.get("severity") or "").upper() for f in e.get("findings") or []}
    return next((s for s in SEVERITIES if s in sev), "NONE")


def is_request(e: dict) -> bool:
    return e.get("direction", "request") == "request"


def is_prompt(e: dict) -> bool:
    """A submission to a GenAI app: a prompt, a file upload or a message."""
    if not is_request(e) or e.get("app_category") != "genai":
        return False
    return e.get("activity") in ("prompt", "upload", "send_message") or \
        any(str(r).startswith("GENAI_SENSITIVE_PROMPT") for r in e.get("reasons") or [])


def is_upload(e: dict) -> bool:
    return is_request(e) and (e.get("activity") in ("upload", "share", "send_message") or bool(e.get("files")))


def who(e: dict) -> str:
    """Display name of the person or machine behind an event."""
    ip = (e.get("client") or "").removeprefix("::ffff:")
    return e.get("user") or e.get("host") or ip or "unknown"


# ------------------------------------------------------------------ filters

def _txt(hay, needle: str) -> bool:
    return needle.lower() in str(hay or "").lower()


def _same(hay, needle: str) -> bool:
    return str(hay or "").lower() == needle.lower()


def _m_label(e, v):
    return _same(e.get("label"), v) or any(_same(f.get("sensitivity"), v) for f in e.get("files") or [])


def _m_category(e, v):
    if v in CLASS_LABELS:
        return v in event_classes(e)
    return any(_same(f.get("category"), v) for f in e.get("findings") or [])


def _ident(e: dict, key: str):
    return (e.get("identity") or {}).get(key)


def _m_device(e, v):
    return any(_txt(x, v) for x in (_ident(e, "hostname"), _ident(e, "device_id"), e.get("host")) if x)


MATCHERS = {
    "user": lambda e, v: _txt(e.get("user"), v) or _txt(e.get("host"), v),
    "user_key": lambda e, v: _same(e.get("user_key"), v),
    "user_id": lambda e, v: _same(_ident(e, "user_id"), v),
    "device": _m_device,
    "department": lambda e, v: _same(_ident(e, "department"), v),
    "ip": lambda e, v: (e.get("client") or "").removeprefix("::ffff:").startswith(v.removeprefix("::ffff:")),
    "destination": lambda e, v: _txt(e.get("destination"), v),
    "app": lambda e, v: _same(e.get("app"), v),
    "app_category": lambda e, v: _same(e.get("app_category"), v),
    "type": lambda e, v: any(_same(t, v) for f in e.get("findings") or [] for t in f.get("types") or []),
    "category": _m_category,
    "severity": lambda e, v: max_severity(e) == v.upper(),
    "engine": lambda e, v: any(v in engine_tags(f) for f in e.get("findings") or []),
    "action": lambda e, v: e.get("action") == v,
    "activity": lambda e, v: _same(e.get("activity"), v),
    "channel": lambda e, v: _same(e.get("channel") or "web", v),
    "label": _m_label,
    "reason": lambda e, v: any(_txt(r, v) for r in e.get("reasons") or []),
    "sensitive": lambda e, v: bool(e.get("findings")) == (v == "yes"),
}


def _valid(key: str, v: str):
    """The cleaned filter value, or None to drop it."""
    if key == "action":
        return v if v in ACTIONS else None
    if key == "range":
        return v if v in charts.RANGES else None
    if key == "engine":
        v = "ai" if v == "gemma" else v
        return v if v in ENGINES else None
    if key in ("since", "until"):
        try:
            return str(int(float(v)))
        except ValueError:
            return None
    if key == "sensitive":
        return v if v in ("yes", "no") else None
    return v


def clean_filters(params) -> dict:
    """Known, valid filters from a query string mapping."""
    out = {}
    for key in FILTERS:
        raw = str(params.get(key) or "").strip()[:200]
        value = _valid(key, raw) if raw else None
        if value:
            out[key] = value
    return out


def filter_events(events: list[dict], f: dict, now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    preds = [(MATCHERS[k], v) for k, v in f.items() if k in MATCHERS]
    lo = charts.range_bounds(f["range"], now)[0] if "range" in f else None
    lo = max(lo or 0, float(f["since"])) if "since" in f else lo
    hi = float(f["until"]) if "until" in f else None

    def keep(e):
        ts = e.get("ts") or 0
        if (lo is not None and ts < lo) or (hi is not None and ts >= hi):
            return False
        return all(p(e, v) for p, v in preds)

    return [e for e in events if keep(e)]


def url(path: str = "/events", base: dict | None = None, **changes) -> str:
    """Link with `base` filters plus `changes`; a None change keeps the base value."""
    q = {**(base or {}), **{k: v for k, v in changes.items() if v is not None}}
    q = {k: str(v) for k, v in q.items() if v not in (None, "")}
    return path + ("?" + urllib.parse.urlencode(q) if q else "")


def _chip_value(key: str, v: str) -> str:
    if key in ("since", "until"):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(v)))
    if key == "category":
        return CLASS_LABELS.get(v, v)
    if key == "engine":
        return ENGINES.get(v, v)
    if key == "range":
        return charts.RANGE_LABELS.get(v, v)
    return v


def chips(f: dict, path: str = "/events") -> list[dict]:
    """Active filters as removable chips: each links to the same view without it."""
    return [{"key": k, "label": FILTERS[k], "value": _chip_value(k, v),
             "href": url(path, {x: y for x, y in f.items() if x != k})} for k, v in f.items()]


# ---------------------------------------------------- hourly contributions

def _merge(into: dict, add: dict) -> dict:
    for k, v in add.items():
        if isinstance(v, dict):
            _merge(into.setdefault(k, {}), v)
        else:
            into[k] = into.get(k, 0) + v
    return into


def _engine_counts(findings: list[dict]) -> dict:
    out: Counter = Counter()
    for f in findings:
        out.update(engine_tags(f))
    return dict(out)


def contribution(e: dict) -> dict:
    """What one event adds to its time bucket. Counts and byte totals only."""
    if not is_request(e):
        down = int(e.get("bytes_in") or 0) if e.get("direction") == "response" else 0
        return {"down": down} if down else {}
    a = e.get("action") or "allow"
    findings = e.get("findings") or []
    out_bytes = int(e.get("bytes_out") or 0)
    c: dict = {"a": {a: 1}, "up": out_bytes, "down": int(e.get("bytes_in") or 0)}
    if a == "block":
        c["blocked"] = out_bytes
    if findings:
        c["cls"] = {k: {a: 1} for k in event_classes(e)}
        c["eng"] = _engine_counts(findings)
        if out_bytes:
            c["sens"] = 1
            c["sens_bytes"] = out_bytes
    if e.get("app_category") == "genai":
        c["genai"] = 1
        if is_prompt(e):
            c["gp"] = 1
            c["gb"] = int(a == "block")
            c["gs"] = int(bool(findings))
    return c


def bucketize(events: list[dict], fr: dict) -> list[dict]:
    buckets: list[dict] = [{} for _ in range(fr["n"])]
    for e in events:
        ts = e.get("ts") or 0
        if fr["start"] <= ts < fr["end"]:
            _merge(buckets[int((ts - fr["start"]) // fr["step"])], contribution(e))
    return buckets


class Rollup:
    """Hourly totals on disk so the 7 and 30 day charts survive restarts."""

    def __init__(self, path: str | Path, days: int = ROLLUP_DAYS):
        self.path = Path(path)
        self.days = days
        self._lock = threading.Lock()
        self._hours: dict[int, dict] = {}
        self._saved = 0.0
        self._dirty = False
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            self._hours = {int(k): v for k, v in (raw.get("hours") or {}).items() if isinstance(v, dict)}
        except (OSError, ValueError, AttributeError):
            self._hours = {}

    def add(self, event: dict) -> None:
        c = contribution(event)
        if not c:
            return
        hour = int((event.get("ts") or time.time()) // 3600 * 3600)
        with self._lock:
            _merge(self._hours.setdefault(hour, {}), c)
            self._dirty = True
            due = time.time() - self._saved >= ROLLUP_SAVE_EVERY
        if due:
            self.save()

    def save(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            cutoff = time.time() - self.days * 86400
            self._hours = {h: v for h, v in self._hours.items() if h >= cutoff}
            data = json.dumps({"version": 1, "hours": self._hours}, separators=(",", ":"))
            self._dirty, self._saved = False, time.time()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(data, encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            with self._lock:
                self._dirty = True

    def oldest(self) -> float | None:
        with self._lock:
            return float(min(self._hours)) if self._hours else None

    def buckets(self, fr: dict) -> list[dict]:
        out: list[dict] = [{} for _ in range(fr["n"])]
        with self._lock:
            items = [(h, v) for h, v in self._hours.items() if fr["start"] <= h < fr["end"]]
        for h, v in items:
            _merge(out[int((h - fr["start"]) // fr["step"])], v)
        return out


# -------------------------------------------------------------- aggregates

def _total(buckets: list[dict]) -> dict:
    out: dict = {}
    for b in buckets:
        _merge(out, b)
    return out


def _window_link(fr: dict, base: dict | None = None):
    def link(i, action=None):
        t0 = fr["starts"][i]
        return url("/events", base, since=int(t0), until=int(t0 + fr["step"]), action=action)
    return link


def classification(cls: dict, rng: str) -> dict:
    rows = [(CLASS_LABELS[k], Counter(cls.get(k) or {})) for k, _ in CLASSES if cls.get(k)]
    rows.sort(key=lambda r: -sum(r[1].values()))
    keys = {v: k for k, v in CLASS_LABELS.items()}
    chart = charts.hbars(rows, "Sensitive data classification",
                         Markup('<p class="empty">No sensitive data found in this period.</p>'),
                         link=lambda name, a: url(category=keys[name], range=rng, action=a))
    return {"chart": chart, "rows": [{"key": keys[n], "name": n, "count": sum(c.values())} for n, c in rows]}


def engine_comparison(engine_counts: dict, false_positives: dict, rng: str | None = None) -> dict:
    """DLP vs AI: what each engine found, what both found, what only one found, and analyst-confirmed FPs."""
    e = engine_counts
    rows = [
        {"name": "DLP engine detections", "value": e.get("dlp", 0), "color": "#121212",
         "href": url(engine="dlp", range=rng)},
        {"name": "AI engine detections", "value": e.get("ai", 0), "color": "#6b3fa0",
         "href": url(engine="ai", range=rng)},
        {"name": "Combined (both agreed)", "value": e.get("both", 0), "color": "#2e6b3f",
         "href": url(engine="both", range=rng)},
        {"name": "Unique to DLP", "value": e.get("dlp_only", 0), "color": "#5a5a5a",
         "href": url(engine="dlp_only", range=rng)},
        {"name": "Unique to AI", "value": e.get("ai_only", 0), "color": "#8e5bb5",
         "href": url(engine="ai_only", range=rng)},
        {"name": "False positives (DLP)", "value": false_positives.get("dlp", 0), "color": "#c8102e",
         "href": "/cases?status=closed"},
        {"name": "False positives (AI)", "value": false_positives.get("ai", 0), "color": "#e0670b",
         "href": "/cases?status=closed"},
    ]
    total = e.get("dlp", 0) + e.get("ai_only", 0)
    return {"rows": rows, "chart": charts.bars(rows, "AI vs DLP detection performance",
                                               Markup('<p class="empty">No detections in this period.</p>')),
            "total": total, "both": e.get("both", 0), "unique": e.get("dlp_only", 0) + e.get("ai_only", 0),
            "ai_extra_pct": round(100 * e.get("ai_only", 0) / total) if total else 0}


def false_positives(cases: list[dict]) -> dict:
    """Findings in cases an analyst closed as false positive or benign, per engine."""
    out: Counter = Counter()
    for c in cases:
        if c.get("status") != "closed" or c.get("label") not in ("false_positive", "benign"):
            continue
        tags = set().union(*[engine_tags(f) for f in c.get("findings") or []] or [set()])
        out.update(tags & {"dlp", "ai"})
    return dict(out)


def genai(events: list[dict], tot: dict, rng: str) -> dict:
    """GenAI security: prompts scanned, blocked, sensitive; per app and per data type."""
    apps: dict[str, Counter] = defaultdict(Counter)
    types: Counter = Counter()
    for e in events:
        if not is_request(e) or e.get("app_category") != "genai":
            continue
        name = e.get("app") or e.get("destination") or "unknown"
        apps[name]["requests"] += 1
        if is_prompt(e):
            apps[name]["prompts"] += 1
            apps[name]["blocked"] += e.get("action") == "block"
            apps[name]["sensitive"] += bool(e.get("findings"))
            for f in e.get("findings") or []:
                types.update(f.get("types") or [])
    rows = sorted(({"app": k, **v} for k, v in apps.items()), key=lambda r: (-r["prompts"], -r["requests"]))
    return {
        "requests": tot.get("genai", 0), "prompts": tot.get("gp", 0), "blocked": tot.get("gb", 0),
        "sensitive": tot.get("gs", 0), "apps": rows[:10],
        "usage": charts.bars([{"name": r["app"], "value": r["requests"], "color": "#6b3fa0",
                               "href": url(app=r["app"], range=rng),
                               "title": f"{r['app']}: {r['prompts']} prompts, {r['blocked']} blocked"} for r in rows[:8]],
                             "GenAI usage by app", Markup('<p class="empty">No GenAI traffic in this period.</p>')),
        "types": charts.hbars(types.most_common(8), "Sensitive data in prompts",
                              Markup('<p class="empty">No sensitive data in GenAI prompts in this period.</p>'),
                              link=lambda name, a: url(type=name, app_category="genai", range=rng)),
    }


def exfiltration(buckets: list[dict], fr: dict, tot: dict) -> dict:
    link = _window_link(fr)
    series = [("Upload", "#2f5d8a", [b.get("up", 0) for b in buckets], True),
              ("Download", "#2e6b3f", [b.get("down", 0) for b in buckets], False),
              ("Blocked", "#c8102e", [b.get("blocked", 0) for b in buckets], False)]
    sens = [b.get("sens", 0) for b in buckets]
    return {
        "up": tot.get("up", 0), "down": tot.get("down", 0), "blocked": tot.get("blocked", 0),
        "sensitive": tot.get("sens", 0), "sensitive_bytes": tot.get("sens_bytes", 0),
        "volume": charts.lines(series, fr["starts"], fr["every"], fr["fmt"], "Data transfer volume over time",
                               fmt_val=charts.human_bytes, link=link, note="bytes per interval:"),
        "sensitive_chart": charts.columns(
            sens, fr["starts"], fr["step"], fr["every"], fr["fmt"], "Sensitive data transfers over time",
            color="#c8102e", unit="sensitive transfers",
            link=lambda i: url(since=int(fr["starts"][i]), until=int(fr["starts"][i] + fr["step"]), sensitive="yes")),
    }


def destinations(events: list[dict], rng: str, limit: int = 10) -> dict:
    """Where data goes: per app (or host when the app is unknown) requests, bytes and blocks."""
    rows: dict[str, dict] = {}
    for e in events:
        name = e.get("app") or e.get("destination") or "unknown"
        r = rows.setdefault(name, {"name": name, "is_app": bool(e.get("app")), "requests": 0, "bytes_out": 0,
                                   "bytes_in": 0, "blocked": 0, "sensitive": 0, "actions": Counter(),
                                   "category": e.get("app_category") or ""})
        r["bytes_in"] += int(e.get("bytes_in") or 0)
        if not is_request(e):
            continue
        a = e.get("action") or "allow"
        r["requests"] += 1
        r["bytes_out"] += int(e.get("bytes_out") or 0)
        r["blocked"] += a == "block"
        r["sensitive"] += bool(e.get("findings"))
        r["actions"][a] += 1
    top = sorted((r for r in rows.values() if r["requests"]), key=lambda r: -r["requests"])[:limit]
    for r in top:
        key = {"app": r["name"]} if r["is_app"] else {"destination": r["name"]}
        r["href"] = url(range=rng, **key)
        r["blocked_href"] = url(range=rng, action="block", **key)
    by_name = {r["name"]: r for r in top}
    chart = charts.hbars([(r["name"], r["actions"]) for r in top], "Top destinations",
                         link=lambda name, a: url(range=rng, action=a, **(
                             {"app": name} if by_name[name]["is_app"] else {"destination": name})))
    return {"rows": top, "chart": chart}


def _risk_row(rows: dict, key: str, e: dict, extra: dict) -> None:
    r = rows.setdefault(key, {"key": key, "requests": 0, "incidents": 0, "blocked": 0, "review": 0,
                              "uploads": 0, "genai": 0, "classes": Counter(), "last": 0, **extra})
    a = e.get("action") or "allow"
    sensitive = bool(e.get("findings"))
    r["requests"] += 1
    r["incidents"] += a in INCIDENT
    r["blocked"] += a == "block"
    r["review"] += a == "review"
    r["uploads"] += sensitive and is_upload(e)
    r["genai"] += sensitive and e.get("app_category") == "genai"
    r["classes"].update(event_classes(e))
    r["last"] = max(r["last"], e.get("ts") or 0)


def risk_score(r: dict) -> int:
    """0-100. Blocks and attempts to send sensitive data out weigh most."""
    raw = 10 * r["blocked"] + 6 * r["review"] + 3 * (r["incidents"] - r["blocked"] - r["review"]) \
        + 8 * r["genai"] + 6 * r["uploads"]
    return min(100, raw)


def risky(events: list[dict], hide=None, rng: str | None = None, limit: int = 10) -> dict:
    """Risky users (by name) and endpoints (by IP). `hide(ip)` drops the proxy server itself."""
    users: dict[str, dict] = {}
    endpoints: dict[str, dict] = {}
    for e in events:
        if not is_request(e) or e.get("direction") == "at_rest":
            continue
        ip = (e.get("client") or "").removeprefix("::ffff:")
        if not ip or (hide and hide(ip)):
            continue
        if e.get("user"):
            _risk_row(users, e["user"], e, {"href": url(user=e["user"], range=rng), "host": e.get("host") or ""})
        _risk_row(endpoints, ip, e, {"href": url(ip=ip, range=rng), "host": e.get("host") or "",
                                     "user": e.get("user") or ""})

    def rank(rows):
        out = [{**r, "score": risk_score(r), "classes": [CLASS_LABELS[c] for c, _ in r["classes"].most_common(3)]}
               for r in rows.values()]
        return sorted(out, key=lambda r: (-r["score"], -r["incidents"], -r["requests"]))

    u, ep = rank(users), rank(endpoints)
    return {"users": [r for r in u if r["incidents"]][:limit], "endpoints": [r for r in ep if r["incidents"]][:limit],
            "all_users": u, "all_endpoints": ep,
            "uploads": sum(r["uploads"] for r in ep), "genai": sum(r["genai"] for r in ep)}


def labels(events: list[dict], status: dict | None, rng: str) -> dict:
    """Sensitivity labels on files seen in traffic, and auto vs manual labelling."""
    by_label: Counter = Counter()
    source: Counter = Counter()
    for e in events:
        for f in e.get("files") or []:
            if f.get("sensitivity"):
                by_label[f["sensitivity"]] += 1
                source[f.get("label_source") or "auto"] += 1
        if e.get("label") and not any(f.get("sensitivity") for f in e.get("files") or []):
            by_label[e["label"]] += 1
    names = list(SENSITIVITY) + sorted(k for k in by_label if k not in SENSITIVITY)
    rows = [{"name": n, "value": by_label.get(n, 0), "color": SENSITIVITY_COLORS.get(n, "#5a5a5a"),
             "href": url(label=n, range=rng)} for n in names]
    src_rows = [{"name": "Auto-labelled", "value": source.get("auto", 0), "color": "#2f5d8a"},
                {"name": "Manually labelled", "value": source.get("manual", 0), "color": "#121212"}]
    empty = Markup('<p class="empty">No labelled files seen in this period.</p>')
    return {"chart": charts.bars(rows, "Sensitivity labels", empty), "source": charts.bars(src_rows, "Label source", empty),
            "total": sum(by_label.values()), "status": status or {}}


def describe(e: dict) -> str:
    """One plain sentence for the Detection column."""
    findings = e.get("findings") or []
    reasons = " ".join(str(r) for r in e.get("reasons") or [])
    label = e.get("label") or ""
    if e.get("app_category") == "genai" and findings:
        return "Sensitive information detected in external AI prompt"
    if "GENAI_UNSANCTIONED_APP" in reasons:
        return f"Unsanctioned AI app used ({e.get('app') or e.get('destination')})"
    if is_upload(e) and label in ("Confidential", "Highly Confidential"):
        return f"{label} document upload detected"
    if "UNSCANNABLE_" in reasons:
        return "File that could not be scanned"
    if "FILE_TYPE_MISMATCH" in reasons:
        return "File type does not match its name"
    if "ENGINE_FAILURE" in reasons or "FAIL_OPEN" in reasons:
        return "Inspection engine failure"
    if findings:
        kinds = ", ".join(sorted({CLASS_LABELS[bucket_of(f)] for f in findings}))
        where = "upload" if is_upload(e) else "email" if e.get("channel") == "smtp" else \
            "file at rest" if e.get("direction") == "at_rest" else "traffic"
        return f"{kinds} in {where}"
    if e.get("direction") == "response":
        return "Response checked, nothing sensitive"
    return "Nothing sensitive found"


# ------------------------------------------------------------- the overview

def _kpis(a: dict, rng: str) -> list[dict]:
    total = sum(a.values())
    return [
        {"label": "Requests", "value": total, "href": url(range=rng), "hot": False},
        {"label": "Blocked", "value": a.get("block", 0), "href": url(action="block", range=rng),
         "hot": bool(a.get("block"))},
        {"label": "Alerts", "value": a.get("alert", 0) + a.get("warn", 0), "href": url(action="alert", range=rng),
         "hot": False, "note": f"{a.get('warn', 0)} warned" if a.get("warn") else ""},
        {"label": "Review", "value": a.get("review", 0), "href": url(action="review", range=rng), "hot": False},
        {"label": "Masked", "value": a.get("mask", 0), "href": url(action="mask", range=rng), "hot": False},
    ]


def _latency(in_range: list[dict], fr: dict) -> dict:
    total: list[list[float]] = [[] for _ in range(fr["n"])]
    dlp: list[list[float]] = [[] for _ in range(fr["n"])]
    ai: list[list[float]] = [[] for _ in range(fr["n"])]
    for e in in_range:
        if not is_request(e):
            continue
        i = int(((e.get("ts") or 0) - fr["start"]) // fr["step"])
        for key, into in (("latency_ms", total), ("dlp_latency_ms", dlp), ("gemma_latency_ms", ai)):
            if e.get(key) is not None:
                into[i].append(float(e[key]))
    link = _window_link(fr)

    def pct(series):
        flat = [v for b in series for v in b]
        return {p: round(charts._pct(flat, p), 1) if flat else None for p in (50, 95, 99)}

    engines = charts.lines(
        [("DLP engine p95", "#121212", [charts._pct(v, 95) if v else None for v in dlp], False),
         ("AI engine p95", "#6b3fa0", [charts._pct(v, 95) if v else None for v in ai], False)],
        fr["starts"], fr["every"], fr["fmt"], "Engine processing latency", fmt_val=lambda v: f"{v:.0f}",
        link=link, note="ms per interval:")
    return {"chart": charts.latency(total, fr["starts"], fr["every"], fr["fmt"], link=link),
            "engines": engines, "total": pct(total), "dlp": pct(dlp), "ai": pct(ai)}


def overview(events: list[dict], range_key: str, now: float | None = None, capacity: int = 0,
             rollup: Rollup | None = None, hide=None, cases: list[dict] | None = None,
             label_status: dict | None = None) -> dict:
    """Everything the Overview page shows for one time range."""
    now = time.time() if now is None else now
    fr = charts.frame(range_key, now)
    rng = fr["range"]
    in_range = [e for e in events if fr["start"] <= (e.get("ts") or 0) < fr["end"]]
    oldest = min((e.get("ts") or now for e in events), default=now)
    truncated = bool(capacity and len(events) >= capacity and oldest > fr["start"])
    # The in-memory buffer starts empty after a restart; hourly ranges whose start it
    # does not reach (e.g. earlier today) come from the on-disk rollup instead.
    memory_short = fr["step"] % 3600 == 0 and oldest > fr["start"]
    use_rollup = rollup is not None and (rng in ("7d", "30d") or truncated or memory_short)
    buckets = rollup.buckets(fr) if use_rollup else bucketize(in_range, fr)
    tot = _total(buckets)
    a = tot.get("a") or {}
    link = _window_link(fr)
    fps = false_positives(cases or [])
    return {
        "range": rng, "ranges": charts.RANGE_LABELS, "colors": charts.COLORS, "order": charts.ACTION_ORDER,
        "from_rollup": use_rollup, "truncated": truncated and not use_rollup,
        "memory_partial": use_rollup or truncated, "memory_events": len(events), "capacity": capacity,
        "kpis": _kpis(a, rng), "total": sum(a.values()), "flagged": sum(a.values()) - a.get("allow", 0),
        "timeline": charts.timeline([Counter(b.get("a") or {}) for b in buckets], fr["starts"], fr["step"],
                                    fr["every"], fr["fmt"], link=link),
        "donut": charts.donut(Counter(a), link=lambda act: url(action=act, range=rng)),
        "classification": classification(tot.get("cls") or {}, rng),
        "genai": genai(in_range, tot, rng),
        "exfil": exfiltration(buckets, fr, tot),
        "destinations": destinations(in_range, rng),
        "risky": risky(in_range, hide, rng),
        "latency": _latency(in_range, fr),
        "engines": engine_comparison(tot.get("eng") or {}, fps, rng),
        "labels": labels(in_range, label_status, rng),
    }


# ------------------------------------------------------------ other pages

def _counter_rows(counter: dict[str, Counter], limit: int = 8) -> list[tuple[str, Counter]]:
    return sorted(counter.items(), key=lambda kv: -sum(kv[1].values()))[:limit]


def events_page(filtered: list[dict], f: dict, now: float | None = None) -> dict:
    """Event timeline, distribution and severity for the filtered events."""
    now = time.time() if now is None else now
    fr = charts.frame(f.get("range") or "24h", now)
    base = {k: v for k, v in f.items() if k not in ("since", "until")}
    buckets = bucketize(filtered, fr)
    dist: dict[str, dict[str, Counter]] = {"channel": defaultdict(Counter), "app_category": defaultdict(Counter),
                                           "activity": defaultdict(Counter)}
    sev: Counter = Counter()
    for e in filtered:
        a = e.get("action") or "allow"
        for key, into in dist.items():
            into[str(e.get(key) or ("web" if key == "channel" else "unknown"))][a] += 1
        sev[max_severity(e)] += 1

    def dist_chart(key, title):
        return charts.hbars(_counter_rows(dist[key]), title, link=lambda name, a: url(base=base, **{key: name}, action=a))

    return {
        "range": fr["range"],
        "timeline": charts.timeline([Counter(b.get("a") or {}) for b in buckets], fr["starts"], fr["step"],
                                    fr["every"], fr["fmt"], link=_window_link(fr, base)),
        "channel": dist_chart("channel", "Events by channel"),
        "app_category": dist_chart("app_category", "Events by app type"),
        "activity": dist_chart("activity", "Events by activity"),
        "severity": charts.bars([{"name": s.capitalize(), "value": sev.get(s, 0), "color": SEVERITY_COLORS[s],
                                  "href": url(base=base, severity=s)} for s in SEVERITIES], "Severity distribution"),
    }


def users_page(events: list[dict], hide=None) -> dict:
    """Risk score per user and endpoint, what they do, and which policies they trip."""
    activity: dict[str, Counter] = defaultdict(Counter)
    violations: dict[str, Counter] = defaultdict(Counter)
    for e in events:
        ip = (e.get("client") or "").removeprefix("::ffff:")
        if not is_request(e) or (hide and ip and hide(ip)):
            continue
        a = e.get("action") or "allow"
        activity[e.get("activity") or "other"][a] += 1
        if a != "allow":
            for code in {str(r).split(":", 1)[0] for r in e.get("reasons") or []}:
                violations[code][a] += 1
    risk = risky(events, hide)
    return {
        "risk": risk,
        "activity": charts.hbars(_counter_rows(activity), "User activity",
                                 link=lambda name, a: url(activity=name, action=a)),
        "violations": charts.hbars(_counter_rows(violations, 10), "Policy violations",
                                   Markup('<p class="empty">No policy violations recorded.</p>'),
                                   link=lambda name, a: url(reason=name, action=a)),
    }


_RESOLUTION = ((3600, "Under 1 hour"), (4 * 3600, "1 to 4 hours"), (86400, "4 to 24 hours"),
               (7 * 86400, "1 to 7 days"), (float("inf"), "Over 7 days"))


def _age_bucket(seconds: float) -> str:
    return next(label for limit, label in _RESOLUTION if seconds < limit)


def cases_page(cases: list[dict], now: float | None = None) -> dict:
    """Case status, how long resolution takes, and how old the pending ones are."""
    now = time.time() if now is None else now
    status: Counter = Counter()
    resolution: Counter = Counter()
    pending: Counter = Counter()
    durations = []
    for c in cases:
        if c.get("status") == "closed":
            status[c.get("label") or "closed"] += 1
            took = max(0.0, (c.get("closed") or now) - (c.get("created") or now))
            durations.append(took)
            resolution[_age_bucket(took)] += 1
        else:
            status["open"] += 1
            pending[_age_bucket(now - (c.get("created") or now))] += 1
    colors = {"open": "#f2cc0c", "true_positive": "#c8102e", "false_positive": "#2e6b3f", "false_negative": "#e0670b",
              "benign": "#2f5d8a"}
    rows = [{"name": k.replace("_", " ").capitalize(), "value": v, "color": colors.get(k, "#5a5a5a"),
             "href": "/cases?status=open" if k == "open" else "/cases?status=closed"} for k, v in status.most_common()]
    labels_ = [label for _, label in _RESOLUTION]
    durations.sort()
    return {
        "status": charts.bars(rows, "Case status", Markup('<p class="empty">No cases yet.</p>')),
        "resolution": charts.bars([{"name": n, "value": resolution.get(n, 0), "color": "#2e6b3f",
                                    "href": "/cases?status=closed"} for n in labels_], "Resolution time",
                                  Markup('<p class="empty">No case has been resolved yet.</p>')),
        "pending": charts.bars([{"name": n, "value": pending.get(n, 0), "color": "#f2cc0c",
                                 "href": "/cases?status=open"} for n in labels_], "Pending cases by age",
                               Markup('<p class="empty">No cases are waiting for review.</p>')),
        "open": status.get("open", 0), "closed": sum(status.values()) - status.get("open", 0),
        "median_s": durations[len(durations) // 2] if durations else None,
    }


def patterns_page(events: list[dict], rule_stats: list[dict]) -> dict:
    """How often each detector fires, how accurate analysts found it, and its false positives."""
    freq: dict[str, Counter] = defaultdict(Counter)
    for e in events:
        for f in e.get("findings") or []:
            for t in f.get("types") or []:
                freq[t][e.get("action") or "allow"] += 1
    stats = [s for s in rule_stats if (s.get("tp") or 0) + (s.get("fp") or 0)]
    accuracy = [{"name": s["type"], "value": round(100 * (s.get("precision") or 0)), "href": url(type=s["type"]),
                 "color": "#2e6b3f" if (s.get("precision") or 0) >= 0.8 else "#e0670b",
                 "title": f"{s['type']}: {s.get('tp', 0)} correct, {s.get('fp', 0)} false positives"}
                for s in sorted(stats, key=lambda s: s.get("precision") or 0)[:10]]
    fps = [{"name": s["type"], "value": s.get("fp") or 0, "color": "#c8102e", "href": url(type=s["type"])}
           for s in sorted(rule_stats, key=lambda s: -(s.get("fp") or 0)) if s.get("fp")][:10]
    return {
        "frequency": charts.hbars(_counter_rows(freq, 12), "Detection frequency",
                                  Markup('<p class="empty">No detections in the events held in memory.</p>'),
                                  link=lambda name, a: url(type=name, action=a)),
        "accuracy": charts.bars(accuracy, "Pattern accuracy",
                                Markup('<p class="empty">No analyst verdicts yet. Close review cases as true or '
                                       'false positive to measure accuracy.</p>'), fmt=lambda v: f"{v}%"),
        "false_positives": charts.bars(fps, "False positives",
                                       Markup('<p class="empty">No false positives reported by analysts.</p>')),
    }


def alerts_page(history: list[dict], lookup, now: float | None = None) -> dict:
    """Alert trend (24 h), severity of the alerted events, and which channels sent them."""
    now = time.time() if now is None else now
    fr = charts.frame("24h", now)
    trend = [0] * fr["n"]
    sev: Counter = Counter()
    sources: Counter = Counter()
    failed: Counter = Counter()
    for h in history:
        ts = h.get("ts") or 0
        if fr["start"] <= ts < fr["end"]:
            trend[int((ts - fr["start"]) // fr["step"])] += 1
        event = lookup(h.get("event_id")) if h.get("event_id") else None
        sev[max_severity(event) if event else "NONE"] += 1
        sources[h.get("channel") or "unknown"] += 1
        failed[h.get("channel") or "unknown"] += not h.get("ok")
    return {
        "trend": charts.columns(trend, fr["starts"], fr["step"], fr["every"], fr["fmt"], "Alert trend",
                                color="#c8102e", unit="alerts", link=_window_link(fr, {"action": None})),
        "severity": charts.bars([{"name": s.capitalize(), "value": sev.get(s, 0), "color": SEVERITY_COLORS[s],
                                  "href": url(severity=s)} for s in SEVERITIES], "Severity distribution",
                                Markup('<p class="empty">No alerts sent yet.</p>')),
        "sources": charts.bars([{"name": k, "value": v, "color": "#121212", "href": f"/alerts#{k}",
                                 "title": f"{k}: {v} sent, {failed[k]} failed"} for k, v in sources.most_common()],
                               "Alert sources", Markup('<p class="empty">No alerts sent yet.</p>')),
        "total": len(history), "failed": sum(failed.values()),
    }


def siem_page(events: list[dict], history: list[dict], now: float | None = None, hide=None) -> dict:
    """Threat timeline, correlated activity per person, and how data flows through the channels."""
    now = time.time() if now is None else now
    fr = charts.frame("24h", now)
    threats = [e for e in events if is_request(e) and (e.get("action") or "allow") != "allow"]
    buckets = bucketize(threats, fr)
    corr: dict[str, dict] = {}
    flow: dict[tuple, dict] = {}
    for e in events:
        key = (str(e.get("channel") or "web"), str(e.get("app_category") or "unknown"))
        row = flow.setdefault(key, {"channel": key[0], "app_category": key[1], "actions": Counter(), "bytes": 0})
        row["actions"][e.get("action") or "allow"] += 1
        row["bytes"] += int(e.get("bytes_out") or 0) + int(e.get("bytes_in") or 0)
    for e in threats:
        ip = (e.get("client") or "").removeprefix("::ffff:")
        if hide and ip and hide(ip):
            continue
        name = who(e)
        c = corr.setdefault(name, {"name": name, "ip": ip, "user": e.get("user") or "", "events": 0,
                                   "destinations": set(), "classes": set(), "actions": Counter(), "last": 0})
        c["events"] += 1
        c["destinations"].add(e.get("app") or e.get("destination") or "unknown")
        c["classes"] |= {CLASS_LABELS[k] for k in event_classes(e)}
        c["actions"][e.get("action")] += 1
        c["last"] = max(c["last"], e.get("ts") or 0)
    rows = sorted((c for c in corr.values() if c["events"] > 1),
                  key=lambda c: (-len(c["destinations"]), -c["events"]))[:15]
    for c in rows:
        c["href"] = url(user=c["user"]) if c["user"] else url(ip=c["ip"])
    flows = sorted(flow.values(), key=lambda r: -sum(r["actions"].values()))
    for r in flows:
        r["href"] = url(channel=r["channel"], app_category=r["app_category"] if r["app_category"] != "unknown" else None)
    forwarded: dict[str, Counter] = defaultdict(Counter)
    for h in history:
        forwarded[h.get("dest") or "?"]["ok" if h.get("ok") else "failed"] += 1
    return {
        "timeline": charts.timeline([Counter(b.get("a") or {}) for b in buckets], fr["starts"], fr["step"],
                                    fr["every"], fr["fmt"], link=_window_link(fr)),
        "correlation": rows, "flows": flows, "forwarded": dict(forwarded),
    }


def ai_page(events: list[dict], cases: list[dict], feedback: list[dict], now: float | None = None) -> dict:
    """AI detection performance, model accuracy from analyst verdicts, and learning over time."""
    now = time.time() if now is None else now
    eng: Counter = Counter()
    for e in events:
        if is_request(e):
            eng.update(_engine_counts(e.get("findings") or []))
    verdicts: dict[str, Counter] = {"dlp": Counter(), "ai": Counter()}
    for c in cases:
        if c.get("status") != "closed":
            continue
        tags = set().union(*[engine_tags(f) for f in c.get("findings") or []] or [set()])
        good = c.get("label") in ("true_positive", "false_negative")
        for engine in tags & {"dlp", "ai"}:
            verdicts[engine]["tp" if good else "fp"] += 1
    accuracy = []
    for engine, name in (("dlp", "DLP engine"), ("ai", "AI engine")):
        v = verdicts[engine]
        n = v["tp"] + v["fp"]
        accuracy.append({"engine": name, "tp": v["tp"], "fp": v["fp"],
                         "precision": round(100 * v["tp"] / n) if n else None})
    fr = charts.frame("30d", now)
    trend = [0] * fr["n"]
    for item in feedback:
        ts = item.get("ts") or 0
        if fr["start"] <= ts < fr["end"]:
            trend[int((ts - fr["start"]) // fr["step"])] += 1
    return {
        "engines": engine_comparison(dict(eng), false_positives(cases)),
        "accuracy": accuracy,
        "accuracy_chart": charts.bars(
            [{"name": a["engine"], "value": a["precision"] or 0, "color": "#2e6b3f", "href": "/cases?status=closed",
              "title": f"{a['engine']}: {a['tp']} confirmed, {a['fp']} false positives"} for a in accuracy],
            "Model accuracy", Markup('<p class="empty">No analyst verdicts yet.</p>'), fmt=lambda v: f"{v}%"),
        "trend": charts.columns(trend, fr["starts"], fr["step"], fr["every"], fr["fmt"], "Analyst verdicts per day",
                                color="#6b3fa0", unit="verdicts", link=lambda i: "/cases?status=closed"),
    }
