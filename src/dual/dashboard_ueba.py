"""User intelligence pages: one behaviour profile per verified identity.

`register(...)` adds the routes to the dashboard app created in
`dashboard.create_app`, reusing its session, CSRF and rendering helpers:

* GET  /users/intel                   all profiles, risk levels, filters, recent anomalies
* GET  /users/intel/{profile}         one user's profile (justified, audited access)
* POST /users/intel/{profile}/accept | suppress | unsuppress | reset | delete | review
* POST /settings/identity/signout     end a portal sign-in session

URLs carry the profile pseudonym (`user-xxxxxx`), never the user name or email,
so access logs and browser history don't hold personal data. Every number
comes from the UEBA engine or from events held in memory; nothing is estimated.
"""

from __future__ import annotations

import time
from collections import Counter

from fastapi import Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from markupsafe import Markup

from src.dual import analytics, charts
from src.dual import ueba as U

DAY = 86400
EVENT_FILTERS = ("user_id", "device", "ip", "destination", "app", "category", "engine", "action")
LIST_FILTERS = ("q", "level", "verified", "learning", "department", "atype", "sort") + EVENT_FILTERS
LIST_LABELS = {"q": "User", "level": "Risk level", "verified": "Verified", "learning": "Learning",
               "department": "Department", "atype": "Anomaly type", "sort": "Sorted by",
               "user_id": "User ID", "device": "Device", "ip": "IP address", "destination": "Destination",
               "app": "Application", "category": "Sensitive data", "engine": "Detection engine",
               "action": "Security action"}
SORTS = {"risk": "Highest risk", "anomalies": "Most anomalies", "last_seen": "Last seen"}
REASONS = {"alert": "Investigating an alert", "incident": "Incident response", "hr_legal": "HR or legal request",
           "routine": "Routine review", "other": "Other reason"}
COMPONENT_LABELS = {"anomalies": "Behaviour anomalies", "sensitive_access": "Sensitive data access",
                    "external_transfer": "External transfers", "genai": "GenAI interactions",
                    "unusual_activity": "Unusual activity", "dlp_violations": "DLP violations"}
COMPONENT_COLORS = {"anomalies": "#c8102e", "sensitive_access": "#e0670b", "external_transfer": "#2f5d8a",
                    "genai": "#6b3fa0", "unusual_activity": "#8a5a00", "dlp_violations": "#121212"}
METRIC_LABELS = {
    "requests": "Requests", "bytes_out": "Data sent", "bytes_in": "Data received", "uploads": "Uploads",
    "downloads": "Downloads", "files": "Files", "emails": "Emails", "emails_external": "External emails",
    "genai_prompts": "GenAI prompts", "genai_sensitive": "GenAI prompts with sensitive data",
    "sensitive": "Events with sensitive data", "external": "Requests to external sites", "blocks": "Blocked",
    "reviews": "Held for review", "alerts": "Alerts", "destinations": "Destinations",
    "external_destinations": "External destinations",
}
ENGINE_CHOICES = {"dlp": "DLP engine", "ai": "AI engine", "both": "Both engines agreed"}


def type_label(t: str) -> str:
    return U.FACTOR_LABELS.get(t, str(t).replace("_", " ").capitalize())


def level_href(level: str) -> str:
    return analytics.url("/users/intel", {"level": level})


def list_filters(params) -> dict:
    """Valid filters of the list page from a query string mapping."""
    out = {k: str(params.get(k) or "").strip()[:200] for k in LIST_FILTERS}
    out = {k: v for k, v in out.items() if v}
    checks = {"level": charts.LEVEL_ORDER, "verified": ("yes", "no"), "learning": ("yes", "no"),
              "sort": tuple(SORTS), "atype": U.ANOMALY_TYPES}
    for k, allowed in checks.items():
        if k in out and out[k] not in allowed:
            out.pop(k)
    ev = analytics.clean_filters({k: out[k] for k in EVENT_FILTERS if k in out})
    for k in EVENT_FILTERS:
        if k in ev:
            out[k] = ev[k]
        else:
            out.pop(k, None)
    return out


def _ueba_filters(f: dict) -> dict:
    uf = {k: f[k] for k in ("level", "department", "q") if k in f}
    for k in ("verified", "learning"):
        if k in f:
            uf[k] = f[k] == "yes"
    return uf


def _chips(f: dict) -> list[dict]:
    shown = {"verified": {"yes": "verified only", "no": "unverified only"},
             "learning": {"yes": "still learning", "no": "baseline ready"},
             "category": analytics.CLASS_LABELS, "engine": ENGINE_CHOICES, "sort": SORTS,
             "atype": U.FACTOR_LABELS}
    return [{"label": LIST_LABELS[k], "value": shown.get(k, {}).get(v, v),
             "href": analytics.url("/users/intel", {x: y for x, y in f.items() if x != k})} for k, v in f.items()]


def list_view(runtime, events: list[dict], f: dict) -> dict:
    """Everything the list page shows, from the UEBA engine and held events."""
    ue = runtime.ueba
    stats = ue.stats()
    rows = ue.users(limit=1000, sort=f.get("sort", "risk"), filters=_ueba_filters(f))
    ef = {k: f[k] for k in EVENT_FILTERS if k in f}
    scanned = None
    if ef:
        counts = Counter(e.get("user_key") for e in analytics.filter_events(events, ef) if e.get("user_key"))
        scanned = {ue.pseudonym(k): n for k, n in counts.items()}
        rows = [r for r in rows if r["pseudonym"] in scanned]
        for r in rows:
            r["matched"] = scanned[r["pseudonym"]]
            r["matched_href"] = analytics.url("/events", ef, user_key=r["pseudonym"])
    levels = stats.get("levels") or {}
    donut = charts.donut(Counter({k: levels.get(k, 0) for k in charts.LEVEL_ORDER}), link=level_href,
                         label="Users by risk level", unit="users", order=charts.LEVEL_ORDER,
                         colors=charts.LEVEL_COLORS)
    week = ue.anomalies(limit=5000, since=time.time() - 7 * DAY)
    by_type = Counter(a["type"] for a in week if a.get("points"))
    type_chart = charts.bars(
        [{"name": type_label(t), "value": n, "color": COMPONENT_COLORS.get(U.COMPONENT_OF.get(t, ""), charts.INK),
          "href": analytics.url("/users/intel", f, atype=t) + "#anomalies"} for t, n in by_type.most_common(10)],
        "Anomalies in the last 7 days by type",
        empty=Markup('<p class="empty">No anomalies with risk points in the last 7 days.</p>'))
    recent = ue.anomalies(limit=1000 if f.get("atype") else 25)
    if f.get("atype"):
        recent = [a for a in recent if a["type"] == f["atype"]][:25]
    held = {e.get("id") for e in events}
    for a in recent:
        a["label"] = type_label(a["type"])
        a["held"] = a.get("event_id") in held
    departments = sorted({r["department"] for r in ue.users(limit=100000) if r.get("department")}, key=str.lower)
    return {"stats": stats, "rows": rows, "scanned": scanned, "events_scanned": len(events) if ef else 0,
            "donut": donut, "type_chart": type_chart, "anomalies": recent, "chips": _chips(f),
            "departments": departments, "options": _options(events)}


def _options(events: list[dict]) -> dict:
    apps = Counter(e.get("app") for e in events if e.get("app"))
    return {"app": [a for a, _ in apps.most_common(60)]}


# ------------------------------------------------------------------ detail

def justification(reason: str, note: str) -> str:
    note = " ".join((note or "").split())[:300]
    if reason in REASONS and reason != "other":
        return REASONS[reason] + (f": {note}" if note else "")
    return note


def _days(now: float, n: int = 30) -> tuple[list[float], list[float]]:
    """Local midnights of the last `n` days (today last) and the midnight after each."""
    t = time.localtime(now)
    marks = [time.mktime((t.tm_year, t.tm_mon, t.tm_mday + i, 0, 0, 0, 0, 0, -1)) for i in range(1 - n, 2)]
    return marks[:-1], marks[1:]


def _daily_charts(p: dict, pid: str, now: float) -> dict:
    starts, ends = _days(now)
    by_date = {d["date"]: d for d in p.get("daily") or []}
    days = [by_date.get(time.strftime("%Y-%m-%d", time.localtime(s)), {}) for s in starts]

    def col(key):
        return [int(d.get(key) or 0) for d in days]

    def link(**extra):
        return lambda i: analytics.url("/events", {"user_key": pid}, since=int(starts[i]), until=int(ends[i]), **extra)

    fmt, every = "%b %d", 5
    return {
        "requests": charts.columns(col("requests"), starts, DAY, every, fmt, "Requests per day", link=link(),
                                   unit="requests"),
        "volume": charts.lines([("Sent", charts.INK, col("bytes_out"), True),
                                ("Received", "#2f5d8a", col("bytes_in"), False)], starts, every, fmt,
                               "Data sent and received per day", fmt_val=charts.human_bytes, link=link()),
        "transfers": charts.lines([("Uploads", charts.COLORS["warn"], col("uploads"), False),
                                   ("Downloads", "#2f5d8a", col("downloads"), False)], starts, every, fmt,
                                  "Uploads and downloads per day", link=link()),
        "sensitive": charts.columns(col("sensitive"), starts, DAY, every, fmt, "Events with sensitive data per day",
                                    color=charts.COLORS["warn"], link=link(sensitive="yes"), unit="events"),
        "blocks": charts.columns(col("blocks"), starts, DAY, every, fmt, "Blocked requests per day",
                                 color=charts.COLORS["block"], link=link(action="block"), unit="blocked"),
        "genai": charts.columns(col("genai_prompts"), starts, DAY, every, fmt, "GenAI prompts per day",
                                color="#6b3fa0", link=link(app_category="genai"), unit="prompts"),
        "days": sum(1 for d in days if d),
    }


def _risk_charts(p: dict, pid: str) -> dict:
    risk = p.get("risk") or {}
    comps = risk.get("components") or {}
    comp_chart = charts.bars(
        [{"name": COMPONENT_LABELS[c], "value": round(float(comps.get(c) or 0), 1), "color": COMPONENT_COLORS[c],
          "href": "#factors"} for c in U.COMPONENTS], "Risk points by component",
        empty=Markup('<p class="empty">No risk points in the scoring window.</p>'), fmt=lambda v: f"{v:g} pts")
    hist = [h for h in p.get("risk_history") or [] if isinstance(h, (list, tuple)) and len(h) == 2]
    if len(hist) > 1:
        starts = [float(h[0]) for h in hist]
        span = starts[-1] - starts[0]
        history = charts.lines(
            [("Risk score", charts.LEVEL_COLORS["critical"], [float(h[1]) for h in hist], True)], starts,
            max(1, len(hist) // 8), "%b %d" if span > 2 * DAY else "%H:%M", "Risk score over time",
            link=lambda i: analytics.url("/events", {"user_key": pid}, since=int(starts[i]),
                                         until=int(starts[i] + 3600)))
    else:
        history = Markup('<p class="empty">The risk history fills in hour by hour as the user is active.</p>')
    gauge = charts.gauge(risk.get("score") or 0, charts.LEVEL_COLORS.get(risk.get("level"), charts.INK),
                         caption=str(risk.get("level") or "low").capitalize() + " risk")
    return {"components": comp_chart, "history": history, "gauge": gauge}


def _share_bars(items: list[dict], label: str, href) -> charts.Markup:
    return charts.bars([{"name": str(x["name"]), "value": float(x.get("share") or 0), "href": href(x["name"])}
                        for x in items[:8]], label, empty=Markup('<p class="empty">Nothing learned yet.</p>'),
                       fmt=lambda v: f"{v * 100:.0f}%")


def _baseline(p: dict, pid: str, threshold: float) -> dict:
    b = p.get("baseline") or {}
    base = {"user_key": pid}
    metrics = []
    for m, v in (b.get("metrics") or {}).items():
        z = v.get("z")
        is_bytes = m.startswith("bytes")
        show = charts.human_bytes if is_bytes else (lambda x: f"{x:g}")
        metrics.append({"name": METRIC_LABELS.get(m, m), "median": show(round(v.get("median") or 0, 1)),
                        "mad": show(round(v.get("mad") or 0, 1)), "today": show(v.get("today") or 0),
                        "z": z, "hot": z is not None and abs(z) >= threshold})
    now = time.localtime()
    names = list(U.DAY_NAMES)
    heat = charts.heatmap(b.get("working_hours") or [], names, "Usual working hours",
                          mark=(now.tm_wday, now.tm_hour),
                          title=lambda r, c, v: f"{names[r]} {c:02d}:00: {v:.0%} of this user's busiest hour")
    return {
        "metrics": metrics, "heat": heat, "text": b.get("working_hours_text") or "not known yet",
        "days": b.get("baseline_days") or 0,
        "apps": _share_bars(b.get("top_apps") or [], "Usual apps", lambda n: analytics.url("/events", base, app=n)),
        "destinations": _share_bars(b.get("top_destinations") or [], "Usual destinations",
                                    lambda n: analytics.url("/events", base, destination=n)),
        "categories": _share_bars(b.get("top_categories") or [], "Usual app types",
                                  lambda n: analytics.url("/events", base, app_category=n)),
        "activities": _share_bars(b.get("top_activities") or [], "Usual activities",
                                  lambda n: analytics.url("/events", base, activity=n)),
        "classes": _share_bars([dict(x, name=analytics.CLASS_LABELS.get(x["name"], x["name"]), key=x["name"])
                                for x in b.get("top_classes") or []], "Usual sensitive data",
                               lambda n: analytics.url("/events", base, category=_class_key(n))),
    }


def _class_key(label: str) -> str:
    return next((k for k, v in analytics.CLASSES if v == label), label)


def _anomaly_types(p: dict, now: float) -> list[dict]:
    sup = {s["type"]: s for s in p.get("suppressions") or [] if s.get("active")}
    out: dict[str, dict] = {}
    for a in p.get("anomalies") or []:
        t = out.setdefault(a["type"], {"type": a["type"], "label": type_label(a["type"]), "count": 0, "scored": 0,
                                       "last": a["ts"], "accepted": 0})
        t["count"] += 1
        t["scored"] += int(bool(a.get("points")))
        t["accepted"] += int(bool(a.get("accepted")))
        t["last"] = max(t["last"], a["ts"])
    for t in out.values():
        t["suppressed"] = sup.get(t["type"])
    return sorted(out.values(), key=lambda t: -t["last"])


def _sessions(runtime, key: str) -> list[dict]:
    try:
        return [s for s in runtime.identity_resolver.active_sessions() if s.get("user_key") == key]
    except Exception:
        return []


def detail_view(runtime, p: dict, held_ids: set[str]) -> dict:
    pid = p["pseudonym"]
    cfg = runtime.cfg.ueba
    now = time.time()
    risk = p.get("risk") or {}
    for fac in risk.get("factors") or []:
        ids = list(dict.fromkeys(fac.get("events") or []))
        fac["held"] = [i for i in ids if i in held_ids][:12]
        fac["gone"] = len(ids) - len([i for i in ids if i in held_ids])
        fac["component_label"] = COMPONENT_LABELS.get(fac.get("component"), fac.get("component"))
    anomalies = (p.get("anomalies") or [])[:100]
    for a in anomalies:
        a["label"] = type_label(a["type"])
        a["held"] = a.get("event_id") in held_ids
    base = {"user_key": pid}
    sens = charts.bars([{"name": c["label"], "value": c["count"], "color": analytics.CLASS_COLORS.get(c["class"]),
                         "href": analytics.url("/events", base, category=c["class"])}
                        for c in p.get("sensitive_classes") or []], "Sensitive data handled",
                       empty=Markup('<p class="empty">No sensitive data seen for this user.</p>'))
    genai = charts.bars([{"name": g["app"], "value": g.get("prompts") or 0, "color": "#6b3fa0",
                          "href": analytics.url("/events", base, app=g["app"])} for g in (p.get("genai") or [])[:10]],
                        "GenAI prompts per app", empty=Markup('<p class="empty">No GenAI use seen.</p>'))
    xfer = charts.bars([{"name": t["destination"], "value": t.get("bytes_out") or 0,
                         "color": charts.COLORS["block"] if t.get("external") else charts.INK,
                         "href": analytics.url("/events", base, destination=t["destination"])}
                        for t in (p.get("transfers") or [])[:10]], "Data sent per destination",
                       empty=Markup('<p class="empty">No data sent yet.</p>'), fmt=charts.human_bytes)
    for r in p.get("recent_events") or []:
        r["held"] = r.get("id") in held_ids
    ident = dict(p.get("identity") or {})
    groups = list(ident.get("groups") or [])
    return {
        "p": p, "pid": pid, "risk": risk, "anomalies": anomalies, "types": _anomaly_types(p, now),
        "daily": _daily_charts(p, pid, now), "rc": _risk_charts(p, pid),
        "bl": _baseline(p, pid, float(cfg.anomaly_threshold)), "sens_chart": sens, "genai_chart": genai,
        "xfer_chart": xfer, "ident": ident, "groups": groups[:12], "more_groups": max(0, len(groups) - 12),
        "sessions": _sessions(runtime, p["key"]), "cfg": cfg, "suppress_types": U.ANOMALY_TYPES,
        "events_href": analytics.url("/events", base), "type_label": type_label,
        "component_labels": COMPONENT_LABELS, "now": now,
    }


def identity_status(runtime) -> dict:
    """The Settings page's Identity and UEBA card: status, sessions, audit trail."""
    res = runtime.identity_resolver
    try:
        sessions = res.active_sessions()[:200]
    except Exception:
        sessions = []
    ue = runtime.ueba
    for row in sessions:
        key = row.get("user_key") or ""
        row["profile"] = ue.pseudonym(key) if key and ue.risk(key) is not None else ""
    return {"stats": res.stats(), "sessions": sessions, "audit": res.audit_log(20), "ueba": ue.stats(),
            "ucfg": runtime.cfg.ueba, "icfg": runtime.cfg.identity}


# ------------------------------------------------------------------ routes

def register(app, runtime, require, render, check_csrf, held_events) -> None:  # noqa: C901
    def client_ip(request: Request) -> str:
        return request.client.host if request.client else ""

    def exists(pid: str) -> bool:
        return runtime.ueba.risk(pid) is not None

    def canon(pid: str) -> str:
        """The pseudonym of a profile given its key or pseudonym."""
        return runtime.ueba.pseudonym(runtime.ueba._resolve(pid))

    def gate(request: Request, s: dict, pid: str, reason: str, note: str, asked: bool):
        return render(request, "user_gate.html", s, missing=False, reasons=REASONS, pid=pid,
                      f={"reason": reason, "note": note}, asked=asked)

    def missing(request: Request, s: dict):
        resp = render(request, "user_gate.html", s, missing=True, reasons=REASONS, pid="", f={})
        resp.status_code = 404
        return resp

    def back(pid: str, msg: str, reason: str = "", note: str = "") -> RedirectResponse:
        q = analytics.url(f"/users/intel/{pid}", {"reason": reason, "note": note}, msg=msg[:300])
        return RedirectResponse(q + "#actions", status_code=303)

    @app.get("/users/intel", response_class=HTMLResponse)
    async def user_intel(request: Request, msg: str | None = None):
        s = require(request)
        f = list_filters(request.query_params)
        view = list_view(runtime, held_events(), f)
        return render(request, "user_intel.html", s, f=f, v=view, msg=msg, cfg=runtime.cfg.ueba,
                      levels=charts.LEVEL_ORDER, level_colors=charts.LEVEL_COLORS, sorts=SORTS,
                      classes=analytics.CLASSES, engines=ENGINE_CHOICES, level_href=level_href,
                      actions=charts.ACTION_ORDER, labels=U.FACTOR_LABELS, atypes=U.ANOMALY_TYPES)

    @app.get("/users/intel/{pid}", response_class=HTMLResponse)
    async def user_profile(request: Request, pid: str, reason: str = "", note: str = "", msg: str | None = None):
        s = require(request)
        if not exists(pid):
            return missing(request, s)
        if canon(pid) != pid:
            return RedirectResponse(analytics.url(f"/users/intel/{canon(pid)}", {"reason": reason, "note": note}),
                                    status_code=303)
        why = justification(reason, note)
        if runtime.cfg.ueba.require_justification and len(why) < 3:
            return gate(request, s, pid, reason, note, bool(reason or note))
        try:
            p = runtime.ueba.open_profile(pid, actor=s["user"], justification=why, src=client_ip(request))
        except ValueError:
            return gate(request, s, pid, reason, note, True)
        if p is None:
            return missing(request, s)
        held_ids = {e.get("id") for e in held_events()}
        return render(request, "user_profile.html", s, msg=msg, why=why, reason=reason, note=note,
                      **detail_view(runtime, p, held_ids))

    def action(pid: str, s: dict, csrf: str) -> str:
        check_csrf(s, csrf)
        if not exists(pid):
            raise HTTPException(404, "user profile not found")
        return pid

    @app.post("/users/intel/{pid}/accept")
    async def ueba_accept(request: Request, pid: str, type: str = Form(...), csrf: str = Form(""),
                          reason: str = Form(""), note: str = Form(""), why: str = Form("")):
        s = require(request)
        action(pid, s, csrf)
        if type not in U.ANOMALY_TYPES:
            return back(pid, "Unknown anomaly type.", reason, note)
        n = runtime.ueba.accept_as_normal(pid, type, s["user"], why)
        return back(pid, f"{type_label(type)}: {n} anomal{'y' if n == 1 else 'ies'} accepted as normal for this user. "
                         "Their risk points were removed and the baseline learned them.", reason, note)

    @app.post("/users/intel/{pid}/suppress")
    async def ueba_suppress(request: Request, pid: str, type: str = Form(...), days: int = Form(7),
                            csrf: str = Form(""), reason: str = Form(""), note: str = Form(""), why: str = Form("")):
        s = require(request)
        action(pid, s, csrf)
        days = max(1, min(int(days), 365))
        try:
            runtime.ueba.suppress(pid, type, days, s["user"], why)
        except ValueError:
            return back(pid, "Unknown anomaly type.", reason, note)
        return back(pid, f"{type_label(type)} is suppressed for this user for {days} days.", reason, note)

    @app.post("/users/intel/{pid}/unsuppress")
    async def ueba_unsuppress(request: Request, pid: str, type: str = Form(...), csrf: str = Form(""),
                              reason: str = Form(""), note: str = Form("")):
        s = require(request)
        action(pid, s, csrf)
        ok = runtime.ueba.unsuppress(pid, type, s["user"])
        return back(pid, f"{type_label(type)} counts toward the risk score again." if ok
                    else "That suppression was not active.", reason, note)

    @app.post("/users/intel/{pid}/reset")
    async def ueba_reset(request: Request, pid: str, why: str = Form(""), confirm: str = Form(""),
                         csrf: str = Form(""), reason: str = Form(""), note: str = Form("")):
        s = require(request)
        action(pid, s, csrf)
        if confirm != "yes" or len(why.strip()) < 3:
            return back(pid, "To reset the baseline, give a reason and tick the confirmation box.", reason, note)
        runtime.ueba.reset_baseline(pid, s["user"], why.strip()[:300])
        return back(pid, "Baseline reset. The profile is learning again and its anomalies are informational "
                         "until it has enough new history.", reason, note)

    @app.post("/users/intel/{pid}/delete")
    async def ueba_delete(request: Request, pid: str, why: str = Form(""), confirm: str = Form(""),
                          csrf: str = Form(""), reason: str = Form(""), note: str = Form("")):
        s = require(request)
        action(pid, s, csrf)
        if confirm != "yes" or len(why.strip()) < 3:
            return back(pid, "To delete the profile, give a reason and tick the confirmation box.", reason, note)
        runtime.ueba.delete_profile(pid, s["user"], why.strip()[:300])
        return RedirectResponse(analytics.url("/users/intel", msg=f"Profile {pid} deleted. A new one starts "
                                              "if this user sends traffic again."), status_code=303)

    @app.post("/users/intel/{pid}/review")
    async def ueba_review(request: Request, pid: str, csrf: str = Form(""), reason: str = Form(""),
                          note: str = Form("")):
        s = require(request)
        action(pid, s, csrf)
        result = await runtime.ueba_review(pid) or {}
        if result.get("error"):
            return back(pid, "AI review not available: " + str(result["error"]), reason, note)
        return back(pid, "The AI engine reviewed this profile. See the AI review section.", reason, note)

    @app.post("/settings/identity/signout")
    async def identity_signout(request: Request, ip: str = Form(...), csrf: str = Form("")):
        s = require(request)
        check_csrf(s, csrf)
        ok = runtime.identity_resolver.signout(ip, actor=s["user"], reason="admin")
        msg = f"Signed out the portal session of {ip}." if ok else f"No active portal session for {ip}."
        return RedirectResponse(analytics.url("/settings", msg=msg) + "#identity", status_code=303)
