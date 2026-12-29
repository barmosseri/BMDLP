"""Behavioral AI dashboard pages and the context-ingestion API.

  /behavioral                 overview: rollout phase, context feeds and
                              risk adjustments, peer groups, coaching and
                              justification metrics
  /behavioral/incidents       AI Security Copilot (incident list / detail,
                              optional LLM narrative, SOC outcome labels)
  /behavioral/governance      policy-tuning proposals, shadow data
                              discovery and risk-model versions (human
                              approval for everything that changes policy)
  /behavioral/intelligence,   security intelligence pages (see
  /behavioral/actions,        dashboard_intelligence)
  /behavioral/predictive
  POST /api/context/{source}  HR / IAM / EDR events, and CRM / email /
                              collaboration / identity relationships and
                              repository audit events for the knowledge
                              graph and lineage (bearer token or HMAC)

Roles (dual.behavioral_ai.roles, default admin): auditor = read only;
soc_analyst = + incident narrative and outcome labels; admin = + approvals,
phase changes and adjustments.
"""

from __future__ import annotations

import json
from urllib.parse import quote

from fastapi import Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from src.dual import analytics, copilot, dashboard_intelligence
from src.dual.intelligence import GRAPH_SOURCES, LINEAGE_SOURCES

RANKS = {"auditor": 0, "soc_analyst": 1, "admin": 2}


def register(app, runtime, require, render, check_csrf) -> None:  # noqa: C901
    hub = runtime.behavioral
    cfg = runtime.cfg.behavioral_ai

    def role(s: dict) -> str:
        return hub.role(s.get("user", ""))

    def need(request: Request, minimum: str, csrf: str | None = None) -> dict:
        s = require(request)
        if csrf is not None:
            check_csrf(s, csrf)
        if RANKS.get(role(s), 0) < RANKS[minimum]:
            runtime.siem.audit("access_denied", user=s.get("user", ""), resource=request.url.path,
                               outcome="failure", role=role(s))
            raise HTTPException(status_code=403, detail=f"requires the {minimum} role")
        return s

    def back(path: str, msg: str, anchor: str = "") -> RedirectResponse:
        return RedirectResponse(analytics.url(path, msg=msg) + anchor, status_code=303)

    dashboard_intelligence.register(app, runtime, need, back, render, role)

    # ------------------------------------------------------------ overview

    @app.get("/behavioral", response_class=HTMLResponse)
    async def behavioral_home(request: Request, msg: str = ""):
        s = need(request, "auditor")
        return render(request, "behavioral.html", s, msg=msg, v=hub.overview(), cfg=cfg, role=role(s), att=hub.attention())

    @app.post("/behavioral/phase")
    async def behavioral_phase(request: Request, phase: str = Form(...), reason: str = Form(""),
                               csrf: str = Form("")):
        s = need(request, "admin", csrf)
        try:
            hub.set_phase(phase, s["user"], reason)
        except ValueError as e:
            return back("/behavioral", str(e))
        return back("/behavioral", f"Rollout phase set to {phase}.")

    @app.post("/behavioral/adjustments/{adj_id}/revoke")
    async def behavioral_revoke_adjustment(request: Request, adj_id: str, reason: str = Form(""),
                                           csrf: str = Form("")):
        s = need(request, "admin", csrf)
        if not reason.strip():
            return back("/behavioral", "A reason is required to revoke a risk adjustment.", "#context")
        ok = hub.context.revoke_adjustment(adj_id, s["user"], reason)
        return back("/behavioral", "Adjustment revoked." if ok else "Adjustment not found or not active.",
                    "#context")

    # ------------------------------------------------------------ copilot

    @app.get("/behavioral/incidents", response_class=HTMLResponse)
    async def behavioral_incidents(request: Request, msg: str = ""):
        s = need(request, "auditor")
        return render(request, "behavioral_incidents.html", s, msg=msg, items=hub.incidents(), inc=None,
                      role=role(s), att=hub.attention(), cfg=cfg)

    @app.get("/behavioral/incident", response_class=HTMLResponse)
    async def behavioral_incident(request: Request, key: str, msg: str = ""):
        s = need(request, "auditor")
        inc = hub.incident(key)
        return render(request, "behavioral_incidents.html", s, msg=msg, items=None, inc=inc, role=role(s), att=hub.attention(),
                      cfg=cfg, key=key)

    @app.post("/behavioral/incident/narrative", response_class=HTMLResponse)
    async def behavioral_narrative(request: Request, key: str = Form(...), csrf: str = Form("")):
        s = need(request, "soc_analyst", csrf)
        inc = hub.incident(key)
        if cfg.copilot.llm_narrative:
            try:
                analyzer = runtime.gemma()
                inc = await copilot.llm_narrative(inc, analyzer.complete)
            except Exception as e:
                inc = {**inc, "llm_error": str(e)[:200]}
        else:
            inc = {**inc, "llm_error": "LLM narratives are disabled (behavioral_ai.copilot.llm_narrative)"}
        runtime.siem.audit("copilot_narrative", user=s["user"], outcome=inc.get("narrative_source"),
                           incident=inc["id"], error=inc.get("llm_error", ""))
        return render(request, "behavioral_incidents.html", s, msg="", items=None, inc=inc, role=role(s), att=hub.attention(),
                      cfg=cfg, key=key)

    @app.post("/behavioral/incident/label")
    async def behavioral_label(request: Request, key: str = Form(...), label: str = Form(...),
                               note: str = Form(""), csrf: str = Form("")):
        s = need(request, "soc_analyst", csrf)
        try:
            n = hub.label_incident(key, label, s["user"], note)
        except ValueError as e:
            return RedirectResponse(f"/behavioral/incident?key={quote(key)}&msg={quote(str(e))}", status_code=303)
        return RedirectResponse(f"/behavioral/incident?key={quote(key)}&msg="
                                + quote(f"Recorded {label.replace('_', ' ')} for {n} scored event(s)."),
                                status_code=303)

    @app.get("/api/behavioral/incident")
    async def behavioral_incident_json(request: Request, key: str):
        need(request, "auditor")
        return JSONResponse(hub.incident(key))

    # ------------------------------------------------------------ governance

    @app.get("/behavioral/governance", response_class=HTMLResponse)
    async def behavioral_governance(request: Request, msg: str = ""):
        s = need(request, "auditor")
        return render(request, "behavioral_governance.html", s, msg=msg, role=role(s), att=hub.attention(), cfg=cfg,
                      proposals=hub.tuning.listing(), insights=hub.discovery.insights(),
                      versions=hub.models.listing(), labels=hub.models.label_stats())

    @app.post("/behavioral/tuning/refresh")
    async def behavioral_tuning_refresh(request: Request, csrf: str = Form("")):
        need(request, "soc_analyst", csrf)
        made = hub.tuning_refresh()
        return back("/behavioral/governance", f"Analysis refreshed: {len(made)} new or updated proposal(s).",
                    "#tuning")

    @app.post("/behavioral/tuning/{pid}/{op}")
    async def behavioral_tuning_op(request: Request, pid: str, op: str, note: str = Form(""),
                                   csrf: str = Form("")):
        s = need(request, "admin", csrf)
        fn = {"approve": hub.tuning.approve, "reject": hub.tuning.reject, "revoke": hub.tuning.revoke}.get(op)
        if fn is None:
            raise HTTPException(status_code=404)
        if op != "approve" and not note.strip():
            return back("/behavioral/governance", "A reason is required.", "#tuning")
        try:
            p = fn(pid, s["user"], note)
        except KeyError:
            return back("/behavioral/governance", "Proposal not found or not in a state that allows this.",
                        "#tuning")
        except ValueError as e:
            return back("/behavioral/governance", str(e), "#tuning")
        hub.save(force=True)
        return back("/behavioral/governance", f"Proposal {pid}: {p['status'].replace('_', ' ')}.", "#tuning")

    @app.post("/behavioral/discovery/{iid}/{status}")
    async def behavioral_discovery(request: Request, iid: str, status: str, note: str = Form(""),
                                   csrf: str = Form("")):
        s = need(request, "admin", csrf)
        try:
            ins = hub.discovery.decide(iid, status, s["user"], note)
        except (KeyError, ValueError) as e:
            return back("/behavioral/governance", f"Not applied: {e}", "#discovery")
        msg = f"Insight {iid}: {status}."
        if status == "approved" and ins["proposal"]["type"] == "code_name":
            names = runtime.detection.code_names()
            runtime.detection.set_code_names(names + [ins["proposal"]["value"]])
            runtime.siem.audit("code_name_added", user=s["user"], outcome="success", term=ins["term"][:80],
                               insight=iid)
            msg += f" '{ins['term']}' is now detected as a confidential project name."
        elif status == "approved":
            msg += " Index a representative document under Settings > Detection (IDM) to start detecting it."
        hub.save(force=True)
        return back("/behavioral/governance", msg, "#discovery")

    @app.post("/behavioral/models/calibrate")
    async def behavioral_calibrate(request: Request, csrf: str = Form("")):
        s = need(request, "admin", csrf)
        try:
            v = hub.models.calibrate(s["user"])
        except ValueError as e:
            return back("/behavioral/governance", str(e), "#models")
        hub.save(force=True)
        return back("/behavioral/governance", f"Candidate model v{v['version']} created "
                                              f"(recommendation: {v['recommendation']}).", "#models")

    @app.post("/behavioral/models/{version}/{op}")
    async def behavioral_model_op(request: Request, version: int, op: str, note: str = Form(""),
                                  csrf: str = Form("")):
        s = need(request, "admin", csrf)
        fn = {"activate": hub.models.activate, "reject": hub.models.reject}.get(op)
        if fn is None:
            raise HTTPException(status_code=404)
        try:
            v = fn(version, s["user"], note)
        except KeyError:
            return back("/behavioral/governance", "Version not found or not in a state that allows this.",
                        "#models")
        except ValueError as e:
            return back("/behavioral/governance", str(e), "#models")
        hub.save(force=True)
        return back("/behavioral/governance", f"Model v{version}: {v['status'].replace('_', ' ')}.", "#models")

    # ------------------------------------------------------------ ingestion API

    @app.post("/api/context/{source}")
    async def context_ingest(request: Request, source: str, vendor: str = "generic"):
        if not (cfg.enabled and cfg.context.enabled):
            return JSONResponse({"error": "context ingestion is disabled"}, status_code=404)
        intel_source = source in GRAPH_SOURCES + LINEAGE_SOURCES
        if source not in ("hr", "iam", "edr") and not intel_source:
            return JSONResponse({"error": "source must be one of hr, iam, edr, "
                                 + ", ".join(GRAPH_SOURCES + LINEAGE_SOURCES)}, status_code=404)
        body = await request.body()
        if len(body) > 5 * 2**20:
            return JSONResponse({"error": "body too large"}, status_code=413)
        headers = {k.lower(): v for k, v in request.headers.items()}
        src = request.client.host if request.client else ""
        if not hub.context.authenticate(headers, body):
            runtime.siem.audit("context_ingest", user="api", src=src, outcome="failure", reason="unauthenticated",
                               source=source)
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        try:
            rows = json.loads(body or b"[]")
            if intel_source:
                rows = rows.get("records", rows.get("events")) if isinstance(rows, dict) else rows
                if not isinstance(rows, list) or len(rows) > 50000 or not all(isinstance(r, dict) for r in rows):
                    raise ValueError("body must be a JSON list of objects (at most 50000)")
                n = hub.ingest_context(source, rows, actor=f"api:{src}")
                runtime.siem.audit("context_ingest", user="api", src=src, outcome="success", source=source, records=n)
                return JSONResponse({"source": source, "accepted": n})
            result = hub.context.ingest(source, vendor, rows, actor=f"api:{src}")
        except (ValueError, TypeError, AttributeError) as e:
            return JSONResponse({"error": str(e)[:300]}, status_code=400)
        hub.context.save()
        return JSONResponse(result)
