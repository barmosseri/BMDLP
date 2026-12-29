"""Security-intelligence dashboard pages (registered by dashboard_behavioral).

  /behavioral/intelligence   evasion (low-and-slow, obfuscation, prompt
                             intent), knowledge graph and partners, lineage
  /behavioral/actions        micro-actions: approvals, restricted sessions,
                             action log, catalogue, watermark tracing
  /behavioral/predictive     forecasts, policy simulation / comparison and
                             shadow (monitor-only) policies

Roles: auditor reads; soc_analyst proposes, simulates, requests actions and
traces watermarks; admin approves, restores and runs shadow policies.
Every change is audited by the engine that performs it.
"""

from __future__ import annotations

import json

from fastapi import File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse

from src.dual import watermark

SPEC_FIELDS = ("classes", "app_categories", "apps", "destinations", "departments", "exclude_departments",
               "activities", "tenant_kinds", "indicators", "service_kinds", "min_score", "min_bytes",
               "min_severity", "action", "name")
VARIANTS = ("a", "b", "c")
MAX_TRACE_BYTES = 25 * 2**20


def spec_from_form(form, prefix: str) -> dict | None:
    """One proposed rule from the simulation form, or None when its
    condition fields are all empty."""
    spec = {k: str(form.get(f"{prefix}_{k}") or "").strip() for k in SPEC_FIELDS}
    spec["external_only"] = bool(form.get(f"{prefix}_external_only"))
    if not any(v for k, v in spec.items() if k not in ("name", "action")):
        return None
    return {k: v for k, v in spec.items() if v not in ("", None)}


def register(app, runtime, need, back, render, role) -> None:
    hub = runtime.behavioral
    cfg = runtime.cfg.behavioral_ai
    intel = hub.intel

    def page(request, s, template, **kw):
        return render(request, template, s, role=role(s), att=hub.attention(), cfg=cfg, **kw)

    def saved(path: str, msg: str, anchor: str = ""):
        hub.save(force=True)
        return back(path, msg, anchor)

    # Registered in this order so FastAPI matches fixed paths before {param} ones.
    for routes in (_intelligence_routes, _approval_routes, _request_routes, _predictive_routes):
        routes(app, runtime, need, back, page, saved, hub, intel)


def _intelligence_routes(app, runtime, need, back, page, saved, hub, intel) -> None:
    @app.get("/behavioral/intelligence", response_class=HTMLResponse)
    async def intelligence_page(request: Request, msg: str = "", q: str = "", node: str = "", doc: str = ""):
        s = need(request, "auditor")
        return page(request, s, "behavioral_intelligence.html", msg=msg, q=q[:100], node=node[:200], doc=doc[:40],
                    v=intel.overview(), evasions=hub.evasion_events(30), candidates=intel.graph.candidates(30),
                    partners=intel.graph.partner_list(), hits=intel.graph.find(q) if q.strip() else [],
                    links=intel.graph.neighbours(node) if node else [], docs=intel.lineage.recent(30),
                    document=intel.lineage.document(doc) if doc else None)

    @app.post("/behavioral/graph/propose")
    async def graph_propose(request: Request, org: str = Form(...), kind: str = Form(...), name: str = Form(""),
                            reason: str = Form(""), csrf: str = Form("")):
        s = need(request, "soc_analyst", csrf)
        if not reason.strip():
            return back("/behavioral/intelligence", "Explain how the relationship was verified.", "#partners")
        try:
            rec = intel.graph.propose(org, kind, name, s["user"], reason)
        except ValueError as e:
            return back("/behavioral/intelligence", str(e), "#partners")
        return saved("/behavioral/intelligence", f"{rec['org']} proposed as a {kind}; an administrator must approve it.",
                     "#partners")

    @app.post("/behavioral/graph/{op}")
    async def graph_decide(request: Request, op: str, org: str = Form(...), note: str = Form(""),
                           csrf: str = Form("")):
        s = need(request, "admin", csrf)
        if op not in ("approve", "reject", "revoke"):
            raise HTTPException(status_code=404)
        if op != "approve" and not note.strip():
            return back("/behavioral/intelligence", "A reason is required.", "#partners")
        try:
            if op == "revoke":
                intel.graph.revoke(org, s["user"], note)
            else:
                intel.graph.decide(org, op == "approve", s["user"], note)
        except ValueError as e:
            return back("/behavioral/intelligence", str(e), "#partners")
        done = {"approve": "approved", "reject": "rejected", "revoke": "revoked"}[op]
        return saved("/behavioral/intelligence", f"{org}: {done}.", "#partners")


def _approval_routes(app, runtime, need, back, page, saved, hub, intel) -> None:
    @app.get("/behavioral/actions", response_class=HTMLResponse)
    async def actions_page(request: Request, msg: str = ""):
        s = need(request, "auditor")
        return page(request, s, "behavioral_actions.html", msg=msg, m=intel.micro.listing(), trace=None)

    @app.post("/behavioral/actions/{rid}/{op}")
    async def actions_decide(request: Request, rid: str, op: str, note: str = Form(""), minutes: int = Form(0),
                             csrf: str = Form("")):
        s = need(request, "admin", csrf)
        if op not in ("approve", "reject"):
            raise HTTPException(status_code=404)
        if op == "reject" and not note.strip():
            return back("/behavioral/actions", "A reason is required to reject.", "#pending")
        try:
            rec = intel.micro.decide(rid, op == "approve", s["user"], note, minutes or None)
        except ValueError as e:
            return back("/behavioral/actions", str(e), "#pending")
        return saved("/behavioral/actions", f"{rec['action'].replace('_', ' ')} for {rec['user_key']}: {rec['mode']}.",
                     "#pending")

    @app.post("/behavioral/sessions/{op}")
    async def sessions_op(request: Request, op: str, user_key: str = Form(...), note: str = Form(""),
                          minutes: int = Form(30), csrf: str = Form("")):
        s = need(request, "admin", csrf)
        if op not in ("restore", "extend"):
            raise HTTPException(status_code=404)
        if not note.strip():
            return back("/behavioral/actions", "A reason is required.", "#sessions")
        try:
            if op == "restore":
                intel.micro.restore(user_key, s["user"], note)
            else:
                intel.micro.extend(user_key, minutes, s["user"], note)
        except ValueError as e:
            return back("/behavioral/actions", str(e), "#sessions")
        return saved("/behavioral/actions", f"Session for {user_key}: {'normal access restored' if op == 'restore' else 'extended'}.",
                     "#sessions")


def _request_routes(app, runtime, need, back, page, saved, hub, intel) -> None:
    @app.post("/behavioral/actions/request")
    async def actions_request(request: Request, action: str = Form(...), user_key: str = Form(...),
                              explanation: str = Form(""), csrf: str = Form("")):
        s = need(request, "soc_analyst", csrf)
        if not explanation.strip():
            return back("/behavioral/actions", "Explain why the action is needed.", "#request")
        key = user_key.strip()
        key = key if key.startswith(("u:", "ip:")) else "u:" + key.lower()
        try:
            intel.micro.request(action, key, explanation, s["user"], {"requested_by": s["user"]})
        except ValueError as e:
            return back("/behavioral/actions", str(e), "#request")
        return saved("/behavioral/actions", "Request recorded and waiting for approval.", "#pending")

    @app.post("/behavioral/watermark/trace", response_class=HTMLResponse)
    async def watermark_trace(request: Request, ref: str = Form(""), file: UploadFile | None = File(None),
                              csrf: str = Form("")):
        s = need(request, "soc_analyst", csrf)
        ref, found_in = ref.strip()[:40], ""
        if not ref and file is not None and file.filename:
            data = await file.read(MAX_TRACE_BYTES + 1)
            if len(data) > MAX_TRACE_BYTES:
                return back("/behavioral/actions", "File too large to trace.", "#trace")
            ref = watermark.extract(data, file.filename) or ""
            found_in = file.filename[:120]
            if not ref:
                return back("/behavioral/actions", "No BMDLP watermark found in this file.", "#trace")
        rec = intel.micro.trace(ref) if ref else None
        runtime.siem.audit("watermark_trace", user=s["user"], outcome="found" if rec else "not_found", ref=ref,
                           file=found_in)
        return page(request, s, "behavioral_actions.html", msg="" if rec else "Unknown watermark reference.",
                    m=intel.micro.listing(), trace=rec, found_in=found_in)


def _predictive_routes(app, runtime, need, back, page, saved, hub, intel) -> None:
    @app.get("/behavioral/predictive", response_class=HTMLResponse)
    async def predictive_page(request: Request, msg: str = ""):
        s = need(request, "auditor")
        return page(request, s, "behavioral_predictive.html", msg=msg, forecasts=intel.predictive.forecast(30),
                    stats=intel.predictive.stats(), shadow=list(reversed(intel.predictive.shadow[-50:])), result=None,
                    form={})

    @app.post("/behavioral/simulate", response_class=HTMLResponse)
    async def simulate(request: Request):
        form = await request.form()
        s = need(request, "soc_analyst", str(form.get("csrf") or ""))
        specs = [sp for sp in (spec_from_form(form, p) for p in VARIANTS) if sp]
        msg, result = "", None
        if not specs:
            msg = "Fill in at least one condition for rule A."
        else:
            result = intel.predictive.compare(specs)
            runtime.siem.audit("policy_simulation", user=s["user"], outcome=f"{len(specs)} rule(s)",
                               best=result.get("best") or "")
        return page(request, s, "behavioral_predictive.html", msg=msg, forecasts=intel.predictive.forecast(30),
                    stats=intel.predictive.stats(), shadow=list(reversed(intel.predictive.shadow[-50:])),
                    result=result, form={k: str(v) for k, v in form.items() if k != "csrf"})

    @app.post("/behavioral/shadow/add")
    async def shadow_add(request: Request, spec: str = Form(...), csrf: str = Form("")):
        s = need(request, "admin", csrf)
        try:
            sh = intel.predictive.add_shadow(json.loads(spec), s["user"])
        except (ValueError, TypeError) as e:
            return back("/behavioral/predictive", f"Not started: {e}", "#shadow")
        return saved("/behavioral/predictive", f"Shadow policy '{sh['spec']['name']}' is now evaluating live traffic "
                     "(monitor-only, nothing is enforced).", "#shadow")

    @app.post("/behavioral/shadow/{sid}/retire")
    async def shadow_retire(request: Request, sid: str, csrf: str = Form("")):
        s = need(request, "admin", csrf)
        try:
            intel.predictive.retire_shadow(sid, s["user"])
        except ValueError as e:
            return back("/behavioral/predictive", str(e), "#shadow")
        return saved("/behavioral/predictive", "Shadow policy retired.", "#shadow")
