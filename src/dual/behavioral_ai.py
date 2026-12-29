"""Behavioural AI hub: one object that owns the behavioural layer on top of
DLP + UEBA and is the only thing the runtime, cluster and dashboard talk to.

  assess(features, ueba)       per request (worker or coordinator): tenant /
                               CASB, HR-IAM context, EDR sequence, peer
                               rarity, justification signal -> explainable
                               risk plan (actions the runtime may apply)
  observe(event)               after recording (coordinator): peers, IP ->
                               user for EDR attribution, coaching metrics
  observe_content(found, meta) shadow data discovery statistics
  justification_review(...)    NLP analysis of a user's justification
  on_feedback(case, label)     SOC outcome -> model labels + tuning evidence
  incidents / incident         AI Security Copilot
  admin operations             context ingestion and adjustments, rollout
                               phase, tuning, discovery, model versions

The hub recommends; the runtime enforces through `escalate` (stricter only)
or an approved, scoped tuning exception. Nothing here weakens a policy on
its own.
"""

from __future__ import annotations

import logging
import threading
import time

from src.dual import copilot, justification, peers as peers_mod, risk_adaptive, tenants, ueba as ueba_mod
from src.dual.context import ContextHub
from src.dual.discovery import Discovery
from src.dual.intelligence import SecurityIntelligence
from src.dual.modelgov import ModelRegistry
from src.dual.peers import PeerAnalytics
from src.dual.tuning import Tuning

logger = logging.getLogger("dual_dlp")

PHASES = ("monitor", "coach", "enforce")
CAP = {"monitor": "alert", "coach": "warn", "enforce": "block"}
RANK = {"allow": 0, "alert": 1, "warn": 2, "mask": 3, "review": 4, "block": 5}


class BehavioralAI:
    def __init__(self, cfg, settings=None, audit=None, events=None, internal_domains=(), covered_terms=None,
                 clock=time.time):
        self.cfg = cfg
        self.settings = settings
        self.audit = audit or (lambda *a, **k: None)
        self.events = events
        self.internal_domains = tuple(internal_domains or ())
        self.clock = clock
        self._lock = threading.RLock()
        self.file = settings.file("behavioral.enc") if settings is not None else None
        state = (self.file.load() if self.file else None) or {}
        self.context = ContextHub(cfg.context, settings.file("context.enc") if settings is not None else None,
                                  audit=self.audit, clock=clock)
        self.tenants = tenants.TenantPolicy(cfg.casb)
        self.peers = PeerAnalytics(cfg.peers, state.get("peers"), clock=clock)
        self.coaching = risk_adaptive.CoachingTracker(cfg.risk.coaching_followup_days, state.get("coaching"), clock)
        self.tuning = Tuning(cfg.tuning, state.get("tuning"), audit=self.audit, clock=clock)
        self.discovery = Discovery(cfg.discovery, state.get("discovery"), audit=self.audit, clock=clock,
                                   covered=covered_terms or (lambda: set()))
        initial = {"weights": dict(cfg.risk.weights),
                   "thresholds": {k: getattr(cfg.risk, k) for k in ("silent_alert", "coach", "justify", "block")}}
        self.models = ModelRegistry(cfg.models, initial, state.get("models"), audit=self.audit, clock=clock)
        self.justifications: dict[str, list] = state.get("justifications", {})
        self.phase_override: str = state.get("phase", "")
        self.intel = SecurityIntelligence(cfg, state.get("intel"), audit=self.audit, clock=clock,
                                          internal_domains=self.internal_domains)
        self._last_save = clock()

    # ------------------------------------------------------------ persistence

    def save(self, force: bool = False) -> None:
        now = self.clock()
        if not force and now - self._last_save < 30:
            return
        self._last_save = now
        self.context.save(force=force)
        if self.file is None:
            return
        try:
            self.peers.prune()
            with self._lock:
                data = {"peers": self.peers.state(), "coaching": self.coaching.state(), "tuning": self.tuning.state(),
                        "discovery": self.discovery.state(), "models": self.models.state(),
                        "justifications": self.justifications, "phase": self.phase_override,
                        "intel": self.intel.state()}
            self.file.save(data)
        except Exception:  # persistence must never break enforcement
            logger.exception("behavioural AI state save failed")

    # ------------------------------------------------------------ phase / roles

    def phase(self) -> str:
        return self.phase_override or self.cfg.risk.phase

    def set_phase(self, phase: str, actor: str, reason: str = "") -> str:
        if phase not in PHASES:
            raise ValueError("phase must be monitor, coach or enforce")
        old = self.phase()
        with self._lock:
            self.phase_override = phase
        self.audit("rollout_phase", user=actor, outcome=phase, previous=old, reason=reason[:300])
        self.save(force=True)
        return phase

    def role(self, username: str) -> str:
        return self.cfg.roles.get(username, "admin")

    # ------------------------------------------------------------ assessment

    def tenant_of(self, features: dict) -> dict | None:
        info = features.get("tenant")
        if not info or not isinstance(info, dict) or "provider" not in info:
            return None
        kind = self.tenants.classify(info)
        return {"provider": info["provider"], "tenant": info.get("tenant", ""), "kind": kind,
                "evidence": info.get("evidence", "")}

    def _justification_points(self, key: str) -> int:
        now = self.clock()
        horizon = self.cfg.justification.signal_days * 86400
        with self._lock:
            recent = [j for j in self.justifications.get(key, []) if now - j["ts"] <= horizon]
        if not recent:
            return 0
        total = sum(j["delta"] for j in recent)
        cap = self.cfg.justification
        return int(max(-cap.max_credit, min(cap.max_risk_delta, total)))

    def assess(self, features: dict, ueba: dict | None = None) -> dict | None:
        """The behavioural risk plan for one request. Never raises."""
        if not self.cfg.enabled:
            return None
        try:
            return self._assess(features, ueba or {})
        except Exception:  # behavioural analytics must never break enforcement
            logger.exception("behavioural AI assessment failed")
            return None

    def _assess(self, features: dict, ueba: dict) -> dict:
        key = features.get("user_key") or ""
        identity = features.get("identity") or {}
        f = ueba_mod.features(features, self.internal_domains)
        external = ueba_mod.is_external(f, self.internal_domains)
        tenant = self.tenant_of(features)
        casb = None
        if self.cfg.casb.enabled and tenant:
            casb = self.tenants.decide(features["tenant"], str(features.get("activity") or ""))
        ckey = self.context.resolve(key, identity) if self.cfg.context.enabled else ""
        ctx = self.context.risk_context(ckey) if ckey else {"points": 0, "adjustments": [], "profile": {}}
        edr = self.context.edr_sequence(ckey, external and (f["upload"] or f["prompt"] or f["bytes_out"] > 0)) \
            if ckey else {"points": 0, "signals": []}
        peer = {"group": "", "points": 0, "rare": []}
        if self.cfg.peers.enabled and key:
            prof = ctx.get("profile") or {}
            self.peers.set_attrs(key, identity.get("department") or prof.get("department", ""),
                                 identity.get("title") or prof.get("job_title", ""), identity.get("groups"))
            peer = self.peers.assess(key, peers_mod.event_features(self._peer_event(f, external, tenant)))
        jpoints = self._justification_points(key) if self.cfg.justification.enabled else 0

        why = {}
        comps = {}
        comps["user"] = int(ueba.get("user_risk") or 0)
        why["user"] = f"accumulated UEBA risk {ueba.get('user_level', 'low')}" if comps["user"] else ""
        sens, why["sensitivity"], validated = risk_adaptive.sensitivity(features.get("findings") or [])
        comps["sensitivity"] = sens
        dfeat = {**features, "external": external}
        comps["destination"], why["destination"] = risk_adaptive.destination(dfeat, tenant)
        comps["activity"], why["activity"] = risk_adaptive.activity(features)
        u = 0 if ueba.get("learning", True) else int(ueba.get("score") or 0)
        p = int(peer.get("points") or 0)
        comps["deviation"] = min(100, max(u, p) + min(u, p) // 4)
        why["deviation"] = "; ".join(x for x in (
            f"individual baseline deviation {u}" + (f" ({', '.join(sorted({a['type'] for a in ueba.get('anomalies', []) if a.get('points')}))})" if u else "") if u else "",
            peer.get("detail", "")) if x)
        ctx_points = int(ctx["points"]) + int(edr["points"]) + jpoints
        comps["context"] = max(0, min(100, ctx_points))
        why["context"] = "; ".join(x for x in (
            ", ".join(f"{a['kind'].replace('_', ' ')} +{a['points']}" for a in ctx["adjustments"]),
            edr.get("explanation", ""),
            f"recent justifications {'+' if jpoints > 0 else ''}{jpoints}" if jpoints else "") if x)

        intel = self.intel.augment(features, f, external, comps, why)

        phase = self.phase()
        model = risk_adaptive.RiskModel(self.cfg.risk, self.models.params())
        plan = model.evaluate(comps, why, validated, phase, tenant["kind"] if tenant else "") \
            if self.cfg.risk.enabled else {"score": 0, "level": "none", "would_level": "none", "components": comps,
                                           "explanation": [], "target": None, "indicators": [],
                                           "high_confidence": False, "phase": phase}
        actions = []
        top = "+".join(k for k in sorted(comps, key=lambda k: -comps[k]) if comps[k] >= 50)[:60] or "-"
        if plan.get("target"):
            actions.append({"target": plan["target"],
                            "reason": f"RISK_ADAPTIVE:{plan['level']}:score={plan['score']}:{top}"})
        session = intel.get("session")
        if session:
            actions.append({"target": session["target"], "reason": session["reason"]})
        if casb and casb["action"] != "allow":
            actions.append({"target": self._cap(casb["action"], phase, plan.get("high_confidence")),
                            "reason": casb["reason"], "would": casb["action"]})
        reasons = list(features.get("reasons") or [])
        tight = self.tuning.match("tighten", features, reasons) if self.cfg.tuning.enabled else None
        if tight:
            actions.append({"target": self._cap("warn", phase, False), "reason": f"TUNING_TIGHTEN:{tight['id']}"})
        ma = self.intel.after(key, plan, phase, str(features.get("request_id") or ""))
        if ma is not None:
            intel["session_action"] = {k: ma.get(k) for k in ("id", "action", "mode", "explanation", "policy_ref")}
            if ma.get("mode") == "applied" and not session:
                gate = self.intel.micro.gate(key, f, external, f.get("site") or "", bool(features.get("findings")))
                if gate:
                    intel["session"] = gate
                    actions.append({"target": gate["target"], "reason": gate["reason"]})
        relax = None
        if self.cfg.tuning.enabled and sens < 90 and not intel.get("evasion"):
            exc = self.tuning.match("exception", features, reasons)
            if exc:
                relax = {"id": exc["id"], "reason": f"TUNING_EXCEPTION:{exc['id']}"}
        return {**plan, "actions": actions, "relax": relax, "model_version": self.models.active()["version"],
                "tenant": tenant, "casb": casb,
                "context": {"points": ctx["points"], "adjustments": [{"id": a["id"], "kind": a["kind"],
                                                                      "points": a["points"]} for a in ctx["adjustments"]]},
                "edr": {"points": edr["points"], "kinds": edr.get("kinds", []),
                        "refs": [s["id"] for s in edr.get("signals", [])][:10]},
                "peer": {k: peer.get(k) for k in ("group", "size", "points", "detail")} | {"rare": peer.get("rare", [])[:5]},
                "justification_points": jpoints, **intel}

    @staticmethod
    def _cap(action: str, phase: str, high_conf: bool) -> str:
        cap = CAP[phase]
        if phase == "coach" and high_conf:
            cap = "block"
        return action if RANK[action] <= RANK[cap] else cap

    @staticmethod
    def _peer_event(f: dict, external: bool, tenant: dict | None) -> dict:
        return {"direction": f["direction"], "site": f["site"], "app": f["app"], "activity": f["activity"],
                "external": external, "categories": f["classes"], "tenant": tenant or {}}

    # ------------------------------------------------------------ learning

    def observe(self, event: dict) -> None:
        if not self.cfg.enabled or event.get("direction") not in (None, "request"):
            return
        try:
            key = event.get("user_key") or ""
            if event.get("identity_verified") and key:
                self.context.note_ip(event.get("client") or "", key, event.get("ts"))
            f = ueba_mod.features(event, self.internal_domains)
            ext = ueba_mod.is_external(f, self.internal_domains)
            self.intel.observe(event, f, ext)
            if self.cfg.peers.enabled and key:
                b = event.get("behavioral") or {}
                self.peers.observe(key, peers_mod.event_features(self._peer_event(f, ext, b.get("tenant"))),
                                   event.get("ts"))
            b = event.get("behavioral") or {}
            if b.get("level") in ("coach", "justify") and event.get("enforced") and event.get("action") == "warn":
                sig = f"{'+'.join(sorted({x.get('category', '') for x in event.get('findings') or []}))}|" \
                      f"{(b.get('tenant') or {}).get('kind') or event.get('app_category') or ''}"
                self.coaching.coached(key, sig)
            self.save()
        except Exception:
            logger.exception("behavioural AI observe failed")

    def observe_content(self, found: dict, meta: dict) -> None:
        if not (self.cfg.enabled and self.cfg.discovery.enabled):
            return
        try:
            self.discovery.observe(found, meta)
            self.save()
        except Exception:
            logger.exception("shadow data discovery failed")

    def justification_review(self, event: dict, text: str, kind: str = "confirm") -> dict:
        """Analyse a justification for `event`; record the bounded risk signal.
        Returns the analysis plus "hold": True when the warning must not be
        released on this text alone (it becomes an exception request)."""
        cfg = self.cfg.justification
        key = event.get("user_key") or ""
        with self._lock:
            history = list(self.justifications.get(key, []))
        a = justification.analyze(text, event, history, cfg.extra_generic_phrases, cfg.min_chars,
                                  cfg.max_risk_delta, cfg.max_credit)
        rec = {"ts": self.clock(), "delta": a["risk_delta"], "verdict": a["verdict"], "hash": a["signals"]["hash"],
               "destination": event.get("destination"), "classes": a["classes"], "event_id": event.get("id"),
               "kind": kind}
        with self._lock:
            self.justifications[key] = (self.justifications.get(key, []) + [rec])[-50:]
            if len(self.justifications) > 50000:
                for k in sorted(self.justifications, key=lambda k: self.justifications[k][-1]["ts"])[:10000]:
                    self.justifications.pop(k)
        self.coaching.note("insufficient" if a["verdict"] == "insufficient" else "justified")
        if a["verdict"] == "sufficient" and kind == "confirm":
            self.tuning.record_outcome(event, "benign", "user")
        hold = a["verdict"] == "insufficient" and cfg.insufficient_action == "review" and cfg.enabled
        self.audit("justification_analyzed", user=event.get("user") or key, outcome=a["verdict"],
                   event_id=event.get("id", ""), quality=a["quality"], risk_delta=a["risk_delta"], held=hold)
        self.save()
        return {**a, "hold": hold, "kind": kind}

    def on_feedback(self, case: dict, label: str | None) -> None:
        """LearningStore listener: SOC outcomes feed model calibration and tuning."""
        if not label or self.events is None:
            return
        event = self.events.get(case.get("event_id") or "")
        if not event:
            return
        comps = (event.get("behavioral") or {}).get("components")
        if comps:
            self.models.add_label(case["id"], label, comps, str((event.get("identity") or {}).get("department") or ""))
        self.tuning.record_outcome(event, label, "soc")
        self.intel.label(event.get("id", ""), label)
        self.save()

    def on_download(self, meta: dict) -> dict:
        """Response hook (worker -> coordinator): session gate, provenance
        and a watermark reference. Never raises."""
        if not self.cfg.enabled:
            return {}
        try:
            out = self.intel.on_download(meta, self.phase())
            self.save()
            return out
        except Exception:
            logger.exception("download intelligence failed")
            return {}

    def upload_watermark(self, user_key: str, name: str, event_id: str, host: str, classification: str) -> str:
        try:
            ref = self.intel.upload_watermark(user_key, name, event_id, host, classification)
            self.intel.micro.record("watermark", user_key, "applied", f"uploaded document '{name[:80]}' watermarked",
                                    {"ref": ref, "host": host}, event_id)
            self.save()
            return ref
        except Exception:
            logger.exception("upload watermark reference failed")
            return ""

    def ingest_context(self, source: str, records: list[dict], actor: str) -> int:
        n = self.intel.ingest(source, records, actor)
        self.save(force=True)
        return n

    def evasion_events(self, limit: int = 50) -> list[dict]:
        """Recent events that carried evasion indicators, newest first."""
        out = []
        for e in self._recent():
            ev = (e.get("behavioral") or {}).get("evasion")
            if ev:
                out.append({"id": e.get("id", ""), "ts": e.get("ts", 0), "user": e.get("user") or e.get("user_key", ""),
                            "user_key": e.get("user_key", ""), "destination": e.get("destination", ""),
                            "action": e.get("action", ""), "score": (e.get("behavioral") or {}).get("score", 0),
                            **ev})
                if len(out) >= limit:
                    break
        return out

    # ------------------------------------------------------------ copilot

    def _recent(self) -> list[dict]:
        return self.events.recent(self.events.capacity or 5000) if self.events is not None else []

    def incidents(self, limit: int = 50) -> list[dict]:
        out = copilot.candidates(self._recent(), self.clock(), self.cfg.copilot.window_hours * 3600)[:limit]
        for c in out:
            c["subject"] = c["user"] or c["user_key"]
        return out

    def incident(self, user_key: str, subject: str = "") -> dict:
        now = self.clock()
        window = self.cfg.copilot.window_hours * 3600
        evs = [e for e in self._recent() if e.get("user_key") == user_key][: self.cfg.copilot.max_events]
        ckey = self.context.resolve(user_key, (evs[0].get("identity") if evs else {}) or {})
        ctx = self.context.timeline(ckey, now - window, now) if ckey else []
        inc = copilot.build(user_key, subject or (evs[0].get("user") if evs else "") or user_key, evs, ctx, now,
                            window)
        self.audit("copilot_incident", user="system", outcome="generated", incident=inc["id"],
                   facts=len(inc["facts"]), conclusions=len(inc["conclusions"]))
        return inc

    def label_incident(self, user_key: str, label: str, actor: str, note: str = "") -> int:
        """A SOC outcome for an incident labels every risky event in it."""
        if label not in ("true_positive", "false_positive", "benign", "inconclusive"):
            raise ValueError("label must be true_positive, false_positive, benign or inconclusive")
        now = self.clock()
        window = self.cfg.copilot.window_hours * 3600
        n = 0
        for e in self._recent():
            if e.get("user_key") != user_key or now - e.get("ts", 0) > window:
                continue
            b = e.get("behavioral") or {}
            if e.get("action") == "allow" and b.get("level") in (None, "none"):
                continue
            if b.get("components") and self.models.add_label(f"evt:{e['id']}", label, b["components"],
                                                             str((e.get("identity") or {}).get("department") or "")):
                n += 1
            if label != "inconclusive":
                self.tuning.record_outcome(e, label, "soc")
            self.intel.label(e.get("id", ""), label)
        self.audit("copilot_incident_labelled", user=actor, outcome=label, subject=user_key, events=n,
                   note=note[:300])
        self.save(force=True)
        return n

    # ------------------------------------------------------------ admin

    def tuning_refresh(self) -> list[dict]:
        made = self.tuning.analyze(self._recent())
        self.save(force=True)
        return made

    def overview(self) -> dict:
        return {"phase": self.phase(), "context": self.context.status(), "peers": self.peers.groups()[:30],
                "coaching": self.coaching.metrics(), "model": {k: v for k, v in self.models.active().items()
                                                               if k in ("version", "params", "activated", "created_by")},
                "labels": self.models.label_stats(),
                "justifications": self._justification_stats(), "intelligence": self.intel.overview()}

    def attention(self) -> dict:
        """Counts of things waiting for a person, for the dashboard tabs and to-do strip."""
        try:
            block = float(self.models.active()["params"]["thresholds"]["block"])
        except (KeyError, TypeError, ValueError):
            block = 80.0
        incs = self.incidents()
        waiting = ("proposed", "pending_second_approval")
        with self._lock:
            unverified = sum(1 for js in self.justifications.values() for j in js
                             if j.get("verdict") in ("insufficient", "needs_verification"))
        return {"incidents": len(incs), "high_risk": sum(1 for i in incs if i["max_score"] >= block),
                "tuning": sum(1 for p in self.tuning.listing() if p["status"] in waiting),
                "discovery": sum(1 for i in self.discovery.insights() if i["status"] == "proposed"),
                "models": sum(1 for v in self.models.listing() if v["status"] in ("candidate", "pending_second_approval")),
                "adjustments": len(self.context.status().get("active_adjustments") or []),
                "justifications": unverified, **self.intel.attention()}

    def _justification_stats(self) -> dict:
        with self._lock:
            rows = [j for js in self.justifications.values() for j in js]
        out = {"sufficient": 0, "needs_verification": 0, "insufficient": 0}
        for j in rows:
            out[j["verdict"]] = out.get(j["verdict"], 0) + 1
        out["recent"] = sorted(rows, key=lambda j: -j["ts"])[:20]
        return out
