"""Autonomous security intelligence: one place where the evasion, knowledge
graph, lineage, micro-action and predictive engines share context with the
behavioural risk model.

How the signals reach the explainable risk model (the model and its
governed weights stay the same, so every score remains auditable):

  low-and-slow cumulative exposure   -> "deviation"   (max with UEBA / peers)
  prompt intent, obfuscation, stego  -> "context"     (capped)
  data provenance (CRM, HR, code...) -> "sensitivity" (added)
  knowledge-graph relationship       -> "destination" (credit lowers it, an
                                        unknown or rejected organisation raises it)

Anti-manipulation rules:
  - relationship credit is ignored whenever an evasion indicator is present,
    so a "warmed up" destination cannot hide an obfuscated or cumulative
    exfiltration;
  - credit never lowers sensitivity, only the destination component;
  - encoding or entropy alone is weighted at half unless sensitive data,
    provenance or prompt intent corroborates it;
  - transfers to trusted relationships do not count towards low-and-slow.

Data governance: workers send only scores, indicator names, hashes and
MinHash signatures here, never raw content.
"""

from __future__ import annotations

import logging
import threading
import time

from src.dual.evasion import LowAndSlow
from src.dual.knowledge_graph import KnowledgeGraph, org_of
from src.dual.lineage import Lineage
from src.dual.microactions import CATALOGUE, MicroActions
from src.dual.predictive import Predictive

logger = logging.getLogger("dual_dlp")

GRAPH_SOURCES = ("crm", "email", "collaboration", "identity")
LINEAGE_SOURCES = ("repository",)


class SecurityIntelligence:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time, internal_domains=()):
        self.cfg = cfg  # BehavioralAIConfig
        self.clock = clock
        self.audit = audit or (lambda *a, **k: None)
        st = state or {}
        self.lowslow = LowAndSlow(cfg.evasion, st.get("lowslow"), clock)
        self.graph = KnowledgeGraph(cfg.graph, st.get("graph"), self.audit, clock, internal_domains)
        self.lineage = Lineage(cfg.lineage, st.get("lineage"), self.audit, clock)
        self.micro = MicroActions(cfg.microactions, st.get("micro"), self.audit, clock)
        self.predictive = Predictive(cfg.predictive, st.get("predictive"), self.audit, clock)
        self._recent_scores: dict[str, tuple[float, int]] = {}
        self._badges: dict[str, tuple[float, object, int]] = {}  # name -> (computed at, key, count)
        self._lock = threading.RLock()
        self.micro.score_fn = self.recent_score

    def state(self) -> dict:
        return {"lowslow": self.lowslow.state(), "graph": self.graph.state(), "lineage": self.lineage.state(),
                "micro": self.micro.state(), "predictive": self.predictive.state()}

    # ------------------------------------------------------------ assessment

    @staticmethod
    def content_points(ev: dict, sensitive: bool, provenance: bool, cap: int) -> tuple[int, list[str], list[str]]:
        """Points for the context component from worker-side content signals."""
        intent = ev.get("intent") or {}
        obf = ev.get("obfuscation") or {}
        stego = ev.get("stego") or {}
        ip = int(intent.get("points") or 0)
        hidden = int(obf.get("score") or 0) + int(stego.get("score") or 0)
        corroborated = sensitive or provenance or ip >= 10
        if not corroborated:
            hidden //= 2
        why, kinds = [], []
        if ip:
            kinds.append("prompt_intent")
            why.append(f"prompt intent {intent.get('intent', '?').replace('_', ' ')} +{ip}")
        if obf.get("score"):
            kinds.append("obfuscation")
            why.append(f"obfuscation ({', '.join((obf.get('indicators') or [])[:3])})"
                       + ("" if corroborated else ", uncorroborated: half weight"))
        if stego.get("score"):
            kinds.append("steganography")
            why.append(f"image steganography indicators ({', '.join((stego.get('indicators') or [])[:3])})")
        return min(cap, ip + hidden), why, kinds

    def augment(self, features: dict, f: dict, external: bool, comps: dict, why: dict) -> dict:
        """Adds the intelligence signals to the risk components (in place)
        and returns the summary that becomes part of the plan."""
        cfg = self.cfg
        key = features.get("user_key") or ""
        identity = features.get("identity") or {}
        dept = str(identity.get("department") or "")
        findings = features.get("findings") or []
        sensitive = bool(findings)
        site = f.get("site") or ""
        outbound = external and (f.get("upload") or f.get("prompt") or f.get("bytes_out", 0) > 0)
        out: dict = {}

        lin = {"points": 0}
        if cfg.lineage.enabled and outbound and features.get("file_sigs"):
            lin = self.lineage.assess(features["file_sigs"])
            if lin["points"]:
                comps["sensitivity"] = min(100, comps["sensitivity"] + lin["points"])
                why["sensitivity"] = "; ".join(x for x in (why.get("sensitivity"), lin["detail"]) if x)
                out["lineage"] = {k: lin.get(k) for k in ("points", "doc_id", "origin", "how", "similarity",
                                                          "transformed", "detail", "name")}

        ev = features.get("evasion") or {}
        ev_points, ev_why, ev_kinds = 0, [], []
        if cfg.evasion.enabled and ev:
            ev_points, ev_why, ev_kinds = self.content_points(ev, sensitive, bool(lin["points"]),
                                                              cfg.evasion.max_context_points)
        rel = {"credit": 0, "points": 0, "basis": [], "known": False, "org": ""}
        if cfg.graph.enabled and external and site:
            rel = self.graph.relationship(key, dept, site, sensitive or bool(lin["points"]),
                                          catalogued=bool(f.get("app")))

        las = {"points": 0}
        if cfg.evasion.enabled and cfg.evasion.low_and_slow and outbound and sensitive:
            trusted = rel["known"] and not ev_points
            las = self.lowslow.assess(key, {**f, "external": external, "channel": f.get("cat") or "web"},
                                      findings, trusted)
            if las["points"]:
                ev_kinds.append("low_and_slow")
                if las["points"] > comps["deviation"]:
                    comps["deviation"] = las["points"]
                why["deviation"] = "; ".join(x for x in (why.get("deviation"), "cumulative exposure: " + las["detail"]) if x)

        if ev_points:
            comps["context"] = min(100, comps["context"] + ev_points)
            why["context"] = "; ".join(x for x in (why.get("context"), *ev_why) if x)
        if ev_kinds:
            out["evasion"] = {"kinds": ev_kinds, "context_points": ev_points, "low_and_slow": las.get("points", 0),
                              "detail": las.get("detail", ""), "intent": (ev.get("intent") or {}).get("intent", ""),
                              "obfuscation": (ev.get("obfuscation") or {}).get("indicators", [])[:5],
                              "stego": (ev.get("stego") or {}).get("indicators", [])[:5]}

        if rel["org"]:
            credit = 0 if ev_kinds else rel["credit"]
            delta = rel["points"] - credit
            if delta or rel["credit"]:
                comps["destination"] = max(0, min(100, comps["destination"] + delta))
                note = "; ".join(rel["basis"])
                if credit == 0 and rel["credit"]:
                    note += "; relationship credit ignored because evasion indicators are present"
                why["destination"] = "; ".join(x for x in (why.get("destination"), note) if x)
            out["graph"] = {"org": rel["org"], "credit": credit, "points": rel["points"], "known": rel["known"],
                            "basis": rel["basis"][:4]}

        if cfg.microactions.enabled and key:
            gate = self.micro.gate(key, f, external, site, sensitive)
            if gate:
                out["session"] = gate
        return out

    def after(self, key: str, plan: dict, phase: str, event_ref: str = "") -> dict | None:
        """After the risk model: remember the score (reassessment) and
        consider a restricted / isolated session."""
        if not key:
            return None
        with self._lock:
            self._recent_scores[key] = (self.clock(), int(plan.get("score") or 0))
            if len(self._recent_scores) > 50000:
                self._recent_scores.clear()
        if not self.cfg.microactions.enabled:
            return None
        return self.micro.consider_session(key, plan, phase, event_ref)

    def recent_score(self, key: str) -> int | None:
        with self._lock:
            ts, score = self._recent_scores.get(key, (0, 0))
        return score if self.clock() - ts < 3600 else None

    def reassess(self) -> list[str]:
        return self.micro.reassess(self.recent_score)

    # ------------------------------------------------------------ learning

    def observe(self, event: dict, f: dict, external: bool) -> None:
        key = event.get("user_key") or ""
        b = event.get("behavioral") or {}
        if self.cfg.graph.enabled:
            self.graph.observe(event, f, external)
        allowed = event.get("action") not in ("block", "review") and not event.get("held")
        if self.cfg.evasion.enabled and self.cfg.evasion.low_and_slow and allowed and event.get("findings"):
            trusted = bool((b.get("graph") or {}).get("credit")) and not b.get("evasion")
            self.lowslow.observe(key, {**f, "external": external, "channel": f.get("cat") or "web"},
                                 event["findings"], trusted, event.get("ts"))
        did = (b.get("lineage") or {}).get("doc_id")
        if self.cfg.lineage.enabled and did:
            self.lineage.record_transfer(did, {"user_key": key, "destination": event.get("destination"),
                                               "external": external, "action": event.get("action"),
                                               "event_id": event.get("id"), "ts": event.get("ts"),
                                               "name": (b.get("lineage") or {}).get("name", "")})
        for m in event.get("microactions") or []:
            if m.get("action") in CATALOGUE:
                self.micro.record(m["action"], key, m.get("mode", "applied"), str(m.get("explanation") or ""),
                                  m.get("evidence") or {}, event.get("id", ""))
        if self.cfg.predictive.enabled:
            self.predictive.observe(event, f, external)

    def label(self, event_id: str, label: str) -> None:
        self.predictive.label(event_id, label)

    # ------------------------------------------------------------ downloads

    def on_download(self, meta: dict, phase: str) -> dict:
        """A response passing through the proxy: session gate, provenance
        and a watermark reference when the document warrants one."""
        cfg = self.cfg.microactions
        key = meta.get("user_key") or ""
        host = meta.get("host") or ""
        out: dict = {}
        if cfg.enabled and key:
            gate = self.micro.gate(key, {"activity": "download", "site": host}, bool(meta.get("external")), host,
                                   bool(meta.get("sensitivity")))
            if gate:
                out["session"] = gate
                return out
        did = None
        if self.cfg.lineage.enabled:
            for fs in meta.get("files") or []:
                did = self.lineage.observe_download({**fs, "host": host, "user_key": key,
                                                     "event_id": meta.get("event_id"), "ts": meta.get("ts"),
                                                     "labels": meta.get("labels")}) or did
        if did:
            out["doc_id"] = did
            out["origin"] = (self.lineage.document(did) or {}).get("origin", "")
        tracked = bool(did) or int(meta.get("sensitivity") or 0) >= cfg.watermark_min_sensitivity
        if cfg.enabled and cfg.watermark_downloads and tracked and meta.get("name"):
            classification = str(meta.get("classification") or out.get("origin") or "internal")[:40]
            expl = f"document {'from ' + out['origin'] if out.get('origin') else 'with sensitive content'} downloaded"
            if phase == "monitor" or not self.micro.allowed("watermark"):
                if not self.micro._recently(key, "watermark", "would", 600):
                    self.micro.record("watermark", key, "would", f"{phase} phase: {expl}", {"doc_id": did or ""},
                                      meta.get("event_id") or "")
            else:
                ref = self.micro.watermark_ref({"event_id": meta.get("event_id") or "", "user_key": key,
                                                "name": meta.get("name"), "direction": "download", "host": host,
                                                "classification": classification, "doc_id": did or ""})
                out["watermark"] = {"ref": ref, "classification": classification, "visible": cfg.watermark_visible}
                self.micro.record("watermark", key, "applied", expl, {"ref": ref, "doc_id": did or ""},
                                  meta.get("event_id") or "")
        return out

    def upload_watermark(self, key: str, name: str, event_id: str, host: str, classification: str) -> str:
        ref = self.micro.watermark_ref({"event_id": event_id, "user_key": key, "name": name, "direction": "upload",
                                        "host": host, "classification": classification})
        return ref

    # ------------------------------------------------------------ admin

    def ingest(self, source: str, records: list[dict], actor: str) -> int:
        if source in GRAPH_SOURCES:
            return self.graph.ingest(source, records, actor)
        if source in LINEAGE_SOURCES:
            return self.lineage.ingest(records, actor)
        raise ValueError(f"unknown source {source}")

    def attention(self) -> dict:
        try:
            listing = self.micro.listing()
            return {"approvals": len(listing["pending"]), "sessions": len(listing["sessions"]),
                    "relationships": self._badge("relationships", 60, self.graph.version,
                                                 lambda: len(self.graph.candidates(100))),
                    "forecasts": self._badge("forecasts", 300, None, self._forecast_count)}
        except Exception:
            logger.exception("intelligence attention failed")
            return {"approvals": 0, "sessions": 0, "relationships": 0, "forecasts": 0}

    def _forecast_count(self) -> int:
        if not self.cfg.predictive.enabled:
            return 0
        return sum(1 for i in self.predictive.forecast(limit=50) if i["confidence_level"] != "low")

    def _badge(self, name: str, ttl: float, key, compute) -> int:
        """Tab badges are rendered on every dashboard page; the counts behind
        them scan the graph or fit trends, so they are cached for ttl seconds
        or until key changes (approvals and sessions stay live)."""
        now = self.clock()
        hit = self._badges.get(name)
        if hit and hit[1] == key and 0 <= now - hit[0] < ttl:
            return hit[2]
        count = compute()
        self._badges[name] = (now, key, count)
        return count

    def overview(self) -> dict:
        return {"graph": self.graph.stats(), "lineage": self.lineage.stats(), "predictive": self.predictive.stats(),
                "low_and_slow": self.lowslow.top(10)}

    @staticmethod
    def org(host: str) -> str:
        return org_of(host)
