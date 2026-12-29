"""Autonomous micro-actions: proportionate, reversible interventions.

Instead of allow-or-block, the platform picks the least disruptive
intervention that controls the risk:

  action            impact   reversible  what it does
  notify            low      yes         explain to the user what was seen
  redact            low      yes         mask the sensitive values in a prompt / form, send the rest
  watermark         low      yes         stamp a tracking reference into a document
  justify           low      yes         ask for a business justification before continuing
  restrict_session  medium   yes         time-limited restricted mode: uploads, clipboard-style
                                         pastes and unapproved destinations are held
  isolate           medium   yes         remote browser isolation for unapproved destinations
  block_destination high     no*         organisation-wide destination block (policy change)
  suspend_access    high     no*         disable the account / revoke sessions (IdP)
  policy_change     high     no*         broad policy modification
  (* not reversible without a person; these are never automatic)

Safeguards (every one enforced here, not by convention):
  - only actions in cfg.auto_allowed run automatically, and the config model
    only admits low / medium impact reversible actions into that list;
    anything else, and any automatic action the list leaves out, becomes a
    pending request that an analyst approves or rejects;
  - the rollout phase gates enforcement: in monitor (and for session controls,
    in coach) actions are recorded as "would" only;
  - a session restriction needs at least min_indicator_families independent
    risk indicators including a behavioural one, never content alone;
  - per-user and global rate limits; the global circuit breaker stops new
    restrictions when too many fire in an hour (drift / manipulation guard)
    and audits once;
  - every restriction expires, is reassessed automatically and can be lifted
    or extended by an analyst; restoration is audited too;
  - every action record carries an explanation, the evidence, a policy
    reference and an audit entry.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
import uuid

from src.dual.knowledge_graph import host_matches

CATALOGUE = {
    "notify": {"impact": "low", "reversible": True, "label": "Notify the user"},
    "redact": {"impact": "low", "reversible": True, "label": "Redact sensitive values"},
    "watermark": {"impact": "low", "reversible": True, "label": "Watermark the document"},
    "justify": {"impact": "low", "reversible": True, "label": "Request a justification"},
    "restrict_session": {"impact": "medium", "reversible": True, "label": "Restricted session"},
    "isolate": {"impact": "medium", "reversible": True, "label": "Remote browser isolation"},
    "block_destination": {"impact": "high", "reversible": False, "label": "Block the destination organisation-wide"},
    "suspend_access": {"impact": "high", "reversible": False, "label": "Suspend the user's access"},
    "policy_change": {"impact": "high", "reversible": False, "label": "Change the policy"},
}
BEHAVIOURAL = ("user", "deviation", "context")
POLICY_REF = {
    "redact": "BMDLP-MA-01 dynamic redaction",
    "watermark": "BMDLP-MA-02 document watermarking",
    "justify": "BMDLP-MA-03 justification",
    "restrict_session": "BMDLP-MA-04 restricted session",
    "isolate": "BMDLP-MA-05 browser isolation",
    "notify": "BMDLP-MA-00 user notification",
}
_UPLOAD_ACTS = ("upload", "share", "send_message", "attach")
_PASTE_ACTS = ("prompt", "form", "post", "edit", "send_message")


class MicroActions:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time):
        self.cfg = cfg
        self.clock = clock
        self.audit = audit or (lambda *a, **k: None)
        self._lock = threading.RLock()
        st = state or {}
        self.sessions: dict[str, dict] = st.get("sessions", {})
        self.pending: list[dict] = st.get("pending", [])
        self.log: list[dict] = st.get("log", [])
        self.watermarks: dict[str, dict] = st.get("watermarks", {})
        self._secret = bytes.fromhex(st["secret"]) if st.get("secret") else secrets.token_bytes(32)
        self._user_hits: dict[str, list[float]] = {}
        self._new_restrictions: list[float] = st.get("new_restrictions", [])
        self._breaker_open = False
        self.score_fn = None  # user_key -> recent risk score or None, for reassessment

    def state(self) -> dict:
        with self._lock:
            return {"sessions": self.sessions, "pending": self.pending[-500:], "log": self.log[-2000:],
                    "watermarks": dict(list(self.watermarks.items())[-50000:]), "secret": self._secret.hex(),
                    "new_restrictions": self._new_restrictions[-1000:]}

    # ------------------------------------------------------------ helpers

    def allowed(self, action: str) -> bool:
        meta = CATALOGUE.get(action)
        return bool(meta and meta["reversible"] and meta["impact"] != "high" and action in self.cfg.auto_allowed)

    def _rate_ok(self, user_key: str) -> bool:
        now = self.clock()
        hits = [t for t in self._user_hits.get(user_key, []) if now - t < 3600]
        if len(hits) >= self.cfg.max_actions_per_user_hour:
            self._user_hits[user_key] = hits
            return False
        self._user_hits[user_key] = hits + [now]
        if len(self._user_hits) > 50000:
            self._user_hits.clear()
        return True

    def _breaker(self) -> bool:
        """True while the global circuit breaker is open."""
        now = self.clock()
        self._new_restrictions = [t for t in self._new_restrictions if now - t < 3600]
        opened = len(self._new_restrictions) >= self.cfg.max_new_restrictions_per_hour
        if opened and not self._breaker_open:
            self.audit("microaction_circuit_breaker", user="system", outcome="open",
                       restrictions_last_hour=len(self._new_restrictions))
        self._breaker_open = opened
        return opened

    def _recently(self, user_key: str, action: str, mode: str, seconds: int = 3600) -> bool:
        """De-duplicates "would" records so monitor mode does not flood the log."""
        now = self.clock()
        with self._lock:
            return any(r["user_key"] == user_key and r["action"] == action and r["mode"] == mode
                       and now - r["ts"] < seconds for r in self.log[-300:])

    def record(self, action: str, user_key: str, mode: str, explanation: str, evidence: list | dict,
               event_id: str = "", actor: str = "system", **extra) -> dict:
        """One auditable action record. mode: applied | would | pending |
        restored | extended | rejected."""
        rec = {"id": "ma-" + uuid.uuid4().hex[:10], "ts": self.clock(), "action": action, "user_key": user_key,
               "mode": mode, "explanation": explanation[:500], "evidence": evidence,
               "policy_ref": POLICY_REF.get(action, "BMDLP-MA-99 analyst decision"),
               "impact": CATALOGUE.get(action, {}).get("impact", "high"),
               "reversible": CATALOGUE.get(action, {}).get("reversible", False), "event_id": event_id,
               "actor": actor, **extra}
        with self._lock:
            self.log = (self.log + [rec])[-2000:]
        self.audit("microaction", user=actor, outcome=f"{action}:{mode}", subject=user_key, record=rec["id"],
                   policy_ref=rec["policy_ref"], event_id=event_id, explanation=explanation[:300])
        return rec

    # ------------------------------------------------------------ sessions

    def session(self, user_key: str) -> dict | None:
        """The active restriction for a user, after automatic reassessment
        of expired ones."""
        self.reassess()
        with self._lock:
            s = self.sessions.get(user_key)
            return dict(s) if s else None

    def reassess(self, recent_score=None) -> list[str]:
        """Expire restrictions; one automatic extension while the risk that
        caused it persists (recent_score(user_key) -> score or None).
        Returns the users restored."""
        now = self.clock()
        restored = []
        recent_score = recent_score or self.score_fn
        with self._lock:
            for key, s in list(self.sessions.items()):
                if s["until"] > now:
                    continue
                score = recent_score(key) if recent_score else None
                total = (now - s["since"]) / 60
                if (score is not None and score >= self.cfg.restrict_score and not s.get("auto_extended")
                        and total + self.cfg.restrict_minutes <= self.cfg.max_restrict_minutes):
                    s["until"] = now + self.cfg.restrict_minutes * 60
                    s["auto_extended"] = True
                    self.record(s["mode"], key, "extended", f"risk is still {score} at expiry: extended once",
                                {"score": score}, s.get("event_id", ""))
                    continue
                self.sessions.pop(key)
                restored.append(key)
        for key in restored:
            self.record("restrict_session", key, "restored", "restriction expired and the risk condition has not "
                        "persisted: normal access restored automatically", {})
        return restored

    def consider_session(self, user_key: str, plan: dict, phase: str, event_id: str = "") -> dict | None:
        """Decide whether a risk plan warrants a restricted / isolated
        session. Returns the action record (applied, would or pending)."""
        if not self.cfg.enabled or not user_key or user_key.startswith("ip:"):
            return None
        score = int(plan.get("score") or 0)
        if score < self.cfg.restrict_score:
            return None
        inds = list(plan.get("indicators") or [])
        if len(inds) < self.cfg.min_indicator_families or not any(i in BEHAVIOURAL for i in inds):
            return None
        with self._lock:
            cur = self.sessions.get(user_key)
            if cur and (cur["mode"] == "isolate" or score < self.cfg.isolate_score):
                return None
            if any(p["user_key"] == user_key and p["status"] == "pending" for p in self.pending):
                return None
        mode = "isolate" if score >= self.cfg.isolate_score else "restrict_session"
        expl = (f"risk {score} with independent indicators {', '.join(inds)}: "
                + ("browser isolation for unapproved destinations" if mode == "isolate" else
                   f"restricted session ({', '.join(self.cfg.restrictions)}) for {self.cfg.restrict_minutes} min"))
        evidence = {"score": score, "indicators": inds, "explanation": list(plan.get("explanation") or [])[:6]}
        if phase != "enforce":
            if self._recently(user_key, mode, "would"):
                return None
            return self.record(mode, user_key, "would", f"{phase} phase: {expl}", evidence, event_id)
        if not self.allowed(mode):
            return self._request(mode, user_key, expl, evidence, event_id)
        if self._breaker() or not self._rate_ok(user_key):
            if self._recently(user_key, mode, "would"):
                return None
            return self.record(mode, user_key, "would", "safeguard: rate limit / circuit breaker; " + expl, evidence,
                               event_id, safeguard="rate_limit")
        return self._apply(mode, user_key, expl, evidence, event_id, "system")

    def _apply(self, mode: str, user_key: str, expl: str, evidence, event_id: str, actor: str,
               minutes: int | None = None) -> dict:
        now = self.clock()
        minutes = min(minutes or self.cfg.restrict_minutes, self.cfg.max_restrict_minutes)
        with self._lock:
            self.sessions[user_key] = {"mode": mode, "restrictions": list(self.cfg.restrictions), "since": now,
                                       "until": now + minutes * 60, "reason": expl, "event_id": event_id,
                                       "actor": actor, "evidence": evidence}
            self._new_restrictions.append(now)
        return self.record(mode, user_key, "applied", expl, evidence, event_id, actor=actor,
                           until=now + minutes * 60)

    def _request(self, action: str, user_key: str, expl: str, evidence, event_id: str = "",
                 requested_by: str = "system") -> dict:
        req = {"id": "apr-" + uuid.uuid4().hex[:10], "action": action, "user_key": user_key, "explanation": expl,
               "evidence": evidence, "event_id": event_id, "requested": self.clock(), "requested_by": requested_by,
               "status": "pending"}
        with self._lock:
            self.pending = (self.pending + [req])[-500:]
        return self.record(action, user_key, "pending", "needs analyst approval: " + expl, evidence, event_id,
                           approval=req["id"])

    def request(self, action: str, user_key: str, explanation: str, actor: str, evidence=None) -> dict:
        """An analyst or the platform asks for any catalogued action."""
        if action not in CATALOGUE:
            raise ValueError("unknown action")
        return self._request(action, user_key, explanation[:300], evidence or {}, requested_by=actor)

    def decide(self, request_id: str, approve: bool, actor: str, note: str = "", minutes: int | None = None) -> dict:
        with self._lock:
            req = next((p for p in self.pending if p["id"] == request_id and p["status"] == "pending"), None)
            if req is None:
                raise ValueError("no pending request with this id")
            if approve and self.cfg.require_distinct_approver and req.get("requested_by") == actor:
                raise ValueError("a different analyst must approve this action (four-eyes)")
            req.update(status="approved" if approve else "rejected", decided_by=actor, decided=self.clock(),
                       note=note[:300])
        if not approve:
            return self.record(req["action"], req["user_key"], "rejected", note or "rejected by an analyst",
                               req["evidence"], req["event_id"], actor=actor)
        if req["action"] in ("restrict_session", "isolate"):
            return self._apply(req["action"], req["user_key"], f"approved by {actor}: {req['explanation']}",
                               req["evidence"], req["event_id"], actor, minutes)
        # High-impact actions are executed by the owning system (IdP, policy
        # editor); the platform records the approval for that hand-off.
        return self.record(req["action"], req["user_key"], "approved", f"approved by {actor} for execution in the "
                           f"owning system: {req['explanation']}", req["evidence"], req["event_id"], actor=actor)

    def restore(self, user_key: str, actor: str, note: str = "") -> None:
        with self._lock:
            s = self.sessions.pop(user_key, None)
        if s is None:
            raise ValueError("this user has no active restriction")
        self.record(s["mode"], user_key, "restored", f"lifted by {actor}" + (f": {note[:200]}" if note else ""), {},
                    s.get("event_id", ""), actor=actor)

    def extend(self, user_key: str, minutes: int, actor: str, note: str = "") -> None:
        with self._lock:
            s = self.sessions.get(user_key)
            if s is None:
                raise ValueError("this user has no active restriction")
            cap = s["since"] + self.cfg.max_restrict_minutes * 60
            s["until"] = min(cap, max(s["until"], self.clock()) + max(5, int(minutes)) * 60)
        self.record(s["mode"], user_key, "extended", f"extended by {actor}" + (f": {note[:200]}" if note else ""),
                    {"until": s["until"]}, s.get("event_id", ""), actor=actor)

    def gate(self, user_key: str, f: dict, external: bool, host: str, sensitive: bool) -> dict | None:
        """What an active restriction means for this request: None, or
        {"target", "reason", "restriction", "rbi"}."""
        s = self.session(user_key) if user_key else None
        if not s:
            return None
        approved = host_matches(host, self.cfg.approved_destinations)
        if not external or approved:
            return None
        r = set(s["restrictions"])
        act = f.get("activity") or ""
        hit = ""
        if "upload" in r and (f.get("upload") or act in _UPLOAD_ACTS):
            hit = "upload"
        elif "clipboard" in r and act in _PASTE_ACTS and sensitive:
            hit = "clipboard"
        elif "download" in r and act == "download":
            hit = "download"
        elif s["mode"] == "isolate" or "unapproved_destinations" in r:
            hit = "unapproved_destinations"
        if not hit:
            return None
        rbi = bool(s["mode"] == "isolate" and self.cfg.rbi_url and hit == "unapproved_destinations")
        return {"target": "block", "reason": f"SESSION_{'ISOLATED' if s['mode'] == 'isolate' else 'RESTRICTED'}:{hit}",
                "restriction": hit, "rbi": rbi, "until": s["until"]}

    # ------------------------------------------------------------ watermarks

    def watermark_ref(self, meta: dict) -> str:
        """An opaque reference; the mapping to the transaction stays here."""
        nonce = uuid.uuid4().hex
        ref = "WM-" + hmac.new(self._secret, f"{meta.get('event_id')}|{nonce}".encode(), hashlib.sha256).hexdigest()[:16]
        with self._lock:
            self.watermarks[ref] = {"ts": self.clock(), "user_key": meta.get("user_key", ""),
                                    "event_id": meta.get("event_id", ""), "name": str(meta.get("name") or "")[:200],
                                    "direction": meta.get("direction", ""), "host": meta.get("host", ""),
                                    "classification": meta.get("classification", ""), "doc_id": meta.get("doc_id", ""),
                                    "policy_ref": POLICY_REF["watermark"]}
            if len(self.watermarks) > 50000:
                for k in list(self.watermarks)[:5000]:
                    self.watermarks.pop(k)
        return ref

    def trace(self, ref: str) -> dict | None:
        with self._lock:
            rec = self.watermarks.get(ref.strip())
            return dict(rec, ref=ref.strip()) if rec else None

    # ------------------------------------------------------------ views

    def listing(self) -> dict:
        self.reassess()
        with self._lock:
            return {"sessions": [{"user_key": k, **{x: v for x, v in s.items() if x != "evidence"}}
                                 for k, s in sorted(self.sessions.items(), key=lambda kv: -kv[1]["since"])],
                    "pending": [p for p in reversed(self.pending) if p["status"] == "pending"],
                    "log": list(reversed(self.log[-200:])), "breaker_open": self._breaker_open,
                    "catalogue": [{"action": a, **m, "auto": self.allowed(a)} for a, m in CATALOGUE.items()]}
