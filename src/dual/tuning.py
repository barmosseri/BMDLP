"""Policy tuning recommendations (human-approved, never automatic).

Looks at what each policy produced and what happened next: SOC outcomes
(true / false positive, benign), user justifications judged sufficient, and
users who confirmed a warning. Groups by (rule, app, department, activity) -
"the PII rule, on Canva, for Marketing, on upload" - and proposes:

  exception  a narrowly scoped, expiring relaxation (warn/alert -> silent
             alert, still logged) where the evidence is overwhelmingly benign
  tighten    a stricter response where the evidence is overwhelmingly real
             and the policy only alerts

Each proposal carries its statistics (counts, Wilson lower bound), affected
groups, security implications, expected benefit and confidence. Nothing takes
effect until an authorised administrator approves it (optionally two distinct
approvers); approvals, rejections and revocations are audited, exceptions
expire, and exact-match / critical findings are never relaxed.
"""

from __future__ import annotations

import fnmatch
import hashlib
import math
import re
import threading
import time

BENIGN = {"false_positive", "benign"}
REAL = {"true_positive", "false_negative"}
SKIP_REASONS = ("USER_CONFIRMED", "TUNING_EXCEPTION", "TUNING_TIGHTEN", "EXCEPTION:", "RISK_ADAPTIVE", "UEBA_",
                "BEHAVIOR:", "CASB_TENANT", "AI_VERDICT", "JUSTIFICATION")


def wilson_lower(k: int, n: int, z: float = 1.96) -> float:
    if n <= 0:
        return 0.0
    p = k / n
    d = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - margin) / d)


FINDING_REASON = re.compile(r"^(?:AGREED|DLP_ONLY|GEMMA_ONLY|GEMMA_UNLOCATED):([A-Z_]+):([^:>-]+)")
INFO_REASONS = ("NO_POLICY_RELEVANT_FINDINGS", "ALLOWED_BY_POLICY")


def rule_key(reason: str) -> str:
    """A reason code without engine status and action: "PII:EMAIL_ADDRESS",
    "ACTIVITY:upload", "OBFUSCATION_DETECTED:base64"."""
    m = FINDING_REASON.match(reason)
    if m:
        return f"{m.group(1)}:{m.group(2)}"
    return ":".join(reason.split("->")[0].split(":")[:2])


def content_reasons(reasons: list[str]) -> list[str]:
    return [r for r in reasons or [] if not r.startswith(SKIP_REASONS) and r not in INFO_REASONS]


def rule_of(reasons: list[str]) -> str:
    """The policy rule that drove the decision."""
    c = content_reasons(reasons)
    return rule_key(c[0]) if c else ""


def department(e: dict) -> str:
    i = e.get("identity") or {}
    return str(i.get("department") or "").lower()


def _scope_key(s: dict) -> str:
    return hashlib.sha256("|".join(f"{k}={s.get(k, '')}" for k in sorted(s)).encode()).hexdigest()[:10]


class Tuning:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time):
        self.cfg = cfg
        self.audit = audit or (lambda *a, **k: None)
        self.clock = clock
        self._lock = threading.RLock()
        state = state or {}
        self.proposals: dict[str, dict] = state.get("proposals", {})
        self.outcomes: list[dict] = state.get("outcomes", [])

    def state(self) -> dict:
        with self._lock:
            return {"proposals": self.proposals, "outcomes": self.outcomes[-20000:]}

    # ------------------------------------------------------------ evidence

    def record_outcome(self, event: dict, label: str, source: str) -> None:
        """A SOC label (source "soc") or an end-user confirmation with a sufficient
        justification (source "user", label "benign")."""
        rule = rule_of(event.get("reasons") or [])
        if not rule:
            return
        with self._lock:
            self.outcomes.append({"event_id": event.get("id"), "ts": self.clock(), "label": label, "source": source,
                                  "rule": rule, "app": event.get("app") or event.get("destination") or "",
                                  "department": department(event), "activity": event.get("activity") or "",
                                  "user": event.get("user_key") or ""})
            self.outcomes = self.outcomes[-20000:]

    def analyze(self, events: list[dict]) -> list[dict]:
        """Refresh proposals from recent events and recorded outcomes."""
        groups: dict[tuple, dict] = {}
        for e in events:
            if e.get("direction") not in (None, "request") or e.get("action") not in ("alert", "warn", "review", "block"):
                continue
            rule = rule_of(e.get("reasons") or [])
            if not rule:
                continue
            k = (rule, e.get("app") or e.get("destination") or "", department(e), e.get("activity") or "")
            g = groups.setdefault(k, {"alerts": 0, "actions": {}, "users": set(), "benign": 0, "real": 0,
                                      "soc_benign": 0, "user_benign": 0, "critical": 0})
            g["alerts"] += 1
            g["actions"][e["action"]] = g["actions"].get(e["action"], 0) + 1
            g["users"].add(e.get("user_key") or "")
            if any(str(f.get("severity")).upper() == "CRITICAL" for f in e.get("findings") or []):
                g["critical"] += 1
        with self._lock:
            outcomes = list(self.outcomes)
        seen = set()
        for o in outcomes:
            k = (o["rule"], o["app"], o["department"], o["activity"])
            if k not in groups or (o["event_id"], o["source"]) in seen:
                continue
            seen.add((o["event_id"], o["source"]))
            g = groups[k]
            if o["label"] in BENIGN:
                g["benign"] += 1
                g["soc_benign" if o["source"] == "soc" else "user_benign"] += 1
            elif o["label"] in REAL:
                g["real"] += 1
        made = []
        for (rule, app, dept, act), g in groups.items():
            n = g["benign"] + g["real"]
            if g["alerts"] < self.cfg.min_events or n < max(3, self.cfg.min_events // 2):
                continue
            scope = {"rule": rule, "app": app, "department": dept, "activity": act}
            stats = {"alerts": g["alerts"], "labelled": n, "benign": g["benign"], "real": g["real"],
                     "soc_benign": g["soc_benign"], "user_benign": g["user_benign"], "users": len(g["users"]),
                     "actions": g["actions"], "critical": g["critical"],
                     "benign_lower_bound": round(wilson_lower(g["benign"], n), 3),
                     "real_lower_bound": round(wilson_lower(g["real"], n), 3)}
            if stats["benign_lower_bound"] >= self.cfg.min_benign_lower_bound and g["critical"] == 0 and dept:
                made.append(self._propose("exception", scope, stats))
            elif stats["real_lower_bound"] >= self.cfg.min_benign_lower_bound and g["actions"].get("block", 0) == 0:
                made.append(self._propose("tighten", scope, stats))
        return [p for p in made if p]

    def _propose(self, kind: str, scope: dict, stats: dict) -> dict | None:
        pid = f"tun-{kind[:3]}-{_scope_key(scope)}"
        with self._lock:
            existing = self.proposals.get(pid)
            if existing and existing["status"] in ("approved", "rejected", "revoked"):
                existing["latest_stats"] = stats
                return None
            who = f"department '{scope['department'] or 'any'}'"
            where = f"{scope['app'] or 'any app'} ({scope['activity'] or 'any activity'})"
            if kind == "exception":
                share = stats["benign"] / stats["labelled"]
                title = f"Scoped exception: {scope['rule']} for {who} on {where}"
                implications = (f"Requests matching exactly this rule, department, app and activity would be "
                                f"recorded as silent alerts instead of warnings for {self.cfg.exception_days} days. "
                                "Other data types, departments, apps or activities are unaffected; critical and "
                                "exact-match findings are never relaxed. Residual risk: a real exfiltration "
                                f"inside this scope would not interrupt the user ({stats['real']} of "
                                f"{stats['labelled']} labelled cases were real).")
                benefits = (f"~{stats['alerts']} fewer interruptions per analysis window for {stats['users']} "
                            f"user(s); {share:.0%} of labelled cases were benign "
                            f"({stats['soc_benign']} SOC, {stats['user_benign']} sufficient user justifications).")
                confidence = stats["benign_lower_bound"]
            else:
                title = f"Tighten: {scope['rule']} for {who} on {where}"
                implications = ("Requests in this scope would be warned and held for justification instead of "
                                "only alerting. May add friction for the affected users.")
                benefits = (f"{stats['real']} of {stats['labelled']} labelled cases were real; earlier "
                            "interruption reduces exposure.")
                confidence = stats["real_lower_bound"]
            p = {"id": pid, "kind": kind, "title": title, "scope": scope, "stats": stats,
                 "affected_groups": [scope["department"] or "all departments"],
                 "security_implications": implications, "expected_benefits": benefits,
                 "confidence": round(confidence, 3), "status": "proposed", "approvals": [],
                 "created": existing["created"] if existing else self.clock(), "updated": self.clock(),
                 "proposed_by": "behavioral-ai"}
            self.proposals[pid] = p
        if not existing:
            self.audit("tuning_proposed", user="system", outcome=kind, proposal=pid, rule=scope["rule"],
                       confidence=p["confidence"])
        return p

    # ------------------------------------------------------------ workflow

    def approve(self, pid: str, actor: str, note: str = "") -> dict:
        with self._lock:
            p = self.proposals.get(pid)
            if not p or p["status"] not in ("proposed", "pending_second_approval"):
                raise KeyError(pid)
            if any(a["by"] == actor for a in p["approvals"]):
                raise ValueError("already approved by this administrator")
            p["approvals"].append({"by": actor, "at": self.clock(), "note": note[:300]})
            needed = 2 if self.cfg.require_distinct_approver else 1
            if len(p["approvals"]) < needed:
                p["status"] = "pending_second_approval"
            else:
                p["status"] = "approved"
                p["expires"] = self.clock() + self.cfg.exception_days * 86400
            p["updated"] = self.clock()
            out = dict(p)
        self.audit("tuning_approved", user=actor, outcome=out["status"], proposal=pid, kind=out["kind"],
                   note=note[:300])
        return out

    def reject(self, pid: str, actor: str, reason: str = "") -> dict:
        return self._close(pid, actor, reason, "rejected", ("proposed", "pending_second_approval"))

    def revoke(self, pid: str, actor: str, reason: str = "") -> dict:
        return self._close(pid, actor, reason, "revoked", ("approved",))

    def _close(self, pid, actor, reason, status, allowed) -> dict:
        with self._lock:
            p = self.proposals.get(pid)
            if not p or p["status"] not in allowed:
                raise KeyError(pid)
            p.update(status=status, closed_by=actor, closed_reason=reason[:300], updated=self.clock())
            out = dict(p)
        self.audit(f"tuning_{status}", user=actor, outcome="success", proposal=pid, reason=reason[:300])
        return out

    def active(self, kind: str) -> list[dict]:
        now = self.clock()
        with self._lock:
            return [dict(p) for p in self.proposals.values()
                    if p["kind"] == kind and p["status"] == "approved" and p.get("expires", 0) > now]

    def match(self, kind: str, features: dict, reasons: list[str]) -> dict | None:
        """The approved, unexpired proposal whose scope covers this request."""
        rule = rule_of(reasons)
        if not rule:
            return None
        content = content_reasons(reasons)
        for p in self.active(kind):
            s = p["scope"]
            if not fnmatch.fnmatchcase(rule, s["rule"]):
                continue
            if any(not fnmatch.fnmatchcase(rule_key(r), s["rule"]) for r in content):
                continue
            if s["app"] and s["app"] not in (features.get("app"), features.get("destination")):
                continue
            if s["department"] and s["department"] != department(features):
                continue
            if s["activity"] and s["activity"] != (features.get("activity") or ""):
                continue
            return p
        return None

    def listing(self) -> list[dict]:
        with self._lock:
            return sorted((dict(p) for p in self.proposals.values()),
                          key=lambda p: (p["status"] != "proposed", -p["updated"]))
