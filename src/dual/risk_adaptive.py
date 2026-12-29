"""Risk-adaptive protection: combined, explainable risk -> graduated response.

Six components, each 0-100 and each with a plain-language reason:

  user         the user's accumulated UEBA risk (authorised telemetry only)
  sensitivity  what the content is (severity, validated / EDM / fingerprint)
  destination  where it goes (personal or other-organisation tenant, unknown
               external service, GenAI)
  activity     what is being done (upload, share, prompt, bulk download ...)
  deviation    how unusual it is for the user (layer 1) and the peers (layer 2)
  context      HR / IAM lifecycle adjustments, EDR preparation sequence and
               the user's recent justification quality

score = weighted mean (weights from the active, governed model version)
        + a small corroboration bonus when several components are elevated.

Ladder: silent_alert -> coach (WARN notice) -> justify (WARN held until the
user explains) -> block. Safeguards:
  * no escalation unless a behavioural / contextual component is elevated
    (content-only risk is already handled by the DLP policy);
  * block needs >= min_indicators_to_block independent indicators >= 50, so a
    statistical deviation alone never blocks;
  * rollout phase caps: monitor -> ALERT only (the would-be action is
    recorded), coach -> WARN unless high-confidence, enforce -> full ladder.
"""

from __future__ import annotations

import threading
import time

LEVELS = ("none", "silent_alert", "coach", "justify", "block")
TARGET = {"silent_alert": "alert", "coach": "warn", "justify": "warn", "block": "block"}
SEVERITY_POINTS = {"CRITICAL": 100, "HIGH": 75, "MEDIUM": 50, "LOW": 25}
ACTIVITY_POINTS = {"share": 70, "upload": 60, "prompt": 50, "send_message": 50, "edit": 30, "download": 20,
                   "view": 5, "login": 10}
BEHAVIOURAL = ("user", "deviation", "context")


def sensitivity(findings: list[dict]) -> tuple[int, str, bool]:
    if not findings:
        return 0, "no sensitive content detected", False
    best, why, validated = 0, "", False
    for f in findings:
        pts = SEVERITY_POINTS.get(str(f.get("severity", "")).upper(), 40)
        types = "+".join(f.get("types") or []) or "value"
        exact = any(t.startswith(("EDM", "FINGERPRINT", "IDM", "DOC_")) for t in f.get("types") or []) or \
            any(s in ("edm", "fingerprint", "idm") for s in f.get("sources") or [])
        agreed = f.get("status") == "agreed" or exact
        if exact:
            pts = max(pts, 90)
        if agreed:
            validated = True
        if pts > best:
            best, why = pts, f"{f.get('severity', '?')} {types}" + (" (exact organisational data match)" if exact
                                                                    else " (both engines agree)" if agreed else "")
    n = len(findings)
    if n >= 5:
        best = min(100, best + 10)
        why += f"; {n} findings"
    return best, why, validated


def destination(features: dict, tenant: dict | None) -> tuple[int, str]:
    kind = (tenant or {}).get("kind")
    if kind == "personal":
        return 85, f"personal {tenant.get('provider')} account"
    if kind == "external":
        return 65, f"another organisation's {tenant.get('provider')} tenant"
    if kind == "corporate":
        return 0, f"corporate {tenant.get('provider')} tenant"
    if not features.get("external", True):
        return 0, "internal destination"
    cat = str(features.get("app_category") or "")
    if cat == "genai":
        return 55, f"external AI service {features.get('app') or ''}".strip()
    if cat in ("file_sharing", "cloud_storage", "email", "code_hosting", "social_media", "paste"):
        return 50, f"external {cat.replace('_', ' ')} service"
    return 30, "external destination"


def activity(features: dict) -> tuple[int, str]:
    act = str(features.get("activity") or "")
    pts = ACTIVITY_POINTS.get(act, 15 if features.get("bytes_out") else 5)
    why = act or "request"
    bytes_in = float(features.get("bytes_in") or 0)
    if act == "download" and bytes_in >= 100 * 2**20:
        pts, why = 70, "large download (>= 100 MB)"
    bytes_out = float(features.get("bytes_out") or 0)
    if bytes_out >= 50 * 2**20:
        pts, why = max(pts, 70), f"{why}, large upload (>= 50 MB)"
    if features.get("files"):
        pts = min(100, pts + 5)
    return pts, why


class RiskModel:
    def __init__(self, cfg, params: dict | None = None):
        self.cfg = cfg
        self.params = params or {}

    def weights(self) -> dict:
        w = dict(self.cfg.weights)
        w.update(self.params.get("weights") or {})
        return w

    def thresholds(self) -> dict:
        t = {k: getattr(self.cfg, k) for k in ("silent_alert", "coach", "justify", "block")}
        t.update(self.params.get("thresholds") or {})
        return t

    def score(self, comps: dict) -> tuple[int, int]:
        w = self.weights()
        total = sum(w.get(k, 0) for k in comps) or 1.0
        base = sum(w.get(k, 0) * v for k, v in comps.items()) / total
        elevated = sum(1 for v in comps.values() if v >= 60)
        bonus = 5 * max(0, elevated - 2)
        return int(round(min(100, base + bonus))), bonus

    def evaluate(self, comps: dict, why: dict, validated: bool, phase: str, tenant_kind: str = "") -> dict:
        score, bonus = self.score(comps)
        th = self.thresholds()
        level = "none"
        for name in ("silent_alert", "coach", "justify", "block"):
            if score >= th[name]:
                level = name
        indicators = [k for k, v in comps.items() if v >= 50]
        behavioural = max([comps.get(k, 0) for k in BEHAVIOURAL]
                          + ([comps.get("destination", 0)] if tenant_kind in ("personal", "external") else []))
        gated = behavioural < self.cfg.min_behavioral_component
        if level == "block" and len(indicators) < self.cfg.min_indicators_to_block:
            level = "justify"
        high_conf = (validated and comps.get("sensitivity", 0) >= 75
                     and len(indicators) >= self.cfg.min_indicators_to_block + 1)
        would = "none" if gated else level
        applied = would
        if phase == "monitor" and applied != "none":
            applied = "silent_alert"
        elif phase == "coach" and applied == "block" and not (high_conf and self.cfg.coach_allows_high_confidence_block):
            applied = "justify"
        ranked = sorted(comps, key=lambda k: -comps[k] * self.weights().get(k, 0))
        expl = [f"{k} {comps[k]} x{self.weights().get(k, 0):.2f}: {why.get(k, '')}" for k in ranked if comps[k]]
        if bonus:
            expl.append(f"+{bonus} corroboration ({sum(1 for v in comps.values() if v >= 60)} components >= 60)")
        if gated and level != "none":
            expl.append(f"no behavioural or contextual component >= {self.cfg.min_behavioral_component}: "
                        "left to the content policy")
        if applied != would:
            expl.append(f"rollout phase '{phase}' caps the response at {applied} (would be {would})")
        return {"score": score, "level": applied, "would_level": would, "components": comps,
                "indicators": indicators, "high_confidence": high_conf, "explanation": expl,
                "target": TARGET.get(applied), "thresholds": th, "phase": phase}


class CoachingTracker:
    """Effectiveness of coaching: do coached users repeat the same risky action?"""

    def __init__(self, followup_days: int, state: dict | None = None, clock=time.time):
        self.followup = followup_days * 86400
        self.clock = clock
        self._lock = threading.Lock()
        state = state or {}
        self.last: dict[str, float] = state.get("last", {})
        self.counts: dict[str, int] = state.get("counts", {"coached": 0, "repeated": 0, "justified": 0,
                                                           "insufficient": 0})

    def state(self) -> dict:
        with self._lock:
            return {"last": dict(self.last), "counts": dict(self.counts)}

    def coached(self, user: str, signature: str) -> bool:
        """Record a coaching notice; True when it repeats one within the follow-up window."""
        now = self.clock()
        k = f"{user}|{signature}"
        with self._lock:
            prev = self.last.get(k)
            repeated = bool(prev and now - prev <= self.followup)
            self.counts["repeated" if repeated else "coached"] = self.counts.get(
                "repeated" if repeated else "coached", 0) + 1
            self.last[k] = now
            if len(self.last) > 50000:
                for key in sorted(self.last, key=self.last.get)[:10000]:
                    self.last.pop(key)
        return repeated

    def note(self, what: str) -> None:
        with self._lock:
            self.counts[what] = self.counts.get(what, 0) + 1

    def metrics(self) -> dict:
        with self._lock:
            c = dict(self.counts)
        coached = c.get("coached", 0)
        rate = c.get("repeated", 0) / coached if coached else 0.0
        return {**c, "repeat_rate": round(rate, 3),
                "effectiveness": round(max(0.0, 1.0 - rate), 3) if coached else None}
