"""Predictive risk intelligence and what-if policy simulation.

Forecasts
  Weekly counts per (department, dimension) are kept for cfg.weeks weeks:
  apps, app categories, service kinds (translation, file conversion, paste
  sites, personal storage, from cfg.service_kinds), sensitive data classes,
  service kind x data class, anomalies and blocks. forecast() fits a least
  squares trend per series and reports the ones projected to grow by at
  least cfg.min_growth, with the history, trend, R^2-based confidence,
  related sensitive-data evidence and preventive recommendations. Every
  insight is labelled a statistical forecast, never an incident.

Simulation
  A compact, labelled corpus of past decisions (no content) lets an
  administrator replay a proposed rule:
    simulate(spec)  which historical transactions would have changed, known
                    incidents it would have stopped (and missed), labelled and
                    estimated legitimate disruption, affected users by
                    department, breakdowns by department / app / destination /
                    data class / risk level, a Wilson interval for the false
                    positive rate, coverage, how much each condition narrows
                    the rule, a forward projection and the limitations;
    compare(specs)  the same for several candidates side by side, with
                    recommendations (narrower exceptions, softer actions,
                    staged rollout);
    shadow policies evaluated live on new traffic in monitor-only mode.
  Retrospective counts are facts about the corpus; projections are estimates
  and are labelled as such.
"""

from __future__ import annotations

import fnmatch
import hashlib
import math
import threading
import time
import uuid
from collections import Counter, defaultdict

RANK = {"allow": 0, "alert": 1, "warn": 2, "mask": 3, "review": 4, "block": 5}
SEVERITY = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
FORECAST_LABEL = "Statistical forecast, not a confirmed incident"
RECOMMEND = {
    "translation": ["Evaluate an approved enterprise translation service with a data processing agreement",
                    "Coach the department on approved translation workflows",
                    "Consider a CASB rule that holds confidential documents bound for unsanctioned translation sites"],
    "file_conversion": ["Offer an approved internal PDF / document conversion tool",
                        "Consider requiring a justification for uploads to online converters"],
    "paste_sites": ["Review whether paste sites have a business use; consider blocking uploads of sensitive data"],
    "personal_storage": ["Offer an approved large-file transfer service",
                         "Consider tenant restrictions for personal storage"],
    "genai": ["Provide an approved enterprise AI tenant and steer users to it",
              "Enable dynamic redaction for prompts to external AI services"],
    "default": ["Review the trend with the department owner before changing policy",
                "Simulate a targeted rule against history before enforcing it"],
}
SPEC_KEYS = {"name", "action", "classes", "app_categories", "apps", "destinations", "departments",
             "exclude_departments", "min_score", "min_severity", "activities", "external_only", "tenant_kinds",
             "min_bytes", "indicators", "service_kinds"}


def _week(ts: float) -> str:
    return time.strftime("%G-W%V", time.gmtime(ts))


def _weeks_back(now: float, n: int) -> list[str]:
    out = []
    for i in range(n - 1, -1, -1):
        w = _week(now - i * 7 * 86400)
        if w not in out:
            out.append(w)
    return out


def trend(ys: list[float]) -> tuple[float, float, float]:
    """Least squares slope, intercept and R^2 for y over 0..n-1."""
    n = len(ys)
    if n < 2:
        return 0.0, (ys[0] if ys else 0.0), 0.0
    mx, my = (n - 1) / 2, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in range(n))
    sxy = sum((x - mx) * (y - my) for x, y in enumerate(ys))
    slope = sxy / sxx if sxx else 0.0
    icpt = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (icpt + slope * x)) ** 2 for x, y in enumerate(ys))
    return slope, icpt, (1 - ss_res / ss_tot) if ss_tot else 0.0


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def normalise_spec(spec: dict) -> dict:
    unknown = set(spec) - SPEC_KEYS
    if unknown:
        raise ValueError(f"unknown condition(s): {', '.join(sorted(unknown))}")
    out = {"name": str(spec.get("name") or "proposed rule")[:80], "action": str(spec.get("action") or "block")}
    if out["action"] not in RANK or out["action"] == "allow":
        raise ValueError("action must be alert, warn, mask, review or block")
    for k in ("classes", "app_categories", "apps", "destinations", "departments", "exclude_departments",
              "activities", "tenant_kinds", "indicators", "service_kinds"):
        v = spec.get(k) or []
        if isinstance(v, str):
            v = [x.strip() for x in v.split(",")]
        out[k] = [str(x).strip().lower() for x in v if str(x).strip()][:50]
    for k in ("min_score", "min_bytes"):
        out[k] = max(0, int(spec.get(k) or 0))
    sev = str(spec.get("min_severity") or "").upper()
    if sev and sev not in SEVERITY:
        raise ValueError("min_severity must be LOW, MEDIUM, HIGH or CRITICAL")
    out["min_severity"] = sev
    out["external_only"] = bool(spec.get("external_only"))
    if not any(out[k] for k in out if k not in ("name", "action")):
        raise ValueError("a rule needs at least one condition")
    return out


def conditions(spec: dict, r: dict) -> dict[str, bool]:
    """Each active condition of `spec` evaluated on corpus record `r`."""
    c = {}
    if spec["classes"]:
        c["classes"] = bool(set(spec["classes"]) & set(r["classes"]))
    if spec["app_categories"]:
        c["app_categories"] = r["cat"] in spec["app_categories"]
    if spec["apps"]:
        c["apps"] = r["app"].lower() in spec["apps"]
    if spec["destinations"]:
        c["destinations"] = any(fnmatch.fnmatch(r["site"], g) or r["site"].endswith("." + g.lstrip("*.")) for g in spec["destinations"])
    if spec["departments"]:
        c["departments"] = r["dept"].lower() in spec["departments"]
    if spec["exclude_departments"]:
        c["exclude_departments"] = r["dept"].lower() not in spec["exclude_departments"]
    if spec["activities"]:
        c["activities"] = r["activity"] in spec["activities"]
    if spec["tenant_kinds"]:
        c["tenant_kinds"] = r["tenant"] in spec["tenant_kinds"]
    if spec["indicators"]:
        c["indicators"] = bool(set(spec["indicators"]) & set(r["indicators"]))
    if spec["service_kinds"]:
        c["service_kinds"] = r["kind"] in spec["service_kinds"]
    if spec["min_score"]:
        c["min_score"] = r["score"] >= spec["min_score"]
    if spec["min_bytes"]:
        c["min_bytes"] = r["bytes"] >= spec["min_bytes"]
    if spec["min_severity"]:
        c["min_severity"] = r["sev"] >= SEVERITY[spec["min_severity"]]
    if spec["external_only"]:
        c["external_only"] = r["external"]
    return c


class Predictive:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time):
        self.cfg = cfg
        self.clock = clock
        self.audit = audit or (lambda *a, **k: None)
        self._lock = threading.RLock()
        st = state or {}
        self.weeks: dict[str, dict[str, int]] = st.get("weeks", {})
        self.users: dict[str, dict[str, list]] = st.get("users", {})
        self.corpus: list[dict] = st.get("corpus", [])
        self.labels: dict[str, str] = st.get("labels", {})
        self.shadow: list[dict] = st.get("shadow", [])

    def state(self) -> dict:
        with self._lock:
            return {"weeks": self.weeks, "users": self.users, "corpus": self.corpus[-self.cfg.max_corpus:],
                    "labels": dict(list(self.labels.items())[-self.cfg.max_corpus:]), "shadow": self.shadow}

    def service_kind(self, site: str, cat: str) -> str:
        site = (site or "").lower()
        for kind, globs in self.cfg.service_kinds.items():
            if any(fnmatch.fnmatch(site, g) or site == g.lstrip("*.") for g in globs):
                return kind
        return "genai" if cat == "genai" else ""

    # ------------------------------------------------------------ observation

    def observe(self, event: dict, f: dict, external: bool) -> None:
        if event.get("direction") not in (None, "request"):
            return
        b = event.get("behavioral") or {}
        ts = event.get("ts") or self.clock()
        dept = str((event.get("identity") or {}).get("department") or "unknown")
        kind = self.service_kind(f.get("site", ""), f.get("cat", ""))
        classes = list(f.get("classes") or [])
        sevs = [SEVERITY.get(str(x.get("severity") or "").upper(), 0) for x in event.get("findings") or []]
        rec = {"id": event.get("id", ""), "ts": ts, "u": hashlib.sha256(str(event.get("user_key")).encode()).hexdigest()[:10],
               "dept": dept, "app": f.get("app") or "", "cat": f.get("cat") or "", "kind": kind,
               "site": (f.get("site") or "").lower(), "activity": f.get("activity") or "", "external": external,
               "classes": classes, "sev": max(sevs, default=0), "score": int(b.get("score") or 0),
               "level": b.get("level") or "none", "indicators": list(b.get("indicators") or []),
               "action": event.get("action") or "allow", "enforced": bool(event.get("enforced", True)),
               "tenant": str((b.get("tenant") or {}).get("kind") or ""), "bytes": int(f.get("bytes_out") or 0)}
        dims = []
        if external and (rec["app"] or rec["cat"]):
            dims += [f"app:{rec['app']}"] if rec["app"] else []
            dims += [f"cat:{rec['cat']}"] if rec["cat"] and rec["cat"] != "other" else []
        if kind and external:
            dims.append(f"kind:{kind}")
            dims += [f"kind_data:{kind}:{c}" for c in classes]
        if external:
            dims += [f"data:{c}" for c in classes]
        if rec["score"] >= 50:
            dims.append("risk:elevated")
        if rec["action"] in ("block", "review"):
            dims.append("blocked")
        wk = _week(ts)
        with self._lock:
            if classes or rec["score"] or kind or rec["action"] != "allow":
                self.corpus.append(rec)
                if len(self.corpus) > self.cfg.max_corpus * 1.1:
                    self.corpus = self.corpus[-self.cfg.max_corpus:]
            bucket = self.weeks.setdefault(wk, {})
            ubucket = self.users.setdefault(wk, {})
            for d in dims:
                k = f"{dept}|{d}"
                bucket[k] = bucket.get(k, 0) + 1
                us = ubucket.setdefault(k, [])
                if rec["u"] not in us and len(us) < 200:
                    us.append(rec["u"])
            for old in sorted(self.weeks)[:-self.cfg.weeks]:
                self.weeks.pop(old, None)
                self.users.pop(old, None)
            shadows = [s for s in self.shadow if s["status"] == "shadow"]
        for s in shadows:
            self._shadow_eval(s, rec)

    def label(self, event_id: str, label: str) -> None:
        if event_id and label in ("true_positive", "false_positive", "benign", "inconclusive"):
            with self._lock:
                self.labels[event_id] = label

    # ------------------------------------------------------------ forecasting

    def forecast(self, limit: int = 30) -> list[dict]:
        now = self.clock()
        weeks = _weeks_back(now, self.cfg.weeks)
        with self._lock:
            keys = {k for w in weeks for k in self.weeks.get(w, {})}
            series = {k: [self.weeks.get(w, {}).get(k, 0) for w in weeks] for k in keys}
            users = {k: len({u for w in weeks[-4:] for u in self.users.get(w, {}).get(k, [])}) for k in keys}
        out = []
        for key, ys in series.items():
            first = next((i for i, y in enumerate(ys) if y), None)
            if first is None or len(ys) - first < self.cfg.min_weeks:
                continue
            hist = ys[first:]
            if hist[-1] < self.cfg.min_events and max(hist[-2:]) < self.cfg.min_events:
                continue
            slope, icpt, r2 = trend(hist)
            if slope <= 0:
                continue
            n = len(hist)
            base = sum(hist[:max(1, n // 2)]) / max(1, n // 2)
            recent = sum(hist[-3:]) / min(3, n)
            projected = max(0.0, icpt + slope * (n - 1 + self.cfg.horizon_weeks))
            growth = (projected - base) / max(1.0, base)
            if growth < self.cfg.min_growth:
                continue
            dept, dim = key.split("|", 1)
            conf = max(0.0, min(1.0, r2)) * min(1.0, n / 8) * min(1.0, sum(hist) / 40)
            out.append(self._insight(dept, dim, weeks[first:], hist, slope, r2, base, recent, projected, growth,
                                     conf, users.get(key, 0), series))
        out.sort(key=lambda i: (-i["priority"], -i["growth"]))
        return out[:limit]

    def _insight(self, dept, dim, weeks, hist, slope, r2, base, recent, projected, growth, conf, users, series):
        kind = dim.split(":")[1] if dim.startswith(("kind:", "kind_data:")) else ("genai" if dim == "cat:genai" else "")
        related = []
        if dim.startswith("kind:"):
            for k, ys in series.items():
                if k.startswith(f"{dept}|kind_data:{kind}:") and sum(ys[-4:]):
                    related.append({"data_class": k.rsplit(":", 1)[-1], "last_4_weeks": sum(ys[-4:]),
                                    "previous_4_weeks": sum(ys[-8:-4])})
        sensitive = dim.startswith(("data:", "kind_data:")) or bool(related)
        level = "high" if conf >= 0.6 else "medium" if conf >= 0.3 else "low"
        what = {"app": "use of", "cat": "use of", "kind": "use of", "kind_data": "sensitive data sent to",
                "data": "outbound", "risk": "elevated-risk activity", "blocked": "blocked transfers"}[dim.split(":")[0]]
        subject = dim.split(":", 1)[1].replace(":", " / ").replace("_", " ") if ":" in dim else ""
        title = f"Growing {what} {subject} in {dept}".replace("  ", " ").strip()
        impact = ("Confidential information may be leaving through an unmanaged service" if sensitive else
                  "Growing reliance on an unmanaged service; exposure grows if sensitive data follows")
        return {"id": hashlib.sha256(f"{dept}|{dim}".encode()).hexdigest()[:10], "label": FORECAST_LABEL,
                "title": title, "department": dept, "dimension": dim, "service_kind": kind,
                "history": list(zip(weeks, hist)), "trend_per_week": round(slope, 2), "r2": round(r2, 2),
                "baseline_per_week": round(base, 1), "recent_per_week": round(recent, 1),
                "projected_per_week": round(projected, 1), "horizon_weeks": self.cfg.horizon_weeks,
                "growth": round(growth, 2), "confidence": round(conf, 2), "confidence_level": level,
                "users_last_4_weeks": users, "related_sensitive": related, "business_impact": impact,
                "recommendations": RECOMMEND.get(kind) or RECOMMEND["default"],
                "priority": round(conf * (2 if sensitive else 1) * min(3.0, growth), 3),
                "caveats": ["A trend in past counts, not evidence of wrongdoing by any person",
                            "Projection assumes the recent linear trend continues",
                            f"Based on {len(hist)} week(s) of history"]}

    # ------------------------------------------------------------ simulation

    def _matches(self, spec, r) -> tuple[bool, dict]:
        c = conditions(spec, r)
        return all(c.values()), c

    def simulate(self, spec: dict, records: list[dict] | None = None) -> dict:
        spec = normalise_spec(spec)
        with self._lock:
            rows = list(records if records is not None else self.corpus)
            labels = dict(self.labels)
        target = RANK[spec["action"]]
        res = {"spec": spec, "evaluated": len(rows), "matched": 0, "already_at_or_above": 0, "would_change": 0,
               "true_positives_prevented": 0, "true_positives_total": 0, "labelled_legitimate_disrupted": 0,
               "unlabelled_affected": 0}
        by = {k: Counter() for k in ("department", "app", "destination", "data_class", "risk_level")}
        users_by_dept: dict[str, set] = defaultdict(set)
        drop = Counter()
        lab_tp = lab_benign = 0
        weeks_seen = set()
        for r in rows:
            lab = labels.get(r["id"])
            if lab == "true_positive":
                res["true_positives_total"] += 1
            ok, conds = self._matches(spec, r)
            if not ok:
                failed = [k for k, v in conds.items() if not v]
                if len(failed) == 1:
                    drop[failed[0]] += 1
                continue
            res["matched"] += 1
            weeks_seen.add(_week(r["ts"]))
            if lab == "true_positive":
                lab_tp += 1
            elif lab in ("false_positive", "benign"):
                lab_benign += 1
            if RANK.get(r["action"], 0) >= target and r["enforced"]:
                res["already_at_or_above"] += 1
                if lab == "true_positive":
                    res["true_positives_prevented"] += 1
                continue
            res["would_change"] += 1
            if lab == "true_positive":
                res["true_positives_prevented"] += 1
            elif lab in ("false_positive", "benign"):
                res["labelled_legitimate_disrupted"] += 1
            else:
                res["unlabelled_affected"] += 1
            users_by_dept[r["dept"]].add(r["u"])
            by["department"][r["dept"]] += 1
            by["app"][r["app"] or r["cat"] or "?"] += 1
            by["destination"][r["site"]] += 1
            for c in r["classes"] or ["none"]:
                by["data_class"][c] += 1
            by["risk_level"][r["level"]] += 1
        lo, hi = wilson(lab_benign, lab_tp + lab_benign)
        fp_mid = lab_benign / (lab_tp + lab_benign) if (lab_tp + lab_benign) else None
        res["false_positive_rate"] = {"estimate": round(fp_mid, 3) if fp_mid is not None else None,
                                      "low": round(lo, 3), "high": round(hi, 3), "labelled": lab_tp + lab_benign}
        est = res["unlabelled_affected"] * (fp_mid if fp_mid is not None else 0.5)
        res["estimated_legitimate_disrupted"] = round(res["labelled_legitimate_disrupted"] + est, 1)
        res["coverage"] = round(res["true_positives_prevented"] / res["true_positives_total"], 3) \
            if res["true_positives_total"] else None
        res["affected_users_by_department"] = sorted(((d, len(u)) for d, u in users_by_dept.items()),
                                                     key=lambda x: -x[1])
        res["affected_users"] = sum(len(u) for u in users_by_dept.values())
        res["breakdown"] = {k: v.most_common(10) for k, v in by.items()}
        res["condition_sensitivity"] = [{"condition": k, "extra_matches_if_removed": n}
                                        for k, n in drop.most_common()]
        span_weeks = max(1, len(weeks_seen))
        res["projection"] = {"label": "Projection (estimate), assumes past traffic repeats",
                             "would_change_per_week": round(res["would_change"] / span_weeks, 1),
                             "legitimate_disrupted_per_week": round(res["estimated_legitimate_disrupted"] / span_weeks, 1)}
        span = (max((r["ts"] for r in rows), default=0) - min((r["ts"] for r in rows), default=0)) / 86400
        res["retrospective_label"] = f"Retrospective: {len(rows)} recorded decisions over {span:.0f} day(s)"
        res["limitations"] = self._limitations(rows, lab_tp + lab_benign, spec)
        return res

    @staticmethod
    def _limitations(rows, labelled, spec) -> list[str]:
        out = ["Only traffic recorded by this platform is replayed; allowed requests without findings are summarised, "
               "not stored, so rules on clean traffic are under-counted",
               "Users adapt to a new rule; past behaviour is not a prediction of future behaviour"]
        if labelled < 20:
            out.append(f"Only {labelled} labelled outcome(s) in scope: the false-positive estimate is wide")
        if not rows:
            out.append("No history yet: run the platform in monitor mode first")
        if spec["action"] in ("mask",):
            out.append("Masking feasibility depends on the request format and is not replayed")
        return out

    def compare(self, specs: list[dict]) -> dict:
        runs = []
        for s in specs[:6]:
            try:
                runs.append(self.simulate(s))
            except ValueError as e:
                runs.append({"spec": {"name": str(s.get("name") or "rule")}, "error": str(e)})
        ok = [r for r in runs if "error" not in r]
        recs = []
        for r in ok:
            name = r["spec"]["name"]
            fp = r["false_positive_rate"]["estimate"]
            if fp is not None and fp >= 0.3 and r["spec"]["action"] in ("block", "review"):
                recs.append(f"{name}: about {int(fp * 100)}% of labelled matches were legitimate; consider warn or "
                            "justify instead of a hard block")
            if r["affected_users_by_department"] and r["true_positives_prevented"] == 0 and r["would_change"]:
                recs.append(f"{name}: affects users but would have prevented no known incident; narrow it or run it in "
                            "shadow mode first")
            top = r["breakdown"]["department"][:1]
            if top and r["would_change"] and top[0][1] >= 0.5 * r["would_change"] and r["spec"]["departments"] == []:
                recs.append(f"{name}: {top[0][0]} accounts for most of the impact; consider a scoped exception or a "
                            "department-specific rule")
        best = None
        if ok:
            def merit(r):
                return (r["true_positives_prevented"] - 0.5 * r["estimated_legitimate_disrupted"], -r["would_change"])
            best = max(ok, key=merit)["spec"]["name"]
            recs.append(f"Best balance on history: {best}. Stage it: shadow (monitor-only) first, then coach, then enforce")
        return {"runs": runs, "best": best, "recommendations": recs}

    # ------------------------------------------------------------ shadow mode

    def add_shadow(self, spec: dict, actor: str) -> dict:
        spec = normalise_spec(spec)
        with self._lock:
            active = [s for s in self.shadow if s["status"] == "shadow"]
            if len(active) >= self.cfg.max_shadow_policies:
                raise ValueError("too many shadow policies; retire one first")
            s = {"id": "shd-" + uuid.uuid4().hex[:8], "spec": spec, "created": self.clock(), "by": actor,
                 "status": "shadow", "stats": {"evaluated": 0, "matched": 0, "would_change": 0, "by_department": {}}}
            self.shadow.append(s)
        self.audit("policy_shadow_started", user=actor, outcome=spec["name"], shadow=s["id"])
        return s

    def retire_shadow(self, sid: str, actor: str) -> None:
        with self._lock:
            s = next((x for x in self.shadow if x["id"] == sid and x["status"] == "shadow"), None)
            if s is None:
                raise ValueError("no active shadow policy with this id")
            s["status"], s["retired"], s["retired_by"] = "retired", self.clock(), actor
        self.audit("policy_shadow_retired", user=actor, outcome=s["spec"]["name"], shadow=sid,
                   matched=s["stats"]["matched"])

    def _shadow_eval(self, s: dict, r: dict) -> None:
        ok, _ = self._matches(s["spec"], r)
        with self._lock:
            st = s["stats"]
            st["evaluated"] += 1
            if ok:
                st["matched"] += 1
                if not (RANK.get(r["action"], 0) >= RANK[s["spec"]["action"]] and r["enforced"]):
                    st["would_change"] += 1
                    st["by_department"][r["dept"]] = st["by_department"].get(r["dept"], 0) + 1

    def stats(self) -> dict:
        with self._lock:
            return {"corpus": len(self.corpus), "labels": len(self.labels), "weeks": len(self.weeks),
                    "shadow": sum(1 for s in self.shadow if s["status"] == "shadow")}
