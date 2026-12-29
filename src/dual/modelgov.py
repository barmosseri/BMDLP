"""Closed-loop model governance for behavioural risk scoring.

Validated outcomes (SOC labels on cases and incidents) are stored with the
risk components the model saw at decision time. From them a *candidate*
model version is calibrated:

* weights: L2-regularised logistic regression (pure Python) of outcome on the
  six risk components; coefficients are clipped to >= 0, bounded to
  [1/max_step, max_step] x the current weights (no runaway drift) and blended
  50/50 with the current weights;
* block threshold: the lowest score whose precision on labelled data meets
  `target_precision` (never below justify + 5).

Each candidate records provenance (label counts, time range, hash of the case
ids used), evaluation on a deterministic 20 % hold-out for current vs
candidate (precision, recall, F1 at the coach threshold) and a bias check
(flag-rate ratio across departments on benign cases). Candidates never take
effect on their own: an administrator activates one (optionally two distinct
approvers), and any earlier version can be re-activated (rollback). Every
step is audited. This is supervised, human-gated calibration - feedback
shapes proposals, not enforcement.
"""

from __future__ import annotations

import hashlib
import math
import threading
import time

COMPONENTS = ("user", "sensitivity", "destination", "activity", "deviation", "context")
POSITIVE = {"true_positive", "false_negative"}
NEGATIVE = {"false_positive", "benign"}


def _score(params: dict, comps: dict) -> float:
    w = params["weights"]
    total = sum(w.get(k, 0) for k in COMPONENTS) or 1.0
    base = sum(w.get(k, 0) * comps.get(k, 0) for k in COMPONENTS) / total
    elevated = sum(1 for k in COMPONENTS if comps.get(k, 0) >= 60)
    return min(100.0, base + 5 * max(0, elevated - 2))


def _metrics(params: dict, rows: list[dict]) -> dict:
    th = params["thresholds"]["coach"]
    tp = fp = fn = tn = 0
    for r in rows:
        flag = _score(params, r["components"]) >= th
        if r["y"] and flag:
            tp += 1
        elif r["y"]:
            fn += 1
        elif flag:
            fp += 1
        else:
            tn += 1
    p = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    return {"n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 3),
            "recall": round(rc, 3), "f1": round(f1, 3)}


def logistic(rows: list[dict], l2: float = 0.05, iters: int = 400, lr: float = 0.5) -> dict:
    coef = {k: 0.0 for k in COMPONENTS}
    bias = 0.0
    n = len(rows)
    for _ in range(iters):
        g = {k: 0.0 for k in COMPONENTS}
        gb = 0.0
        for r in rows:
            z = bias + sum(coef[k] * r["components"].get(k, 0) / 100 for k in COMPONENTS)
            p = 1 / (1 + math.exp(-max(-30, min(30, z))))
            err = p - r["y"]
            gb += err
            for k in COMPONENTS:
                g[k] += err * r["components"].get(k, 0) / 100
        bias -= lr * gb / n
        for k in COMPONENTS:
            coef[k] -= lr * (g[k] / n + l2 * coef[k])
    return {"coef": coef, "bias": bias}


class ModelRegistry:
    def __init__(self, cfg, initial: dict, state: dict | None = None, audit=None, clock=time.time):
        self.cfg = cfg
        self.audit = audit or (lambda *a, **k: None)
        self.clock = clock
        self._lock = threading.RLock()
        state = state or {}
        self.versions: list[dict] = state.get("versions") or [{
            "version": 1, "status": "active", "params": initial, "created": clock(), "created_by": "configuration",
            "provenance": {"source": "configuration defaults"}, "approvals": [], "activated": clock()}]
        self.labels: list[dict] = state.get("labels", [])

    def state(self) -> dict:
        with self._lock:
            return {"versions": self.versions, "labels": self.labels[-50000:]}

    def active(self) -> dict:
        with self._lock:
            return next(v for v in reversed(self.versions) if v["status"] == "active")

    def params(self) -> dict:
        return self.active()["params"]

    # ------------------------------------------------------------ feedback

    def add_label(self, ref: str, label: str, components: dict, department: str = "", source: str = "soc") -> bool:
        if label not in POSITIVE | NEGATIVE | {"inconclusive"} or not components:
            return False
        with self._lock:
            self.labels = [r for r in self.labels if r["ref"] != ref]
            self.labels.append({"ref": ref, "label": label, "y": int(label in POSITIVE),
                                "components": {k: float(components.get(k, 0)) for k in COMPONENTS},
                                "department": department or "", "source": source, "ts": self.clock(),
                                "model_version": self.active()["version"]})
            self.labels = self.labels[-50000:]
        return True

    def label_stats(self) -> dict:
        with self._lock:
            rows = list(self.labels)
        return {"total": len(rows), "positive": sum(r["y"] for r in rows if r["label"] != "inconclusive"),
                "negative": sum(1 for r in rows if r["label"] in NEGATIVE),
                "inconclusive": sum(1 for r in rows if r["label"] == "inconclusive")}

    # ------------------------------------------------------------ calibration

    def calibrate(self, actor: str) -> dict:
        with self._lock:
            rows = [r for r in self.labels if r["label"] != "inconclusive"]
            current = self.active()
        if len(rows) < self.cfg.min_labels:
            raise ValueError(f"need at least {self.cfg.min_labels} labelled outcomes (have {len(rows)})")
        if len({r['y'] for r in rows}) < 2:
            raise ValueError("need both true-positive and false-positive / benign outcomes")
        hold = [r for r in rows if int(hashlib.sha256(r["ref"].encode()).hexdigest(), 16) % 5 == 0]
        train = [r for r in rows if r not in hold] or rows
        fit = logistic(train)
        cur_w = current["params"]["weights"]
        raw = {k: max(0.0, fit["coef"][k]) for k in COMPONENTS}
        total = sum(raw.values())
        weights = {}
        for k in COMPONENTS:
            proposed = raw[k] / total if total else cur_w.get(k, 0)
            lo, hi = cur_w.get(k, 0) / self.cfg.max_step, cur_w.get(k, 0) * self.cfg.max_step
            weights[k] = 0.5 * cur_w.get(k, 0) + 0.5 * min(hi, max(lo, proposed))
        s = sum(weights.values()) or 1.0
        weights = {k: round(v / s, 4) for k, v in weights.items()}
        thresholds = dict(current["params"]["thresholds"])
        cand = {"weights": weights, "thresholds": thresholds}
        scored = sorted(((_score(cand, r["components"]), r["y"]) for r in train), reverse=True)
        for t in range(50, 100):
            flagged = [y for sc, y in scored if sc >= t]
            if flagged and sum(flagged) / len(flagged) >= self.cfg.target_precision:
                thresholds["block"] = max(t, thresholds["justify"] + 5)
                break
        eval_rows = hold or rows
        metrics = {"current": _metrics(current["params"], eval_rows), "candidate": _metrics(cand, eval_rows),
                   "evaluated_on": "hold-out (20%)" if hold else "training data (too few for a hold-out)"}
        bias = self._bias(cand, rows)
        ts = [r["ts"] for r in rows]
        with self._lock:
            version = max(v["version"] for v in self.versions) + 1
            rec = {"version": version, "status": "candidate", "params": cand, "created": self.clock(),
                   "created_by": actor, "approvals": [], "parent": current["version"],
                   "provenance": {"labels": len(rows), "positive": sum(r["y"] for r in rows),
                                  "negative": sum(1 - r["y"] for r in rows), "from": min(ts), "to": max(ts),
                                  "refs_sha256": hashlib.sha256("|".join(sorted(r["ref"] for r in rows)).encode()
                                                                ).hexdigest()[:16],
                                  "method": "L2 logistic regression, bounded + blended"},
                   "fit": {"coef": {k: round(v, 3) for k, v in fit["coef"].items()}, "bias": round(fit["bias"], 3)},
                   "metrics": metrics, "bias_check": bias,
                   "recommendation": "activate" if metrics["candidate"]["f1"] >= metrics["current"]["f1"]
                   and not bias["flagged"] else "review"}
            self.versions.append(rec)
            self._trim()
        self.audit("model_candidate", user=actor, outcome=rec["recommendation"], version=version,
                   labels=len(rows), f1_current=metrics["current"]["f1"], f1_candidate=metrics["candidate"]["f1"])
        return rec

    def _bias(self, params: dict, rows: list[dict]) -> dict:
        by: dict[str, list[int]] = {}
        for r in rows:
            if r["y"] == 0 and r["department"]:
                by.setdefault(r["department"], []).append(int(_score(params, r["components"]) >= params["thresholds"]["coach"]))
        rates = {d: round(sum(v) / len(v), 3) for d, v in by.items() if len(v) >= 5}
        flagged = False
        ratio = None
        if len(rates) >= 2:
            hi, lo = max(rates.values()), min(rates.values())
            ratio = round(hi / lo, 2) if lo else (None if hi == 0 else float("inf"))
            flagged = (ratio is None and hi > 0) or (ratio is not None and ratio > self.cfg.bias_ratio) or (lo == 0 and hi >= 0.2)
        return {"benign_flag_rate_by_department": rates, "ratio": ratio if ratio != float("inf") else "inf",
                "flagged": flagged, "threshold": self.cfg.bias_ratio}

    def _trim(self) -> None:
        keep = self.cfg.max_versions
        if len(self.versions) > keep:
            active = self.active()
            rest = [v for v in self.versions if v is not active][-(keep - 1):]
            self.versions = sorted(rest + [active], key=lambda v: v["version"])

    # ------------------------------------------------------------ approval

    def activate(self, version: int, actor: str, note: str = "") -> dict:
        with self._lock:
            v = next((x for x in self.versions if x["version"] == version), None)
            if v is None or v["status"] in ("active", "rejected"):
                raise KeyError(version)
            rollback = v["status"] == "retired"
            if not rollback:
                if any(a["by"] == actor for a in v["approvals"]):
                    raise ValueError("already approved by this administrator")
                v["approvals"].append({"by": actor, "at": self.clock(), "note": note[:300]})
                if self.cfg.require_distinct_approver and len(v["approvals"]) < 2:
                    v["status"] = "pending_second_approval"
                    self.audit("model_approval", user=actor, outcome="pending", version=version)
                    return dict(v)
            for x in self.versions:
                if x["status"] == "active":
                    x["status"] = "retired"
                    x["retired"] = self.clock()
            v.update(status="active", activated=self.clock(), activated_by=actor)
            out = dict(v)
        self.audit("model_rollback" if rollback else "model_activated", user=actor, outcome="success",
                   version=version, note=note[:300])
        return out

    def reject(self, version: int, actor: str, note: str = "") -> dict:
        with self._lock:
            v = next((x for x in self.versions if x["version"] == version), None)
            if v is None or v["status"] not in ("candidate", "pending_second_approval"):
                raise KeyError(version)
            v.update(status="rejected", rejected_by=actor, note=note[:300])
            out = dict(v)
        self.audit("model_rejected", user=actor, outcome="success", version=version)
        return out

    def listing(self) -> list[dict]:
        with self._lock:
            return [dict(v) for v in reversed(self.versions)]
