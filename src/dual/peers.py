"""Peer-group behavioural analysis (second UEBA layer).

Layer 1 (src/dual/ueba.py) compares a user with their own 30-60 day history.
This layer compares them with comparable colleagues: something a developer
has never done before may be routine for every other developer (not
interesting) - or something nobody in the team does (interesting).

Peer groups, in order of preference (the first with >= min_group_size users):
  1. department + job family (title with seniority words stripped)
  2. department
  3. access-profile cluster: users whose IdP group memberships overlap
     (Jaccard >= access_jaccard) with this user's.

Per user, per feature, the module keeps the day it was last seen in the
rolling window. Features are coarse and privacy-minimised: destination site,
app|activity, tenant kind|provider and data category -> destination kind.
A feature is "rare for the peers" when fewer than `rarity_threshold` of the
group used it in the window. Rarity raises contextual risk; it is not proof.
"""

from __future__ import annotations

import re
import threading
import time

SENIORITY = re.compile(r"\b(senior|sr|junior|jr|lead|principal|staff|associate|assistant|head|chief|intern|"
                       r"trainee|i{1,3}|iv|v|[0-9]+)\b\.?", re.I)


def job_family(title: str) -> str:
    t = SENIORITY.sub(" ", str(title or "").lower())
    t = re.sub(r"[^a-z ]+", " ", t)
    return " ".join(t.split())[:60]


def event_features(ev: dict) -> list[str]:
    """Coarse peer-comparable features of one proxy event (outbound only)."""
    if ev.get("direction") not in (None, "request"):
        return []
    out = []
    site = str(ev.get("site") or "")
    if site:
        out.append(f"site:{site}")
    app = str(ev.get("app") or "")
    act = str(ev.get("activity") or "")
    if app and act:
        out.append(f"app:{app}|{act}")
    tenant = ev.get("tenant") or {}
    if tenant.get("kind") in ("personal", "external"):
        out.append(f"tenant:{tenant['kind']}|{tenant.get('provider', '')}")
    dest_kind = "external" if ev.get("external") else "internal"
    for cat in ev.get("categories") or []:
        out.append(f"flow:{cat}>{dest_kind}" + (f">{app}" if app and dest_kind == "external" else ""))
    return out[:12]


class PeerAnalytics:
    def __init__(self, cfg, state: dict | None = None, clock=time.time):
        self.cfg = cfg
        self.clock = clock
        self._lock = threading.RLock()
        state = state or {}
        self.users: dict[str, dict] = state.get("users", {})  # key -> {"attrs":{}, "f":{feature: day}}

    def state(self) -> dict:
        with self._lock:
            return {"users": self.users}

    def _day(self, ts=None) -> int:
        return int((ts or self.clock()) // 86400)

    def set_attrs(self, key: str, department: str = "", title: str = "", groups=None) -> None:
        if not key:
            return
        with self._lock:
            u = self.users.setdefault(key, {"attrs": {}, "f": {}})
            if department:
                u["attrs"]["dept"] = str(department).lower()[:80]
            if title:
                u["attrs"]["family"] = job_family(title)
            if groups:
                u["attrs"]["groups"] = sorted({str(g).lower()[:80] for g in groups})[:200]

    def observe(self, key: str, features: list[str], ts=None) -> None:
        if not key or not features:
            return
        day = self._day(ts)
        with self._lock:
            u = self.users.setdefault(key, {"attrs": {}, "f": {}})
            for f in features:
                u["f"][f] = day
            if len(u["f"]) > 2000:
                for k in sorted(u["f"], key=u["f"].get)[:500]:
                    u["f"].pop(k)

    def prune(self) -> None:
        cutoff = self._day() - self.cfg.window_days
        with self._lock:
            for u in self.users.values():
                u["f"] = {k: d for k, d in u["f"].items() if d >= cutoff}

    def group_of(self, key: str) -> tuple[str, list[str]]:
        with self._lock:
            me = (self.users.get(key) or {}).get("attrs", {})
            dept, fam, groups = me.get("dept"), me.get("family"), set(me.get("groups") or [])
            peers_by = []
            if dept and fam:
                peers_by.append((f"{dept} / {fam}", [k for k, u in self.users.items()
                                                     if u["attrs"].get("dept") == dept and u["attrs"].get("family") == fam]))
            if dept:
                peers_by.append((dept, [k for k, u in self.users.items() if u["attrs"].get("dept") == dept]))
            if groups:
                members = []
                for k, u in self.users.items():
                    g = set(u["attrs"].get("groups") or [])
                    if g and len(g & groups) / len(g | groups) >= self.cfg.access_jaccard:
                        members.append(k)
                peers_by.append(("access profile", members))
        for name, members in peers_by:
            if len(members) >= self.cfg.min_group_size:
                return name, members
        return "", []

    def assess(self, key: str, features: list[str]) -> dict:
        """Rarity of `features` among `key`'s peers (excluding the user)."""
        name, members = self.group_of(key)
        if not name:
            return {"group": "", "size": 0, "points": 0, "rare": []}
        cutoff = self._day() - self.cfg.window_days
        others = [m for m in members if m != key]
        rare = []
        with self._lock:
            for f in features:
                users = sum(1 for m in others if (self.users[m]["f"].get(f, -1) >= cutoff))
                share = users / len(others) if others else 0.0
                if share < self.cfg.rarity_threshold:
                    rare.append({"feature": f, "peer_share": round(share, 3), "peers_using": users})
        points = min(100, self.cfg.rare_points * len(rare)) if rare else 0
        detail = ""
        if rare:
            detail = (f"{len(rare)} of this transfer's characteristics are used by fewer than "
                      f"{self.cfg.rarity_threshold:.0%} of the {len(others)} peers in '{name}': "
                      + ", ".join(r["feature"] for r in rare[:4]))
        return {"group": name, "size": len(members), "points": points, "rare": rare, "detail": detail}

    def groups(self) -> list[dict]:
        out: dict[str, dict] = {}
        cutoff = self._day() - self.cfg.window_days
        with self._lock:
            for key, u in self.users.items():
                a = u["attrs"]
                name = f"{a.get('dept', '?')} / {a.get('family', '?')}"
                g = out.setdefault(name, {"group": name, "members": 0, "features": {}})
                g["members"] += 1
                for f, d in u["f"].items():
                    if d >= cutoff:
                        g["features"][f] = g["features"].get(f, 0) + 1
        res = []
        for g in out.values():
            top = sorted(g["features"].items(), key=lambda kv: -kv[1])[:8]
            res.append({"group": g["group"], "members": g["members"],
                        "top": [{"feature": f, "share": round(c / g["members"], 2)} for f, c in top]})
        return sorted(res, key=lambda g: -g["members"])
