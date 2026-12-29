"""Organisational knowledge graph and legitimate collaboration mapping.

A bounded, continuously updated graph of who works with whom:

  nodes   user:<key>  dept:<name>  org:<registrable domain>  app:<name>
          account:<crm account>
  edges   (a, relation, b) with count, first / last seen and the sources
          that asserted it: "traffic" (allowed outbound transfers seen by
          the proxy), "crm", "email", "collaboration", "identity", "approved"

Sources: proxy events (observe), and authorised feeds through the context
API (ingest): CRM accounts (customer / supplier / partner, account owner and
team), email security metadata (who corresponds with which domains),
collaboration tools (shared spaces with external domains) and identity
(department membership).

relationship(user, dept, site) turns this into a bounded, explainable signal
for the risk model's destination component:
  - credit when the user, their department or the organisation has an
    established relationship with the destination organisation, more when an
    authoritative source (CRM, email security, an analyst-approved partner)
    asserts it than when it was only observed in traffic;
  - points when sensitive data goes to an organisation never seen before,
    or to one an analyst rejected.
Credit never removes a sensitivity finding and never applies when evasion
indicators are present (the hub enforces both).

New relationships are not learned silently into trust: frequently used,
unverified organisations surface as *candidates*; an analyst proposes,
approves or rejects them (optionally four-eyes), and every step is audited.
"""

from __future__ import annotations

import fnmatch
import threading
import time
from collections import Counter

AUTHORITATIVE = ("crm", "email", "collaboration", "approved", "identity")
KINDS = ("customer", "supplier", "partner", "affiliate", "other")
_TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.il", "org.il",
              "ac.il", "gov.il", "com.br", "co.in", "co.nz", "com.mx", "co.za", "com.sg", "com.tr", "com.cn"}


def org_of(host: str) -> str:
    """Registrable domain of a host or e-mail domain ("eu.acme.co.uk" -> "acme.co.uk")."""
    host = (host or "").strip().lower().rstrip(".").rsplit("@", 1)[-1].split(":", 1)[0]
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class KnowledgeGraph:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time, internal_domains=()):
        self.cfg = cfg
        self.clock = clock
        self.audit = audit or (lambda *a, **k: None)
        self.internal = {org_of(d) for d in internal_domains if d}
        self._lock = threading.RLock()
        self.version = 0  # bumped whenever the partner set changes (dashboard caches key on it)
        st = state or {}
        self.nodes: dict[str, dict] = st.get("nodes", {})
        self.edges: dict[str, dict] = st.get("edges", {})
        self.partners: dict[str, dict] = st.get("partners", {})
        # org -> users with any edge to it (index for the org-wide signal).
        self._org_users: dict[str, set] = {}
        for k in self.edges:
            a, _rel, b = k.split("|", 2)
            if a.startswith("user:") and b.startswith("org:"):
                self._org_users.setdefault(b[4:], set()).add(a)

    def state(self) -> dict:
        with self._lock:
            return {"nodes": self.nodes, "edges": self.edges, "partners": self.partners}

    # ------------------------------------------------------------ building

    def _node(self, nid: str, kind: str, label: str = "", ts: float | None = None, **attrs) -> None:
        ts = ts or self.clock()
        n = self.nodes.get(nid)
        if n is None:
            n = self.nodes[nid] = {"kind": kind, "label": label or nid.split(":", 1)[-1], "first": ts, "last": ts}
        n["last"] = max(n["last"], ts)
        for k, v in attrs.items():
            if v:
                n[k] = v

    def _edge(self, a: str, rel: str, b: str, source: str, ts: float | None = None, n: int = 1) -> None:
        ts = ts or self.clock()
        key = f"{a}|{rel}|{b}"
        e = self.edges.get(key)
        if e is None:
            e = self.edges[key] = {"n": 0, "first": ts, "last": ts, "sources": [], "days": []}
        e["n"] += n
        e["first"] = min(e["first"], ts)
        e["last"] = max(e["last"], ts)
        if source not in e["sources"]:
            e["sources"].append(source)
        if a.startswith("user:") and b.startswith("org:"):
            self._org_users.setdefault(b[4:], set()).add(a)
        day = int(ts // 86400)
        if day not in e["days"]:
            e["days"] = (e["days"] + [day])[-60:]
        self._bound()

    def _bound(self) -> None:
        if len(self.edges) > self.cfg.max_edges:
            drop = sorted(self.edges, key=lambda k: self.edges[k]["last"])[: len(self.edges) // 10]
            for k in drop:
                self.edges.pop(k)
        if len(self.nodes) > self.cfg.max_nodes:
            drop = sorted((k for k in self.nodes if not k.startswith("dept:")),
                          key=lambda k: self.nodes[k]["last"])[: len(self.nodes) // 10]
            for k in drop:
                self.nodes.pop(k)

    def observe(self, event: dict, f: dict, external: bool) -> None:
        """An outbound proxy event. Only transfers that actually happened
        (not blocked / held) build relationships."""
        key = event.get("user_key") or ""
        if not key or event.get("direction") not in (None, "request"):
            return
        ts = event.get("ts") or self.clock()
        dept = str((event.get("identity") or {}).get("department") or "")
        app = f.get("app") or ""
        with self._lock:
            self._node(f"user:{key}", "user", event.get("user") or key, ts, department=dept)
            if dept:
                self._node(f"dept:{dept.lower()}", "dept", dept, ts)
                self._edge(f"user:{key}", "member_of", f"dept:{dept.lower()}", "traffic", ts)
            if app:
                self._node(f"app:{app}", "app", app, ts, category=event.get("app_category") or "")
                self._edge(f"user:{key}", "uses", f"app:{app}", "traffic", ts)
            if not external or event.get("action") in ("block", "review") or event.get("held"):
                return
            org = org_of(f.get("site") or event.get("destination") or "")
            if not org or org in self.internal:
                return
            sensitive = bool(event.get("findings"))
            self._node(f"org:{org}", "org", org, ts)
            rel = "sent_sensitive_to" if sensitive else "sent_to"
            self._edge(f"user:{key}", rel, f"org:{org}", "traffic", ts)
            if dept:
                self._edge(f"dept:{dept.lower()}", rel, f"org:{org}", "traffic", ts)

    def ingest(self, source: str, records: list[dict], actor: str = "system") -> int:
        """Authorised context feeds. Returns the number of records applied."""
        n = 0
        now = self.clock()
        with self._lock:
            for r in records:
                ts = float(r.get("ts") or now)
                if source == "crm":
                    org = org_of(r.get("domain") or "")
                    if not org:
                        continue
                    kind = r.get("kind") if r.get("kind") in KINDS else "customer"
                    name = str(r.get("account") or org)[:120]
                    self._node(f"org:{org}", "org", org, ts, name=name)
                    self._node(f"account:{name.lower()}", "account", name, ts, relationship=kind)
                    self._edge(f"account:{name.lower()}", "domain", f"org:{org}", "crm", ts)
                    p = self.partners.get(org)
                    if not p or p["status"] != "rejected":
                        self.partners[org] = {**(p or {}), "org": org, "name": name, "kind": kind,
                                              "status": "verified", "source": "crm", "updated": ts}
                        self.version += 1
                    if r.get("owner"):
                        self._edge(f"user:{_ukey(r['owner'])}", "owns_account", f"org:{org}", "crm", ts)
                    if r.get("team"):
                        self._edge(f"dept:{str(r['team']).lower()}", "serves", f"org:{org}", "crm", ts)
                elif source in ("email", "collaboration"):
                    org = org_of(r.get("domain") or r.get("external") or "")
                    user = _ukey(r.get("user"))
                    if not org or not user or org in self.internal:
                        continue
                    self._node(f"org:{org}", "org", org, ts)
                    rel = "corresponds_with" if source == "email" else "collaborates_with"
                    self._edge(f"user:{user}", rel, f"org:{org}", source, ts, max(1, int(r.get("count") or 1)))
                    if r.get("department"):
                        self._edge(f"dept:{str(r['department']).lower()}", rel, f"org:{org}", source, ts)
                elif source == "identity":
                    user, dept = _ukey(r.get("user")), str(r.get("department") or "")
                    if user and dept:
                        self._node(f"user:{user}", "user", user, ts, department=dept)
                        self._node(f"dept:{dept.lower()}", "dept", dept, ts)
                        self._edge(f"user:{user}", "member_of", f"dept:{dept.lower()}", "identity", ts)
                else:
                    continue
                n += 1
        if n:
            self.audit("graph_ingest", user=actor, outcome=source, records=n)
        return n

    # ------------------------------------------------------------ assessment

    def _established(self, e: dict | None, now: float) -> float:
        """0..1 strength of an edge; observed-only edges need repetition over time."""
        if not e:
            return 0.0
        auth = any(s in AUTHORITATIVE for s in e["sources"])
        if auth:
            return 1.0
        span_days = (now - e["first"]) / 86400
        if e["n"] >= self.cfg.min_interactions and span_days >= self.cfg.min_days and len(e["days"]) >= 2:
            return self.cfg.observed_credit_factor
        return 0.0

    def relationship(self, user_key: str, dept: str, site: str, sensitive: bool, catalogued: bool = False) -> dict:
        """Relationship context for a transfer to ``site``. ``catalogued``
        destinations (known cloud apps) are already scored by CASB and
        destination risk, so "unknown organisation" points apply only to
        business counterparts."""
        org = org_of(site)
        out = {"org": org, "credit": 0, "points": 0, "basis": [], "known": False}
        if not org or org in self.internal:
            return out
        now = self.clock()
        with self._lock:
            p = self.partners.get(org)
            if p and p["status"] == "rejected":
                out["points"] = self.cfg.rejected_points
                out["basis"].append(f"{org} was rejected as a business relationship by {p.get('decided_by', 'an analyst')}")
                return out
            ue = max((self._established(self.edges.get(f"user:{user_key}|{r}|org:{org}"), now)
                      for r in ("sent_to", "sent_sensitive_to", "corresponds_with", "collaborates_with",
                                "owns_account")), default=0.0)
            de = max((self._established(self.edges.get(f"dept:{dept.lower()}|{r}|org:{org}"), now)
                      for r in ("sent_to", "sent_sensitive_to", "corresponds_with", "collaborates_with", "serves")),
                     default=0.0) if dept else 0.0
            orgwide = len(self._org_users.get(org, ()))
            seen = f"org:{org}" in self.nodes
        credit = 0.0
        if p and p["status"] in ("verified", "approved"):
            credit += self.cfg.partner_credit * (1.0 if (ue or de) else 0.5)
            out["basis"].append(f"verified {p.get('kind', 'partner')} {p.get('name') or org} ({p.get('source')})")
        if ue:
            credit += self.cfg.user_credit * ue
            out["basis"].append(f"established user relationship with {org}")
        if de:
            credit += self.cfg.department_credit * de
            out["basis"].append(f"{dept} routinely works with {org}")
        if not credit and orgwide >= 3:
            credit += 5
            out["basis"].append(f"{orgwide} colleagues have exchanged data with {org}")
        out["credit"] = int(min(self.cfg.max_credit, credit))
        out["known"] = bool(out["credit"])
        if not out["credit"] and sensitive and not catalogued:
            out["points"] = self.cfg.new_destination_points if not seen else self.cfg.new_destination_points // 2
            out["basis"].append(f"no established relationship with {org}" + ("" if seen else " (first time seen)"))
        return out

    # ------------------------------------------------------------ relationship workflow

    def candidates(self, limit: int = 50) -> list[dict]:
        """Unverified external organisations that many people exchange data
        with: proposals for an analyst, never automatic trust."""
        users, events, sens = Counter(), Counter(), Counter()
        with self._lock:
            for k, e in self.edges.items():
                a, rel, b = k.split("|", 2)
                if not b.startswith("org:") or not a.startswith("user:"):
                    continue
                org = b[4:]
                if org in self.partners:
                    continue
                users[org] += 1
                events[org] += e["n"]
                if rel == "sent_sensitive_to":
                    sens[org] += e["n"]
        out = [{"org": o, "users": users[o], "events": events[o], "sensitive_events": sens[o]}
               for o in users if users[o] >= self.cfg.candidate_min_users and events[o] >= self.cfg.candidate_min_events]
        return sorted(out, key=lambda r: (-r["users"], -r["events"]))[:limit]

    def propose(self, org: str, kind: str, name: str, actor: str, reason: str = "") -> dict:
        org = org_of(org)
        if not org or org in self.internal:
            raise ValueError("enter an external domain")
        if kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}")
        with self._lock:
            cur = self.partners.get(org)
            if cur and cur["status"] in ("verified", "approved"):
                raise ValueError(f"{org} is already a verified relationship")
            rec = {"org": org, "name": name[:120] or org, "kind": kind, "status": "proposed", "source": "approved",
                   "proposed_by": actor, "reason": reason[:300], "updated": self.clock()}
            self.partners[org] = rec
            self.version += 1
        self.audit("relationship_proposed", user=actor, outcome=kind, org=org, reason=reason[:300])
        return rec

    def decide(self, org: str, approve: bool, actor: str, note: str = "") -> dict:
        org = org_of(org)
        with self._lock:
            rec = self.partners.get(org)
            if not rec or rec["status"] not in ("proposed",):
                raise ValueError("no proposal waiting for this domain")
            if approve and self.cfg.require_distinct_approver and rec.get("proposed_by") == actor:
                raise ValueError("a different analyst must approve this relationship (four-eyes)")
            rec.update(status="approved" if approve else "rejected", decided_by=actor, note=note[:300],
                       updated=self.clock())
            self.version += 1
        self.audit("relationship_" + ("approved" if approve else "rejected"), user=actor, outcome=org, note=note[:300])
        return rec

    def revoke(self, org: str, actor: str, note: str = "") -> None:
        org = org_of(org)
        with self._lock:
            if self.partners.pop(org, None) is None:
                raise ValueError("unknown relationship")
            self.version += 1
        self.audit("relationship_revoked", user=actor, outcome=org, note=note[:300])

    # ------------------------------------------------------------ views

    def neighbours(self, nid: str, limit: int = 50) -> list[dict]:
        out = []
        with self._lock:
            for k, e in self.edges.items():
                a, rel, b = k.split("|", 2)
                if nid in (a, b):
                    out.append({"from": a, "relation": rel, "to": b, "n": e["n"], "first": e["first"],
                                "last": e["last"], "sources": list(e["sources"])})
        return sorted(out, key=lambda r: -r["n"])[:limit]

    def find(self, query: str, limit: int = 30) -> list[dict]:
        q = query.strip().lower()
        with self._lock:
            hits = [{"id": k, **{x: v for x, v in n.items() if x in ("kind", "label", "first", "last", "department")}}
                    for k, n in self.nodes.items() if q and (q in k.lower() or q in str(n.get("label", "")).lower())]
        return sorted(hits, key=lambda r: -r["last"])[:limit]

    def stats(self) -> dict:
        with self._lock:
            kinds = Counter(n["kind"] for n in self.nodes.values())
            status = Counter(p["status"] for p in self.partners.values())
            return {"nodes": len(self.nodes), "edges": len(self.edges), "kinds": dict(kinds),
                    "partners": dict(status)}

    def partner_list(self) -> list[dict]:
        with self._lock:
            return sorted((dict(p) for p in self.partners.values()), key=lambda p: (p["status"] != "proposed", p["org"]))


def _ukey(user) -> str:
    """Feed user names to the proxy's profile key (recording.user_key)."""
    u = str(user or "").strip().lower()
    return u if not u or u.startswith(("u:", "ip:")) else "u:" + u


def host_matches(host: str, globs) -> bool:
    host = (host or "").lower()
    return any(fnmatch.fnmatch(host, g.lower()) or (g.startswith("*.") and host == g[2:].lower()) for g in globs)
