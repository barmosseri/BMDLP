"""Shadow data discovery: sensitive information categories no policy covers yet.

Worker side (`extract`): cheap, local NLP over the text of outbound content -
project / initiative / codename phrases ("Project Bluefin", "Operation Nightjar"),
ALL-CAPS or TitleCase codenames near confidentiality markers ("confidential",
"internal only", "do not distribute"), and a MinHash signature of the text
(5-word shingles) for document similarity. Only those terms, hashed
signatures and metadata leave the worker - never the content.

Hub side (`Discovery`): counts each term per event, user (pseudonym),
destination and decision; clusters near-duplicate documents (MinHash Jaccard
>= `similarity`) into collections; drops terms already covered (code names,
custom rules, ignore list). When a term or collection recurs (>=
`min_occurrences` events, >= `min_users` users) it becomes a discovery
insight: evidence, exposure assessment, confidence and a proposed
classification rule. A human must approve before anything is enforced.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
import zlib

PROJECT = re.compile(r"\b(?:[Pp]roject|[Oo]peration|[Cc]ode ?name|[Ii]nitiative|[Pp]rogram(?:me)?)[\s:\"']+"
                     r"([A-Z][A-Za-z0-9]{2,20}(?:[ -][A-Z][A-Za-z0-9]{2,20})?)")
MARKER = re.compile(r"\b(confidential|internal only|internal use|do not (?:distribute|share|forward)|restricted|"
                    r"proprietary|under nda|nda|secret|embargoed|not for distribution|privileged)\b", re.I)
CODEWORD = re.compile(r"\b([A-Z]{4,15}|[A-Z][a-z]+[A-Z][A-Za-z]+)\b")
STOP = {"CONFIDENTIAL", "INTERNAL", "RESTRICTED", "PROPRIETARY", "SECRET", "PRIVILEGED", "DRAFT", "FINAL", "NOTE",
        "TODO", "FIXME", "HTTP", "HTTPS", "JSON", "HTML", "UTF", "NULL", "TRUE", "FALSE", "NONE", "PDF", "DOCX",
        "XLSX", "PPTX", "UUID", "SHA256", "AES", "TLS", "SSL", "API", "URL", "USA", "EMEA", "APAC", "CEO", "CFO",
        "CTO", "COO", "NDA", "GDPR", "HIPAA", "PCI", "ISO", "SOC", "IT", "HR", "THE", "AND", "FOR", "WITH",
        "THIS", "THAT", "FROM", "ONLY", "DISTRIBUTION", "COMPANY", "PAGE", "TABLE", "FIGURE", "WARNING",
        "IMPORTANT", "ATTENTION", "SUBJECT", "JavaScript", "TypeScript", "GitHub", "LinkedIn", "PowerPoint",
        "OneDrive", "SharePoint", "YouTube", "iPhone", "MacBook", "PayPal", "WhatsApp", "ChatGPT", "OpenAI"}
PERMS = 64
_P = (1 << 61) - 1
_SEEDS = [(int.from_bytes(hashlib.sha256(f"a{i}".encode()).digest()[:7], "big") | 1,
           int.from_bytes(hashlib.sha256(f"b{i}".encode()).digest()[:7], "big")) for i in range(PERMS)]


def minhash(text: str, k: int = 5) -> list[int] | None:
    words = re.findall(r"\w+", text.lower())
    if len(words) < k + 10:
        return None
    shingles = {zlib.crc32(" ".join(words[i:i + k]).encode()) for i in range(0, len(words) - k + 1)}
    return [min((a * s + b) % _P for s in shingles) for a, b in _SEEDS]


def similarity(x: list[int], y: list[int]) -> float:
    return sum(1 for a, b in zip(x, y) if a == b) / PERMS if x and y else 0.0


def extract(texts: list[str], limit: int = 200000) -> dict:
    """Candidate terms and a document signature from outbound text."""
    text = "\n".join(t for t in texts if t)[:limit]
    if len(text) < 40:
        return {"terms": [], "signature": None, "marked": False}
    terms: dict[str, dict] = {}
    for m in PROJECT.finditer(text):
        name = m.group(1).strip()
        if name.upper() not in STOP:
            terms.setdefault(name.lower(), {"term": name, "kind": "project", "marked": False})
    marked = False
    for m in MARKER.finditer(text):
        marked = True
        window = text[max(0, m.start() - 120): m.end() + 120]
        for w in CODEWORD.findall(window):
            if w.upper() in STOP or w in STOP or len(set(w.lower())) < 3:
                continue
            terms.setdefault(w.lower(), {"term": w, "kind": "marked_term", "marked": True})
    for t in terms.values():
        if t["kind"] == "project":
            t["marked"] = marked
    return {"terms": list(terms.values())[:30], "signature": minhash(text), "marked": marked}


class Discovery:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time, covered=lambda: set()):
        self.cfg = cfg
        self.audit = audit or (lambda *a, **k: None)
        self.clock = clock
        self.covered = covered  # -> set of lower-case terms already detected by policy
        self._lock = threading.RLock()
        state = state or {}
        self.terms: dict[str, dict] = state.get("terms", {})
        self.collections: list[dict] = state.get("collections", [])
        self.decisions: dict[str, dict] = state.get("decisions", {})

    def state(self) -> dict:
        with self._lock:
            return {"terms": self.terms, "collections": self.collections, "decisions": self.decisions}

    @staticmethod
    def _uid(user_key: str) -> str:
        return hashlib.sha256(user_key.encode()).hexdigest()[:10]

    def observe(self, found: dict, meta: dict) -> None:
        if not found or (not found.get("terms") and not found.get("signature")):
            return
        now = meta.get("ts") or self.clock()
        uid = self._uid(meta.get("user_key") or "")
        dest = str(meta.get("app") or meta.get("destination") or "?")[:80]
        external = bool(meta.get("external", True))
        allowed = meta.get("action") in ("allow", "alert", None)
        ignore = {t.lower() for t in self.cfg.ignore_terms}
        with self._lock:
            for t in found.get("terms") or []:
                key = t["term"].lower()
                if key in ignore:
                    continue
                rec = self.terms.setdefault(key, {"term": t["term"], "kind": t["kind"], "count": 0, "users": {},
                                                  "destinations": {}, "external": 0, "allowed_external": 0,
                                                  "marked": 0, "first": now, "last": now, "events": []})
                rec["count"] += 1
                rec["users"][uid] = now
                rec["destinations"][dest] = rec["destinations"].get(dest, 0) + 1
                rec["external"] += int(external)
                rec["allowed_external"] += int(external and allowed)
                rec["marked"] += int(bool(t.get("marked")))
                rec["last"] = now
                if meta.get("event_id"):
                    rec["events"] = (rec["events"] + [meta["event_id"]])[-10:]
            sig = found.get("signature")
            if sig:
                best, score = None, 0.0
                for c in self.collections:
                    s = similarity(sig, c["signature"])
                    if s > score:
                        best, score = c, s
                if best is None or score < self.cfg.similarity:
                    best = {"id": "col-" + hashlib.sha256(str(sig[:8]).encode()).hexdigest()[:8], "signature": sig,
                            "count": 0, "users": {}, "destinations": {}, "external": 0, "allowed_external": 0,
                            "marked": 0, "terms": {}, "first": now, "last": now, "events": []}
                    self.collections.append(best)
                best["count"] += 1
                best["users"][uid] = now
                best["destinations"][dest] = best["destinations"].get(dest, 0) + 1
                best["external"] += int(external)
                best["allowed_external"] += int(external and allowed)
                best["marked"] += int(bool(found.get("marked")))
                best["last"] = now
                for t in found.get("terms") or []:
                    best["terms"][t["term"]] = best["terms"].get(t["term"], 0) + 1
                if meta.get("event_id"):
                    best["events"] = (best["events"] + [meta["event_id"]])[-10:]
            self._prune(now)

    def _prune(self, now: float) -> None:
        cutoff = now - self.cfg.retention_days * 86400
        if len(self.terms) > self.cfg.max_terms:
            for k in sorted(self.terms, key=lambda k: (self.terms[k]["count"], self.terms[k]["last"]))[
                    : len(self.terms) - self.cfg.max_terms]:
                self.terms.pop(k)
        self.terms = {k: v for k, v in self.terms.items() if v["last"] >= cutoff}
        self.collections = [c for c in self.collections if c["last"] >= cutoff][-2000:]

    @staticmethod
    def _exposure(rec: dict) -> tuple[str, str]:
        if rec["allowed_external"] >= 3:
            return "high", f"{rec['allowed_external']} external transfers were not stopped"
        if rec["external"]:
            return "medium", f"{rec['external']} external transfers ({rec['external'] - rec['allowed_external']} stopped)"
        return "low", "seen only internally"

    def insights(self) -> list[dict]:
        covered = {c.lower() for c in self.covered()}
        out = []
        with self._lock:
            for key, rec in self.terms.items():
                if key in covered or len(rec["users"]) < self.cfg.min_users or rec["count"] < self.cfg.min_occurrences:
                    continue
                iid = "term-" + hashlib.sha256(key.encode()).hexdigest()[:10]
                level, why = self._exposure(rec)
                conf = min(0.95, 0.35 + 0.1 * min(4, len(rec["users"])) + 0.2 * (rec["marked"] / rec["count"])
                           + (0.1 if rec["kind"] == "project" else 0))
                out.append({"id": iid, "kind": "term", "term": rec["term"], "category": rec["kind"],
                            "occurrences": rec["count"], "users": len(rec["users"]),
                            "destinations": sorted(rec["destinations"].items(), key=lambda kv: -kv[1])[:6],
                            "exposure": level, "exposure_detail": why,
                            "marked_share": round(rec["marked"] / rec["count"], 2), "confidence": round(conf, 2),
                            "first": rec["first"], "last": rec["last"], "sample_events": rec["events"][-5:],
                            "proposal": {"type": "code_name", "value": rec["term"],
                                         "description": f"Add '{rec['term']}' as a confidential project name "
                                                        "(PROJECT_CODENAME detection, category CONFIDENTIAL)"},
                            "status": self.decisions.get(iid, {}).get("status", "proposed")})
            for c in self.collections:
                if len(c["users"]) < self.cfg.min_users or c["count"] < self.cfg.min_occurrences:
                    continue
                level, why = self._exposure(c)
                top = sorted(c["terms"].items(), key=lambda kv: -kv[1])[:5]
                conf = min(0.9, 0.3 + 0.1 * min(4, len(c["users"])) + 0.3 * (c["marked"] / c["count"]))
                out.append({"id": c["id"], "kind": "collection", "term": ", ".join(t for t, _ in top) or "(untitled)",
                            "category": "document_collection", "occurrences": c["count"], "users": len(c["users"]),
                            "destinations": sorted(c["destinations"].items(), key=lambda kv: -kv[1])[:6],
                            "exposure": level, "exposure_detail": why,
                            "marked_share": round(c["marked"] / c["count"], 2), "confidence": round(conf, 2),
                            "first": c["first"], "last": c["last"], "sample_events": c["events"][-5:],
                            "proposal": {"type": "index_documents",
                                         "description": "Index a representative document of this collection "
                                                        "(Indexed Document Matching) and classify it CONFIDENTIAL; "
                                                        "sample events listed"},
                            "status": self.decisions.get(c["id"], {}).get("status", "proposed")})
        return sorted(out, key=lambda i: (i["status"] != "proposed", -i["confidence"], -i["occurrences"]))

    def decide(self, iid: str, status: str, actor: str, note: str = "") -> dict:
        if status not in ("approved", "rejected", "ignored"):
            raise ValueError("status must be approved, rejected or ignored")
        ins = next((i for i in self.insights() if i["id"] == iid), None)
        if ins is None:
            raise KeyError(iid)
        with self._lock:
            self.decisions[iid] = {"status": status, "by": actor, "at": self.clock(), "note": note[:300],
                                   "term": ins["term"]}
        self.audit("discovery_decision", user=actor, outcome=status, insight=iid, term=ins["term"][:80],
                   note=note[:300])
        return {**ins, "status": status}
