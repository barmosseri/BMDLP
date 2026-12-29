"""Data lineage and provenance.

Keeps a bounded provenance record per tracked document: where it originated
(CRM, HR, finance, source-code or document repository), its names over time,
content hashes and a MinHash signature of its text, classification labels,
and a chain of events (created / accessed / downloaded / renamed / modified /
uploaded / transferred) from two kinds of telemetry:

  - the proxy itself: a download from an origin system starts a record
    (observe_download); a later upload of the same or a similar file
    continues it (match + record_transfer);
  - repository audit logs fed through the context API (ingest), e.g.
    SharePoint, Google Drive, GitHub or CRM export audit events.

A renamed copy keeps its lineage (same SHA-256); a modified or converted
copy is matched by MinHash similarity of its extracted text (Locality
Sensitive Hashing bands keep the lookup sub-linear), so "customers.xlsx"
exported from Salesforce, renamed "notes.csv", edited and uploaded to a
personal drive is recognised as CRM data, not an unrelated file.

Only hashes, signatures, names and event metadata are stored, never content.
"""

from __future__ import annotations

import hashlib
import threading
import time

from src.dual import discovery
from src.dual.knowledge_graph import host_matches

BANDS, ROWS = 16, 4  # 64 MinHash values


def _bands(sig: list[int]) -> list[str]:
    return [f"{b}:" + hashlib.blake2s(str(sig[b * ROWS:(b + 1) * ROWS]).encode(), digest_size=6).hexdigest()
            for b in range(BANDS)] if sig and len(sig) >= BANDS * ROWS else []


class Lineage:
    def __init__(self, cfg, state: dict | None = None, audit=None, clock=time.time):
        self.cfg = cfg
        self.clock = clock
        self.audit = audit or (lambda *a, **k: None)
        self._lock = threading.RLock()
        self.docs: dict[str, dict] = (state or {}).get("docs", {})
        self._reindex()

    def _reindex(self) -> None:
        self._sha: dict[str, str] = {}
        self._band: dict[str, set] = {}
        self._path: dict[str, str] = {}
        for did, d in self.docs.items():
            self._index(did, d)

    def _index(self, did: str, d: dict) -> None:
        for h in d.get("sha", []):
            self._sha[h] = did
        for b in _bands(d.get("sig") or []):
            self._band.setdefault(b, set()).add(did)
        if d.get("path"):
            self._path[d["path"]] = did

    def state(self) -> dict:
        with self._lock:
            return {"docs": self.docs}

    def origin_of(self, host: str) -> str:
        for glob, system in self.cfg.origins.items():
            if host_matches(host, [glob]):
                return system
        return ""

    # ------------------------------------------------------------ recording

    def _new(self, origin: str, source: str, name: str, ts: float, path: str = "", **attrs) -> tuple[str, dict]:
        did = "doc-" + hashlib.sha256(f"{origin}|{source}|{path or name}|{ts}".encode()).hexdigest()[:12]
        d = {"id": did, "origin": origin, "source": source, "path": path, "names": [name] if name else [],
             "sha": [], "sig": None, "labels": [], "owner": attrs.get("owner", ""), "first": ts, "last": ts,
             "events": []}
        self.docs[did] = d
        self._prune()
        return did, d

    def _event(self, d: dict, kind: str, ts: float, **detail) -> None:
        d["events"] = (d["events"] + [{"ts": ts, "type": kind, **{k: v for k, v in detail.items() if v}}])[
            -self.cfg.max_events_per_document:]
        d["last"] = max(d["last"], ts)

    def _content(self, did: str, d: dict, sha: str = "", sig=None, name: str = "", labels=()) -> None:
        if sha and sha not in d["sha"]:
            d["sha"] = (d["sha"] + [sha])[-10:]
            self._sha[sha] = did
        if sig and not d.get("sig"):
            d["sig"] = list(sig)
            for b in _bands(d["sig"]):
                self._band.setdefault(b, set()).add(did)
        if name and name not in d["names"]:
            d["names"] = (d["names"] + [name])[-10:]
        for lab in labels or ():
            if lab and lab not in d["labels"]:
                d["labels"].append(str(lab)[:60])

    def _prune(self) -> None:
        horizon = self.clock() - self.cfg.retention_days * 86400
        stale = [k for k, d in self.docs.items() if d["last"] < horizon]
        if len(self.docs) - len(stale) > self.cfg.max_documents:
            rest = sorted((k for k in self.docs if k not in stale), key=lambda k: self.docs[k]["last"])
            stale += rest[: len(rest) // 10]
        if stale:
            for k in stale:
                self.docs.pop(k, None)
            self._reindex()

    def observe_download(self, meta: dict) -> str | None:
        """A file downloaded through the proxy. Starts or continues a record
        when the host is a configured origin system or the file is known."""
        origin = self.origin_of(meta.get("host") or "")
        sha, sig, name = meta.get("sha256") or "", meta.get("sig"), meta.get("name") or ""
        ts = meta.get("ts") or self.clock()
        with self._lock:
            hit = self._match(sha, sig)
            if hit is None and not origin:
                return None
            if hit is None:
                did, d = self._new(origin, meta.get("host") or "", name, ts)
            else:
                did, d = hit[0], self.docs[hit[0]]
            self._content(did, d, sha, sig, name, meta.get("labels"))
            self._event(d, "downloaded", ts, user=meta.get("user_key"), host=meta.get("host"), name=name,
                        event_id=meta.get("event_id"))
            return did

    def ingest(self, records: list[dict], actor: str = "system") -> int:
        """Repository audit events: {system, repository, document, action,
        user, name, new_name, sha256, labels, owner, ts}."""
        n = 0
        now = self.clock()
        with self._lock:
            for r in records:
                doc = str(r.get("document") or r.get("path") or "")[:300]
                system = str(r.get("system") or "document_repo")[:40]
                if not doc:
                    continue
                path = f"{system}:{r.get('repository') or ''}:{doc}"
                ts = float(r.get("ts") or now)
                did = self._path.get(path)
                if did is None or did not in self.docs:
                    did, d = self._new(system, str(r.get("repository") or ""), str(r.get("name") or doc), ts,
                                       path=path, owner=str(r.get("owner") or ""))
                    self._path[path] = did
                d = self.docs[did]
                self._content(did, d, str(r.get("sha256") or ""), None, str(r.get("new_name") or r.get("name") or ""),
                              r.get("labels"))
                action = str(r.get("action") or "accessed").lower()[:30]
                self._event(d, action, ts, user=r.get("user"), name=r.get("new_name") or r.get("name"),
                            repository=r.get("repository"))
                n += 1
        if n:
            self.audit("lineage_ingest", user=actor, outcome="repository_audit", records=n)
        return n

    def record_transfer(self, did: str, meta: dict) -> None:
        with self._lock:
            d = self.docs.get(did)
            if d is None:
                return
            self._content(did, d, meta.get("sha256") or "", None, meta.get("name") or "")
            self._event(d, "transferred" if meta.get("external") else "uploaded", meta.get("ts") or self.clock(),
                        user=meta.get("user_key"), destination=meta.get("destination"), name=meta.get("name"),
                        action=meta.get("action"), event_id=meta.get("event_id"))

    # ------------------------------------------------------------ matching

    def _match(self, sha: str, sig) -> tuple[str, str, float] | None:
        if sha and sha in self._sha and self._sha[sha] in self.docs:
            return self._sha[sha], "exact", 1.0
        if not sig:
            return None
        cands = set()
        for b in _bands(list(sig)):
            cands |= self._band.get(b, set())
        best = None
        for did in cands:
            d = self.docs.get(did)
            if d and d.get("sig"):
                s = discovery.similarity(sig, d["sig"])
                if s >= self.cfg.similarity and (best is None or s > best[2]):
                    best = (did, "modified", s)
        return best

    def assess(self, files: list[dict]) -> dict:
        """Provenance of the files in an outbound request: the strongest
        tracked origin, how the copy relates to it and the chain so far."""
        best = None
        with self._lock:
            for f in files[:10]:
                hit = self._match(f.get("sha256") or "", f.get("sig"))
                if hit is None:
                    continue
                did, how, sim = hit
                d = self.docs[did]
                name = f.get("name") or ""
                if how == "exact" and name and d["names"] and name not in d["names"]:
                    how = "renamed"
                pts = int(self.cfg.origin_points.get(d["origin"], 10))
                transformed = how in ("renamed", "modified") or any(
                    e["type"] in ("renamed", "modified", "converted") for e in d["events"])
                if transformed:
                    pts += self.cfg.transformed_points
                if best is None or pts > best["points"]:
                    best = {"points": min(60, pts), "doc_id": did, "origin": d["origin"], "how": how,
                            "similarity": round(sim, 2), "name": name, "transformed": transformed,
                            "labels": d["labels"][:5], "chain": self.chain(did, 8)}
        if best is None:
            return {"points": 0}
        best["detail"] = (f"file '{best['name'] or '?'}' is {'an exact copy' if best['how'] == 'exact' else 'a renamed copy' if best['how'] == 'renamed' else f'a modified copy ({int(best['similarity'] * 100)}% similar)'}"
                          f" of a document from the {best['origin'].replace('_', ' ')} system"
                          + ("; transformed after leaving it" if best["transformed"] else ""))
        return best

    def chain(self, did: str, limit: int = 20) -> list[dict]:
        d = self.docs.get(did)
        return [dict(e) for e in d["events"][-limit:]] if d else []

    def document(self, did: str) -> dict | None:
        with self._lock:
            d = self.docs.get(did)
            return {k: v for k, v in d.items() if k != "sig"} if d else None

    def recent(self, limit: int = 50, transferred_only: bool = False) -> list[dict]:
        with self._lock:
            rows = [d for d in self.docs.values()
                    if not transferred_only or any(e["type"] == "transferred" for e in d["events"])]
            rows = sorted(rows, key=lambda d: -d["last"])[:limit]
            return [{"id": d["id"], "origin": d["origin"], "names": d["names"][-3:], "labels": d["labels"][:3],
                     "events": len(d["events"]), "last": d["last"],
                     "transfers": sum(1 for e in d["events"] if e["type"] == "transferred")} for d in rows]

    def stats(self) -> dict:
        with self._lock:
            by = {}
            for d in self.docs.values():
                by[d["origin"]] = by.get(d["origin"], 0) + 1
            return {"documents": len(self.docs), "by_origin": by,
                    "transferred": sum(1 for d in self.docs.values() if any(e["type"] == "transferred" for e in d["events"]))}


def file_signatures(norm, limit: int = 10) -> list[dict]:
    """Worker side: SHA-256 and a MinHash of the extracted text of each
    file in a request / response (no content leaves)."""
    out = []
    texts: dict[str, list[str]] = {}
    for s in getattr(norm, "segments", []) or []:
        if getattr(s, "file_name", ""):
            texts.setdefault(s.file_name, []).append(s.text)
    files = (getattr(norm, "files", None) or [])[:limit]
    for f in files:
        data = f.get("_data")
        if not isinstance(data, (bytes, bytearray)):
            continue
        name = f.get("name") or ""
        parts = texts.get(name) or ([s.text for s in norm.segments] if len(files) == 1 else [])
        out.append({"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                    "sig": discovery.minhash("\n".join(parts)[:50000])})
    return out
