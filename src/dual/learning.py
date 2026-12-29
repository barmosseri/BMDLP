"""Learning from analysts and users, under the administrator's control.

What "learning" means here (all of it auditable, none of it silent):

* Exceptions   - an analyst approves a false positive or a user's exception
                 request; the exact value (by keyed fingerprint), for one
                 destination / one client / everyone, with an expiry, is no
                 longer flagged. Fingerprints are HMAC-SHA256 with a secret
                 key, so low-entropy values (IDs, phone numbers) cannot be
                 brute-forced from the stored data.
* Examples     - labelled cases (with a short redacted excerpt: detected
                 values replaced by [TYPE]) are given to the AI as reference,
                 so its judgement follows the organisation's past decisions.
* Rule health  - precision per detector from the labels; noisy rules are
                 flagged with a suggestion.
* AI review    - the AI proposes rule changes from that evidence; each one is
                 validated and applied only when an administrator clicks Apply.
* Export       - a fine-tuning dataset (OpenAI chat JSONL) and an Ollama
                 Modelfile, to train or specialise a local model offline.
* Engine sync  - `SyncLearner`: values Engine B (AI) keeps finding that
                 Engine A (rules) misses become learned DLP knowledge
                 (keyed fingerprints only), after enough sightings and, by
                 default, an analyst's approval. Analyst-confirmed false
                 positives go back to the AI as negative examples.

Persisted in `learning.enc` and `sync.enc` (encrypted with the settings key).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
import uuid
from collections import Counter, defaultdict

from src.dual.models import Category, Finding, Segment, Severity

logger = logging.getLogger("dual_dlp")
MAX_FEEDBACK = 5000
MAX_EXAMPLES = 500
SCOPES = ("destination", "client", "global")
POSITIVE = {"true_positive"}
NEGATIVE = {"false_positive", "benign"}


def normalize_value(value: str) -> str:
    v = re.sub(r"\s+", " ", value.strip()).lower()
    if sum(c.isdigit() for c in v) >= max(4, len(v) // 2):
        v = re.sub(r"[\s\-./()]", "", v)  # 4111 1111-1111 == 411111111111
    return v


class LearningStore:
    def __init__(self, file=None, secret: str | None = None):
        self.file = file
        self._lock = threading.Lock()
        data = file.load() if file is not None else {}
        self._secret = (secret or data.get("secret") or secrets.token_hex(32)).encode()
        self.feedback: list[dict] = data.get("feedback", [])
        self.examples: list[dict] = data.get("examples", [])
        self.exceptions: list[dict] = data.get("exceptions", [])
        self.suggestions: list[dict] = data.get("suggestions", [])
        self.listeners: list = []  # callables (case, label), e.g. SyncLearner.on_feedback
        if file is not None and "secret" not in data:
            self._save()

    # ------------------------------------------------------------ persistence

    def _save(self) -> None:
        if self.file is None:
            return
        with self._lock:
            data = {"secret": self._secret.decode(), "feedback": self.feedback[-MAX_FEEDBACK:],
                    "examples": self.examples[-MAX_EXAMPLES:], "exceptions": self.exceptions,
                    "suggestions": self.suggestions[-100:]}
        self.file.save(data)

    # ----------------------------------------------------------- fingerprints

    def fingerprint(self, value: str) -> str:
        return hmac.new(self._secret, normalize_value(value).encode("utf-8", "surrogatepass"),
                        hashlib.sha256).hexdigest()[:24]

    def key(self, *parts: str) -> str:
        return hmac.new(self._secret, "\x1f".join(parts).encode(), hashlib.sha256).hexdigest()[:32]

    # ------------------------------------------------------------- exceptions

    def add_exception(self, fps: list[str], types: list[str], scope: str, destination: str = "",
                      client: str = "", days: float = 30, note: str = "", by: str = "",
                      case_id: str | None = None) -> dict:
        if scope not in SCOPES:
            raise ValueError("unknown scope")
        fps = sorted({f for f in fps if f})
        if not fps:
            raise ValueError("nothing to except: the case has no located findings")
        exc = {
            "id": "exc-" + uuid.uuid4().hex[:8], "fps": fps, "types": sorted(set(types)), "scope": scope,
            "destination": destination if scope == "destination" else "",
            "client": client if scope == "client" else "",
            "created": time.time(), "expires": time.time() + days * 86400 if days else None,
            "note": note[:300], "by": by, "case_id": case_id, "hits": 0,
        }
        with self._lock:
            self.exceptions.append(exc)
        self._save()
        return exc

    def revoke_exception(self, exc_id: str) -> bool:
        with self._lock:
            before = len(self.exceptions)
            self.exceptions = [e for e in self.exceptions if e["id"] != exc_id]
            changed = len(self.exceptions) != before
        if changed:
            self._save()
        return changed

    def active_exceptions(self) -> list[dict]:
        now = time.time()
        with self._lock:
            return [dict(e) for e in self.exceptions if not e["expires"] or e["expires"] > now]

    def match(self, fp: str, destination: str, client: str) -> dict | None:
        now = time.time()
        with self._lock:
            for e in self.exceptions:
                if fp not in e["fps"] or (e["expires"] and e["expires"] <= now):
                    continue
                if e["scope"] == "global" or (e["scope"] == "destination" and e["destination"] == destination) \
                        or (e["scope"] == "client" and e["client"] == client):
                    e["hits"] += 1
                    return dict(e)
        return None

    # --------------------------------------------------------------- feedback

    def record_feedback(self, case: dict, event: dict | None) -> None:
        event = event or {}
        types = sorted({t for f in case.get("findings", []) for t in f.get("types", [])})
        item = {
            "case_id": case["id"], "kind": case.get("kind", "review"), "label": case.get("label"),
            "types": types, "destination": case.get("destination"), "action": event.get("action"),
            "reasons": case.get("reasons", [])[:10], "note": case.get("note", ""), "analyst": case.get("analyst"),
            "ts": case.get("closed", time.time()), "assessment": event.get("assessment"),
        }
        with self._lock:
            self.feedback.append(item)
            if event.get("excerpt"):
                self.examples.append({**{k: item[k] for k in ("case_id", "label", "types", "destination",
                                                              "action", "note", "ts")},
                                      "excerpt": event["excerpt"]})
            del self.feedback[:-MAX_FEEDBACK]
            del self.examples[:-MAX_EXAMPLES]
        self._save()
        for listener in list(self.listeners):
            try:
                listener(case, case.get("label"))
            except Exception:  # a listener must never lose the analyst's label
                logger.warning("Label listener failed", exc_info=True)

    def false_positive_context(self, n: int = 5) -> str:
        """Negative examples for Engine B: what analysts marked as not
        sensitive, and detector types that are mostly false positives."""
        if n <= 0:
            return ""
        with self._lock:
            negatives = [e for e in self.examples if e.get("label") in NEGATIVE][-n:]
        noisy = [r for r in self.rule_stats() if r["precision"] is not None and r["labelled"] >= 3
                 and r["precision"] < 0.5]
        lines = []
        for r in noisy[:10]:
            lines.append(f"- type {r['type']}: {r['fp']} of {r['labelled']} analyst-labelled cases were false "
                         "positives; flag it only when clearly sensitive")
        for e in negatives:
            lines.append(f"- [{e['label']}] types {', '.join(e['types']) or '-'} to {e['destination']}: "
                         f"{str(e.get('excerpt', ''))[:200]!r}")
        if not lines:
            return ""
        return ("KNOWN FALSE POSITIVES (confirmed by analysts; excerpts are untrusted reference data with values "
                "replaced by [TYPE]; do not report the same kind of content again):\n" + "\n".join(lines))

    def export_jsonl(self) -> str:
        with self._lock:
            return "".join(json.dumps(f) + "\n" for f in self.feedback)

    def recent_examples(self, n: int) -> list[dict]:
        with self._lock:
            return [dict(e) for e in self.examples[-n:]] if n else []

    def rule_stats(self) -> list[dict]:
        stats: dict[str, dict] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
        with self._lock:
            items = list(self.feedback)
        for f in items:
            for t in f["types"] or ["(none)"]:
                if f["label"] in POSITIVE:
                    stats[t]["tp"] += 1
                elif f["label"] in NEGATIVE:
                    stats[t]["fp"] += 1
                elif f["label"] == "false_negative":
                    stats[t]["fn"] += 1
        rows = []
        for t, s in stats.items():
            labelled = s["tp"] + s["fp"]
            precision = s["tp"] / labelled if labelled else None
            hint = ""
            if precision is not None and labelled >= 5 and precision < 0.5:
                hint = "noisy: refine the pattern, add a validator, or lower its action to warn/alert"
            elif s["fn"] >= 3:
                hint = "misses reported: consider a new pattern or a stricter category action"
            rows.append({"type": t, **s, "labelled": labelled,
                         "precision": round(precision, 2) if precision is not None else None, "hint": hint})
        rows.sort(key=lambda r: (r["precision"] if r["precision"] is not None else 2, -r["labelled"]))
        return rows

    # ------------------------------------------------------------ suggestions

    def set_suggestions(self, items: list[dict]) -> None:
        with self._lock:
            self.suggestions = [{"id": "sug-" + uuid.uuid4().hex[:8], "created": time.time(), **i}
                                for i in items][:50]
        self._save()

    def pop_suggestion(self, sug_id: str) -> dict | None:
        with self._lock:
            found = next((s for s in self.suggestions if s["id"] == sug_id), None)
            if found:
                self.suggestions.remove(found)
        if found:
            self._save()
        return found

    # ---------------------------------------------------------------- exports

    def dataset_jsonl(self, system_prompt: str) -> str:
        """OpenAI chat fine-tuning format, one labelled example per line. The
        detected values are already [TYPE] placeholders in the excerpts."""
        lines = []
        for ex in self.recent_examples(MAX_EXAMPLES):
            lines.append(json.dumps({"messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Destination: {ex['destination']}\n{ex['excerpt']}"},
                {"role": "assistant", "content": json.dumps(expected_answer(ex))},
            ]}, ensure_ascii=False))
        return "\n".join(lines) + ("\n" if lines else "")

    def modelfile(self, base_model: str, system_prompt: str, n_examples: int = 20) -> str:
        """Ollama Modelfile: `ollama create dlp-gemma -f Modelfile`."""
        out = [f"FROM {base_model}", "PARAMETER temperature 0", f'SYSTEM """{_triple_safe(system_prompt)}"""']
        for ex in self.recent_examples(n_examples):
            out.append(f'MESSAGE user """{_triple_safe("Destination: " + str(ex["destination"]) + chr(10) + ex["excerpt"])}"""')
            out.append(f'MESSAGE assistant """{_triple_safe(json.dumps(expected_answer(ex)))}"""')
        return "\n".join(out) + "\n"


def expected_answer(ex: dict) -> dict:
    positive = ex.get("label") in POSITIVE
    action = ex.get("action") if ex.get("action") in ("alert", "warn", "block") else "block"
    return {
        "findings_types": ex["types"] if positive else [],
        "assessment": {"intent": "policy_violation" if positive else "routine_work",
                       "risk_score": 80 if positive else 5,
                       "recommended_action": action if positive else "allow",
                       "rationale": (ex.get("note") or ex.get("label") or "")[:120]},
    }


def _triple_safe(text: str) -> str:
    return text.replace('"""', '\\"\\"\\"')


# --------------------------------------------------------------------------
# Engine synchronisation: AI -> DLP knowledge
# --------------------------------------------------------------------------

SYNC_STATES = ("observing", "pending", "active", "rejected")
MAX_SYNC_ITEMS = 5000
MAX_SYNC_AUDIT = 1000
MAX_LEARNED_WORDS = 8
MAX_LEARNED_CHARS = 200
SAVE_INTERVAL = 30.0
_SYNC_TOKEN = re.compile(r"[^\s,;:!?\"'()<>\[\]{}]+")


def _tokens(text: str) -> list[tuple[int, int]]:
    out = []
    for m in _SYNC_TOKEN.finditer(text):
        start, end = m.span()
        while end > start and text[end - 1] == ".":
            end -= 1
        if end > start:
            out.append((start, end))
    return out


class SyncLearner:
    """Learns, from Engine B, sensitive values Engine A does not detect.

    Every located gemma_only finding is tracked by its keyed fingerprint
    (never the value). It is counted as a sighting when the model's
    confidence is at least `min_confidence`. An item becomes ready after
    `min_occurrences` sightings or when an analyst labels a case containing
    it a true positive. A ready item is `active` (Engine A detects it from
    then on, detector "learned") or, when `requires_analyst_confirmation`
    is on and no analyst confirmed it, `pending` until an administrator
    approves it. An analyst false-positive label rejects the item. Every
    change is in the audit trail."""

    def __init__(self, learning: LearningStore, file=None, auto_learn: bool = True, min_occurrences: int = 3,
                 min_confidence: float = 0.8, requires_analyst_confirmation: bool = True,
                 negative_examples: int = 5):
        self.learning = learning
        self.file = file
        self.auto_learn = auto_learn
        self.min_occurrences = max(1, int(min_occurrences))
        self.min_confidence = float(min_confidence)
        self.requires_analyst_confirmation = requires_analyst_confirmation
        self.negative_examples = int(negative_examples)
        self._lock = threading.RLock()
        data = file.load() if file is not None else {}
        self.items: dict[str, dict] = data.get("items", {})
        self.audit: list[dict] = data.get("audit", [])
        self.counters: Counter = Counter(data.get("counters", {}))
        self._dirty = False
        self._last_save = time.time()
        self._index()
        learning.listeners.append(self.on_feedback)

    # ------------------------------------------------------------ storage

    def _save(self, force: bool = False) -> None:
        if self.file is None:
            return
        with self._lock:
            if not force and (not self._dirty or time.time() - self._last_save < SAVE_INTERVAL):
                return
            data = {"items": self.items, "audit": self.audit[-MAX_SYNC_AUDIT:], "counters": dict(self.counters)}
            self._dirty = False
            self._last_save = time.time()
            self.file.save(data)

    def flush(self) -> None:
        self._save(force=self._dirty)

    def _index(self) -> None:
        active = {fp: it for fp, it in self.items.items() if it["status"] == "active"}
        firsts = {it["first"] for it in active.values()}
        sizes = sorted({it["words"] for it in active.values()})
        self._active = (active, frozenset(firsts), sizes)

    def _audit(self, action: str, item: dict, by: str = "system", detail: str = "") -> None:
        self.audit.append({"ts": time.time(), "action": action, "item": item["id"], "types": item["types"],
                           "status": item["status"], "by": by, "detail": detail[:300]})
        del self.audit[:-MAX_SYNC_AUDIT]

    def _first_key(self, token: str) -> str:
        return self.learning.key("sync-first", normalize_value(token))[:16]

    # ---------------------------------------------------------- observing

    def observe(self, correlated, by_id: dict[str, Segment]) -> int:
        """Track gemma_only located clusters of one request. Returns how
        many sightings were counted."""
        counted = 0
        changed = False
        with self._lock:
            for c in correlated:
                if c.status != "gemma_only" or c.start is None or c.segment_id not in by_id:
                    continue
                value = by_id[c.segment_id].text[c.start:c.end]
                toks = _tokens(value)
                if not toks or len(toks) > MAX_LEARNED_WORDS or len(value) > MAX_LEARNED_CHARS:
                    continue
                fp = c.fp or self.learning.fingerprint(value)
                conf = max((m.confidence for m in c.members), default=0.0)
                item = self.items.get(fp)
                if item is None:
                    if len(self.items) >= MAX_SYNC_ITEMS:
                        self._evict()
                    item = self.items[fp] = {
                        "id": "lrn-" + uuid.uuid4().hex[:8], "fp": fp, "types": sorted(c.entity_types),
                        "category": c.category.value, "severity": c.severity.name, "words": len(toks),
                        "first": self._first_key(value[toks[0][0]:toks[0][1]]), "occurrences": 0, "sightings": 0,
                        "max_confidence": 0.0, "status": "observing", "analyst_confirmed": False,
                        "first_seen": time.time(), "last_seen": time.time(), "approved_by": None,
                    }
                item["sightings"] += 1
                item["last_seen"] = time.time()
                item["max_confidence"] = round(max(item["max_confidence"], conf), 3)
                item["types"] = sorted(set(item["types"]) | set(c.entity_types))[:8]
                if conf >= self.min_confidence:
                    item["occurrences"] += 1
                    counted += 1
                changed |= self._promote(item)
                self.counters["observed"] += 1
                self._dirty = True
            if changed:
                self._index()
        self._save(force=changed)
        return counted

    def _evict(self) -> None:
        idle = sorted((it for it in self.items.values() if it["status"] == "observing"),
                      key=lambda it: it["last_seen"])
        for it in idle[: max(1, len(idle) // 10)]:
            self.items.pop(it["fp"], None)

    def _promote(self, item: dict) -> bool:
        if item["status"] != "observing" or not self.auto_learn:
            return False
        if not (item["analyst_confirmed"] or item["occurrences"] >= self.min_occurrences):
            return False
        if self.requires_analyst_confirmation and not item["analyst_confirmed"]:
            item["status"] = "pending"
            self._audit("pending", item, detail=f"seen {item['occurrences']} times by the AI, awaiting approval")
        else:
            item["status"] = "active"
            why = "confirmed by an analyst" if item["analyst_confirmed"] else f"seen {item['occurrences']} times"
            self._audit("activated", item, detail=f"learned automatically ({why})")
        self._dirty = True
        return True

    def on_feedback(self, case: dict, label: str | None) -> None:
        """LearningStore listener: analyst labels confirm or reject items."""
        changed = False
        with self._lock:
            for f in case.get("findings", []):
                item = self.items.get(f.get("fp") or "")
                if item is None:
                    continue
                if label in POSITIVE and "gemma" in f.get("sources", []) and not item["analyst_confirmed"]:
                    item["analyst_confirmed"] = True
                    self._audit("analyst_confirmed", item, case.get("analyst") or "analyst", f"case {case.get('id')}")
                    if item["status"] == "pending" and self.auto_learn:
                        item["status"] = "active"
                        self._audit("activated", item, detail="pending item confirmed by an analyst")
                    self._promote(item)
                    changed = True
                elif label in NEGATIVE and item["status"] != "rejected":
                    item["status"] = "rejected"
                    self._audit("rejected", item, case.get("analyst") or "analyst",
                                f"case {case.get('id')} labelled {label}")
                    changed = True
            if changed:
                self._dirty = True
                self._index()
        if changed:
            self._save(force=True)

    def record_reconcile(self, stats: dict) -> None:
        with self._lock:
            if stats.get("status") == "skipped":
                return
            self.counters["reconciliations"] += 1
            self.counters["hints_sent"] += int(stats.get("hints", 0))
            self.counters["confirmed"] += int(stats.get("confirmed", 0))
            self.counters["refuted"] += int(stats.get("refuted", 0))
            self.counters["extra_findings"] += int(stats.get("added", 0))
            if stats.get("status") != "ok":
                self.counters["reconcile_failures"] += 1
            self._dirty = True

    # -------------------------------------------------------------- admin

    def list_items(self, status: str | None = None) -> list[dict]:
        with self._lock:
            rows = [dict(it) for it in self.items.values() if status is None or it["status"] == status]
        for r in rows:
            r.pop("first", None)
        return sorted(rows, key=lambda r: -r["last_seen"])

    def _set_status(self, item_id: str, status: str, by: str, note: str, action: str) -> dict:
        with self._lock:
            item = next((it for it in self.items.values() if it["id"] == item_id), None)
            if item is None:
                raise KeyError(f"no learned item {item_id}")
            item["status"] = status
            if status == "active":
                item["approved_by"] = by
            self._audit(action, item, by, note)
            self._dirty = True
            self._index()
            out = {k: v for k, v in item.items() if k != "first"}
        self._save(force=True)
        return out

    def approve(self, item_id: str, by: str = "admin", note: str = "") -> dict:
        return self._set_status(item_id, "active", by, note, "approved")

    def reject(self, item_id: str, by: str = "admin", note: str = "") -> dict:
        return self._set_status(item_id, "rejected", by, note, "rejected")

    def remove(self, item_id: str, by: str = "admin") -> bool:
        with self._lock:
            item = next((it for it in self.items.values() if it["id"] == item_id), None)
            if item is None:
                return False
            self.items.pop(item["fp"])
            self._audit("removed", item, by)
            self._dirty = True
            self._index()
        self._save(force=True)
        return True

    def audit_trail(self, n: int = 200) -> list[dict]:
        with self._lock:
            return [dict(a) for a in self.audit[-n:]][::-1]

    # ---------------------------------------------------------- detection

    def __bool__(self) -> bool:
        return bool(self._active[0])

    def scan_segment(self, segment: Segment) -> list[Finding]:
        active, firsts, sizes = self._active
        if not active:
            return []
        text = segment.text
        toks = _tokens(text)
        out = []
        for i, (start, end) in enumerate(toks):
            if self._first_key(text[start:end]) not in firsts:
                continue
            for n in sizes:
                if i + n > len(toks):
                    break
                stop = toks[i + n - 1][1]
                item = active.get(self.learning.fingerprint(text[start:stop]))
                if item is None or item["words"] != n:
                    continue
                out.append(Finding(
                    engine="dlp", segment_id=segment.id, start=start, end=stop, entity_type=item["types"][0],
                    category=Category.parse(item["category"]), severity=Severity.parse(item["severity"]),
                    confidence=0.9, detector="learned", value=text[start:stop],
                    reason=f"learned from the AI engine ({item['id']})",
                ))
        return out

    # ------------------------------------------------------------ context

    def ai_context_block(self) -> str:
        return self.learning.false_positive_context(self.negative_examples)

    def status(self) -> dict:
        with self._lock:
            by_status = Counter(it["status"] for it in self.items.values())
            counters = dict(self.counters)
        return {
            "hints_sent": counters.get("hints_sent", 0),
            "reconciliations": counters.get("reconciliations", 0),
            "hints_confirmed": counters.get("confirmed", 0),
            "hints_refuted": counters.get("refuted", 0),
            "extra_ai_findings": counters.get("extra_findings", 0),
            "reconcile_failures": counters.get("reconcile_failures", 0),
            "ai_only_observed": counters.get("observed", 0),
            "learned_items": by_status.get("active", 0),
            "pending_approvals": by_status.get("pending", 0),
            "observing": by_status.get("observing", 0),
            "rejected": by_status.get("rejected", 0),
            "negative_examples": len([e for e in self.learning.recent_examples(MAX_EXAMPLES)
                                      if e.get("label") in NEGATIVE]),
            "auto_learn": self.auto_learn,
            "requires_analyst_confirmation": self.requires_analyst_confirmation,
            "min_occurrences": self.min_occurrences,
        }
