"""NLP quality analysis of user justifications.

When the proxy holds a warning or the user asks for an exception, they type
why. This module scores that text and its consistency with what was actually
sent, and returns one bounded, explainable risk signal:

  sufficient          specific, relevant, consistent with the destination,
                      data and role; ideally verifiable (ticket, case, PO)
  needs_verification  plausible but thin, unverifiable or partly inconsistent
  insufficient        generic ("testing", "ok"), meaningless or repetitive
                      text, or reused verbatim across unrelated transfers

The wording of a justification is never treated as evidence of intent: an
insufficient one asks for review and adds a small, expiring amount of risk;
a sufficient one can only lower the adaptive risk score a little, never the
DLP policy decision.
"""

from __future__ import annotations

import re
import zlib

GENERIC = {
    "test", "testing", "tests", "a test", "just testing", "asdf", "asd", "qwerty", "ok", "okay", "k", "yes",
    "no", "n/a", "na", "none", "nothing", "work", "for work", "work stuff", "job", "my job", "needed",
    "need it", "i need it", "because", "just because", "fine", "whatever", "required", "business",
    "business need", "business reason", "important", "urgent", "pls", "please", "allow", "approve",
    "let me", "let me send", "send", "upload", "ignore", "x", "xx", "xxx", "aaa", "123", "1234", "?", "...",
    "idk", "dunno", "no reason", "because i can", "personal", "mine",
}
BUSINESS = {
    "customer", "client", "vendor", "supplier", "partner", "contract", "agreement", "invoice", "purchase",
    "order", "ticket", "case", "incident", "request", "approved", "approval", "manager", "director",
    "audit", "auditor", "legal", "counsel", "compliance", "regulator", "tax", "payroll", "finance",
    "report", "reporting", "quarterly", "deadline", "project", "deliverable", "migration", "support",
    "troubleshoot", "debug", "review", "proposal", "rfp", "tender", "bid", "onboarding", "training",
    "campaign", "marketing", "design", "presentation", "meeting", "board", "shared", "drive", "team",
    "colleague", "department", "hr", "recruiting", "candidate", "insurance", "bank", "reconciliation",
    "release", "build", "deployment", "repository", "documentation", "translation", "analysis", "summary",
}
DENIAL = re.compile(r"\b(no (?:sensitive|confidential|personal) data|not (?:sensitive|confidential|real)|"
                    r"(?:dummy|fake|sample|test|synthetic) data|public (?:info|information|data))\b", re.I)
PERSONAL_USE = re.compile(r"\b(my own|personal (?:use|account|drive|email)|home|my (?:gmail|dropbox|laptop)|"
                          r"backup for myself|take (?:it )?with me|after i leave|new job)\b", re.I)
REFERENCE = re.compile(r"\b(?:[A-Z][A-Z0-9]{1,9}-\d{1,7}|INC\d{4,}|REQ\d{4,}|CHG\d{4,}|RITM\d{4,}|"
                       r"PO[- ]?\d{4,}|case[ #:-]*\d{3,}|ticket[ #:-]*\d{3,}|#\d{3,})\b", re.I)
WORD = re.compile(r"[A-Za-z\u0590-\u05FF\u0600-\u06FF]{2,}")

# Data classes -> words a relevant justification is likely to use.
CLASS_WORDS = {
    "pci": {"card", "payment", "billing", "refund", "chargeback", "invoice", "finance", "bank"},
    "pii": {"customer", "client", "employee", "candidate", "patient", "contact", "hr", "payroll", "personal",
            "record", "records", "account", "user", "users"},
    "phi": {"patient", "medical", "health", "insurance", "claim", "clinic"},
    "credentials": {"key", "token", "secret", "credential", "password", "rotate", "rotation", "support",
                    "vendor"},
    "source_code": {"code", "repo", "repository", "pull", "commit", "build", "bug", "debug", "review",
                    "library", "snippet", "open", "source", "github"},
    "financial": {"budget", "forecast", "finance", "revenue", "audit", "board", "report", "quarterly"},
    "confidential": {"nda", "partner", "board", "legal", "contract", "approved"},
}


def _class_of(category: str, types: list[str]) -> set[str]:
    c = (category or "").upper()
    t = " ".join(types or []).upper()
    out = set()
    if c == "PCI" or "CREDIT_CARD" in t or "IBAN" in t:
        out.add("pci")
    if c in ("PII",) or any(x in t for x in ("SSN", "ID_NUMBER", "EMAIL", "PHONE", "PASSPORT", "PERSON")):
        out.add("pii")
    if c == "PHI" or "MEDICAL" in t:
        out.add("phi")
    if c in ("SECRETS", "CREDENTIALS") or any(x in t for x in ("KEY", "TOKEN", "SECRET", "PASSWORD")):
        out.add("credentials")
    if "SOURCE" in t or "CODE" in t or c == "SOURCE_CODE":
        out.add("source_code")
    if c in ("FINANCIAL",):
        out.add("financial")
    if c in ("CONFIDENTIAL", "IP", "CUSTOM") or "PROJECT" in t or "FINGERPRINT" in t or "EDM" in t:
        out.add("confidential")
    return out


_RUN = re.compile(r"(.)\1*")
_DEST_STOP = {"www", "com", "net", "org", "app", "api"}


def analyze(text: str, event: dict | None = None, history: list[dict] | None = None,
            extra_generic=(), min_chars: int = 12, max_delta: int = 15, max_credit: int = 10) -> dict:
    """Score `text` for the transfer in `event` (destination, app, findings,
    identity). `history`: this user's recent analyses ({"hash", "destination",
    "classes"}) to spot verbatim reuse. Returns {"verdict", "quality",
    "risk_delta", "reasons", "signals"}."""
    event = event or {}
    raw = (text or "").strip()
    norm = re.sub(r"\s+", " ", raw.lower()).strip(" .!?")
    words = [w.lower() for w in WORD.findall(raw)]
    signals: dict = {"chars": len(raw), "words": len(words)}
    form = _form(raw, norm, words, extra_generic, signals)

    business = sorted({w for w in words if w in BUSINESS})
    refs = REFERENCE.findall(raw)
    signals["business_terms"] = business[:10]
    signals["references"] = [r[:30] for r in refs[:5]]

    findings = event.get("findings") or []
    ctx = _context(words, event, findings, signals)
    classes = ctx["classes"]
    validated = any(f.get("status") == "agreed" or f.get("validated") for f in findings)
    f = dict(form, business=business, refs=refs, short=len(raw) < min_chars,
             denial=bool(DENIAL.search(raw)) and bool(findings) and validated,
             personal=bool(PERSONAL_USE.search(raw)), reused=_reuse(norm, event, history, classes, signals), **ctx)

    q = _quality(f, len(words))
    reasons = _reasons(f, min_chars, bool(words))
    if f["generic"] or f["meaningless"] or f["repetitive"] or f["reused"] >= 3 or q < 20:
        verdict = "insufficient"
    elif f["denial"] or f["personal"] or q < 55 or (classes and not f["relevant_data"] and not refs):
        verdict = "needs_verification"
    else:
        verdict = "sufficient"

    if verdict == "insufficient":
        delta = max_delta
    elif verdict == "needs_verification":
        delta = max(1, max_delta // 3)
    else:
        # Credit only when the justification can be checked (reference) and fits the data.
        delta = -max_credit if refs and (f["relevant_data"] or not classes) else -(max_credit // 2)
    return {"verdict": verdict, "quality": q, "risk_delta": delta, "reasons": reasons,
            "classes": sorted(classes), "signals": signals,
            "note": "one contextual signal; never treated as evidence of intent"}


def _form(raw: str, norm: str, words: list[str], extra_generic, signals: dict) -> dict:
    """Is the text generic, meaningless or repetitive filler?"""
    generic = norm in GENERIC or norm in {g.lower() for g in extra_generic}
    letters = sum(ch.isalpha() for ch in raw)
    signals["letters_ratio"] = round(letters / len(raw), 2) if raw else 0.0
    diversity = len(set(words)) / len(words) if words else 0.0
    signals["lexical_diversity"] = round(diversity, 2)
    encoded = raw.encode("utf-8", "replace")
    compress = len(zlib.compress(encoded)) / max(1, len(encoded))
    signals["compression_ratio"] = round(compress, 2)
    max_run = max((len(m.group(0)) for m in _RUN.finditer(raw)), default=0)
    repetitive = (len(raw) >= 12 and compress < 0.35) or max_run >= 6 or (len(words) >= 4 and diversity < 0.4)
    meaningless = bool(raw) and (signals["letters_ratio"] < 0.5 or not words)
    return {"generic": generic, "meaningless": meaningless, "repetitive": repetitive, "diversity": diversity}


def _context(words: list[str], event: dict, findings: list, signals: dict) -> dict:
    """Does the text relate to the detected data, the destination and the role?"""
    classes: set[str] = set()
    for f in findings:
        classes |= _class_of(str(f.get("category", "")), list(f.get("types") or []))
    expected = set().union(*(CLASS_WORDS.get(c, set()) for c in classes)) if classes else set()
    word_set = set(words)
    relevant_data = sorted(word_set & expected)
    dest_tokens = {t for t in re.split(r"[^a-z0-9]+", f"{event.get('destination', '')} {event.get('app', '')}".lower())
                   if len(t) >= 3 and t not in _DEST_STOP}
    mentions_destination = bool(dest_tokens & word_set)
    ident = event.get("identity") or {}
    role_words = {w for w in WORD.findall(f"{ident.get('department', '')} {ident.get('title', '')} "
                                          f"{ident.get('job_title', '')}".lower())}
    role_relevant = bool(role_words & word_set)
    signals.update(relevant_to_data=relevant_data[:10], mentions_destination=mentions_destination,
                   role_relevant=role_relevant)
    return {"classes": classes, "relevant_data": relevant_data, "mentions_destination": mentions_destination,
            "role_relevant": role_relevant}


def _reuse(norm: str, event: dict, history, classes: set[str], signals: dict) -> int:
    """How often this exact text was used for a different transfer."""
    digest = format(zlib.crc32(norm.encode("utf-8", "replace")) & 0xFFFFFFFF, "08x")
    signals["hash"] = digest
    reused = 0
    for h in history or []:
        if h.get("hash") == digest and (h.get("destination") != event.get("destination")
                                        or set(h.get("classes") or []) != classes):
            reused += 1
    signals["reused"] = reused
    return reused


def _quality(f: dict, n_words: int) -> int:
    """Quality score 0-100."""
    diversity = f["diversity"]
    q = min(25, n_words * 2)
    q += 15 if diversity >= 0.6 else 5 if diversity >= 0.4 else 0
    q += min(20, 7 * len(f["business"]))
    q += 15 if f["refs"] else 0
    q += 10 if f["relevant_data"] else 0
    q += 10 if f["mentions_destination"] else 0
    q += 5 if f["role_relevant"] else 0
    if f["generic"] or f["meaningless"] or f["repetitive"]:
        q = min(q, 10)
    if f["short"]:
        q = min(q, 25)
    if f["denial"]:
        q -= 20
    if f["reused"] >= 2:
        q -= 20
    return max(0, min(100, q))


def _reasons(f: dict, min_chars: int, has_words: bool) -> list[str]:
    reasons: list[str] = []
    if f["generic"]:
        reasons.append("generic phrase (e.g. 'testing', 'ok') - says nothing about the business purpose")
    if f["meaningless"]:
        reasons.append("mostly non-letters / no words")
    if f["repetitive"]:
        reasons.append("repetitive or filler text")
    if f["short"] and not f["generic"]:
        reasons.append(f"very short (under {min_chars} characters)")
    if f["reused"] >= 2:
        reasons.append(f"same text reused for {f['reused']} different transfers")
    if f["denial"]:
        reasons.append("states the data is not sensitive/test data, but validated sensitive data was detected")
    if f["personal"]:
        reasons.append("mentions personal use / personal account - check against acceptable-use policy")
    if f["classes"] and not f["relevant_data"] and not f["refs"] and has_words:
        reasons.append(f"does not relate to the detected data ({', '.join(sorted(f['classes']))})")
    if f["refs"]:
        reasons.append("cites a verifiable reference (" + ", ".join(r[:20] for r in f["refs"][:3]) + ")")
    if f["business"]:
        reasons.append("states a business purpose (" + ", ".join(f["business"][:4]) + ")")
    return reasons
