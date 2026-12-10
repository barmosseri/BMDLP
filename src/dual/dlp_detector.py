"""Engine A: deterministic detection.

Three sources, all deterministic for a given input and configuration:

* built-in patterns with validators (Luhn, IBAN mod-97, SSN ranges, Israeli
  ID check digit, provider-specific secret formats, private keys,
  connection strings, high-entropy secrets next to a keyword);
* organisation rules from config (`dual.custom_rules`) and the existing
  FlashText term list (terms.txt / Vault);
* Presidio + spaCy NER, through the existing engine's bounded worker pool.
"""

from __future__ import annotations

import asyncio
import math
import re
import time
from dataclasses import dataclass
from typing import Callable

import regex

from src.dual.models import Category, EngineResult, EngineStatus, Finding, Segment, Severity

# Organisation rules come from the dashboard, imports and AI suggestions, so a
# catastrophic pattern such as (a+)+$ cannot be ruled out. They run on the
# `regex` engine, which can abandon a match; the built-ins are kept linear.
CUSTOM_RULE_TIMEOUT = 0.25
_REDOS_PROBES = tuple(
    c * 4000 + "!" for c in ("a", "1", " ", "a1", "a ", "a.", "a-", "a@", "a=", "a:", "aa1 ", "\t")
)


class PatternTimeout(Exception):
    """A custom rule took too long; the request fails closed."""

# ------------------------------------------------------------------ validators


def luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19 or len(set(nums)) == 1:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def iban_ok(value: str) -> bool:
    s = re.sub(r"\s+", "", value).upper()
    if not 15 <= len(s) <= 34 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    rearranged = s[4:] + s[:4]
    try:
        number = int("".join(str(int(c, 36)) for c in rearranged))
    except ValueError:
        return False
    return number % 97 == 1


def us_ssn_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in ("000", "666") or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return digits not in ("123456789", "078051120")


def israeli_id_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 5 <= len(digits) <= 9:
        return False
    digits = digits.zfill(9)
    if len(set(digits)) == 1:
        return False
    total = 0
    for i, c in enumerate(digits):
        n = int(c) * (1 + i % 2)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for c in value:
        counts[c] = counts.get(c, 0) + 1
    n = len(value)
    return -sum(k / n * math.log2(k / n) for k in counts.values())


def high_entropy(value: str) -> bool:
    return len(value) >= 16 and shannon_entropy(value) >= 3.5


def jwt_ok(value: str) -> bool:
    import base64
    import json

    head = value.split(".", 1)[0]
    try:
        decoded = base64.urlsafe_b64decode(head + "=" * (-len(head) % 4))
        return "alg" in json.loads(decoded)
    except Exception:
        return False


# -------------------------------------------------------------------- patterns


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern
    category: Category
    severity: Severity
    confidence: float
    validator: Callable[[str], bool] | None = None
    group: int = 0
    timeout: float | None = None  # set for `regex`-engine custom rules

    def finditer(self, text: str):
        if self.timeout is None:
            return self.regex.finditer(text)
        try:
            return list(self.regex.finditer(text, timeout=self.timeout))
        except TimeoutError:
            raise PatternTimeout(self.name) from None


def _p(name, regex, category, severity, confidence, validator=None, group=0, flags=0):
    return Pattern(
        name, re.compile(regex, flags), category, severity, confidence, validator, group
    )


C, S = Category, Severity
BUILTIN_PATTERNS: list[Pattern] = [
    _p("PRIVATE_KEY", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)", C.SECRET, S.CRITICAL, 0.99),
    _p("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", C.CREDENTIAL, S.CRITICAL, 0.95),
    _p("AWS_SECRET_KEY", r"(?i)aws.{0,20}?(?:secret|key).{0,20}?[\"'=:\s]+([A-Za-z0-9/+=]{40})\b", C.CREDENTIAL, S.CRITICAL, 0.9, high_entropy, 1),
    _p("GITHUB_TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b", C.CREDENTIAL, S.CRITICAL, 0.98),
    _p("SLACK_TOKEN", r"\bxox[abposr]-[A-Za-z0-9-]{10,200}\b", C.CREDENTIAL, S.CRITICAL, 0.95),
    _p("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_\-]{35}\b", C.CREDENTIAL, S.CRITICAL, 0.95),
    _p("OPENAI_API_KEY", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,200}\b", C.CREDENTIAL, S.CRITICAL, 0.9, high_entropy),
    _p("ANTHROPIC_API_KEY", r"\bsk-ant-[A-Za-z0-9_\-]{20,200}\b", C.CREDENTIAL, S.CRITICAL, 0.97),
    _p("STRIPE_KEY", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,99}\b", C.CREDENTIAL, S.CRITICAL, 0.97),
    _p("AZURE_STORAGE_KEY", r"(?i)AccountKey=([A-Za-z0-9+/]{80,90}={0,2})", C.CREDENTIAL, S.CRITICAL, 0.97, None, 1),
    _p("AZURE_SAS_TOKEN", r"(?i)\bsig=([A-Za-z0-9%+/]{40,120}={0,2})", C.CREDENTIAL, S.HIGH, 0.8, None, 1),
    # Patterns run on the proxy's event loop over bodies of up to 10 MB, so
    # each must stay linear: a match may only start at the beginning of a
    # token (lookbehind instead of \b), and a value may not run on into the
    # next occurrence of its own prefix. Otherwise "1-1-1-..." or
    # "mysql://a:mysql://a:..." rescans the rest of the input from every
    # position and a few hundred KB stall every client for minutes.
    _p("JWT", r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", C.CREDENTIAL, S.HIGH, 0.9, jwt_ok),
    _p("CONNECTION_STRING", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?|mssql|sqlserver)://[^\s:/@\"']+:([^\s@\"'/]+)@[^\s\"']+", C.CREDENTIAL, S.CRITICAL, 0.95),
    _p("CONNECTION_STRING", r"(?i)\b(?:password|pwd)\s*=\s*((?:(?!(?:password|pwd)\s*=)[^;\s\"']){4,})\s*;", C.CREDENTIAL, S.CRITICAL, 0.85, None, 1),
    _p("PASSWORD_ASSIGNMENT", r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{6,})", C.CREDENTIAL, S.HIGH, 0.75, None, 1),
    # "my password is hunter2": the value must mix letters and digits, so prose like "password is required" stays clean
    _p("PASSWORD_ASSIGNMENT", r"(?i)\b(?:password|passwd|passcode|pwd)\s+(?:is|was)\s+(?:now\s+|still\s+)?[\"']?((?=[^\s\"',;]*\d)(?=[^\s\"',;]*[a-z])[^\s\"',;]{5,}[^\s\"',;.!?])", C.CREDENTIAL, S.HIGH, 0.7, None, 1),
    _p("CREDIT_CARD", r"\b(?:\d[ -]?){12,18}\d\b", C.FINANCIAL, S.CRITICAL, 0.95, luhn_ok),
    _p("IBAN", r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b", C.FINANCIAL, S.HIGH, 0.95, iban_ok),
    _p("US_SSN", r"\b\d{3}-\d{2}-\d{4}\b", C.PII, S.CRITICAL, 0.85, us_ssn_ok),
    _p("ISRAELI_ID", r"(?i)(?:ת\.?ז\.?|תעודת זהות|teudat zehut|israeli id|\bID\b(?: number| no\.?)?)\s*[:#]?\s*(\d{9})\b", C.PII, S.HIGH, 0.85, israeli_id_ok, 1),
    _p("EMAIL_ADDRESS", r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", C.PII, S.MEDIUM, 0.95),
    _p("PHONE_NUMBER", r"(?<![\w+])\+?\d{1,3}[ \-.]?\(?\d{2,4}\)?[ \-.]?\d{3,4}[ \-.]?\d{3,4}\b", C.PII, S.MEDIUM, 0.6),
    _p("IP_ADDRESS", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", C.PII, S.LOW, 0.7),
    _p("GENERIC_SECRET", r"(?i)\b(?:token|secret|bearer|apikey|api_key|key)\b[^A-Za-z0-9]{1,5}([A-Za-z0-9_\-+/=]{24,200})", C.SECRET, S.HIGH, 0.7, high_entropy, 1),
]

# Intellectual property markers. Run by scan_extended (detector "ip"), not
# by the masking verifier. Markings are matched case-sensitively in upper
# case or as fixed multi-word Title Case phrases, so "confidential" in a
# sentence does not trigger. Every alternative starts with a distinct
# literal word, which keeps the scan linear.
IP_PATTERNS: list[Pattern] = [
    _p(
        "CONFIDENTIALITY_MARKING",
        r"(?<![\w-])(?:(?:STRICTLY|HIGHLY|COMPANY)\s+CONFIDENTIAL|CONFIDENTIAL(?:\s+AND\s+PROPRIETARY)?"
        r"|PROPRIETARY(?:\s+AND\s+CONFIDENTIAL)?|INTERNAL\s+USE\s+ONLY|FOR\s+INTERNAL\s+USE|TRADE\s+SECRETS?"
        r"|NOT\s+FOR\s+(?:PUBLIC\s+)?DISTRIBUTION|DO\s+NOT\s+(?:DISTRIBUTE|FORWARD)"
        r"|ATTORNEY[-\s]CLIENT\s+PRIVILEGED|PRIVILEGED\s+(?:AND|&)\s+CONFIDENTIAL"
        r"|(?:Strictly|Highly|Company)\s+Confidential|Confidential\s+(?:and|&)\s+Proprietary"
        r"|Proprietary\s+(?:and|&)\s+Confidential|Internal\s+Use\s+Only|Trade\s+Secrets?\b"
        r"|Not\s+for\s+(?:Public\s+)?Distribution|Attorney[-\s]Client\s+Privileged)(?![\w-])",
        C.INTELLECTUAL_PROPERTY, S.HIGH, 0.85,
    ),
    _p(
        "PATENT_MARKER",
        r"(?i)(?<![\w-])(?:patent\s+pending|invention\s+disclosure|patent\s+application\s+(?:no\.?|number|serial)"
        r"\s*[:#]?\s*[\d/,.-]{5,20}|(?:U\.?S\.?\s+)?pat(?:ent)?\.?\s+(?:no\.?|number)\s*[:#]?\s*[\d,]{6,12})",
        C.INTELLECTUAL_PROPERTY, S.MEDIUM, 0.8,
    ),
]
IP_DETECTORS = tuple(p.name for p in IP_PATTERNS) + ("SOURCE_CODE", "PROJECT_CODENAME")

# Source code heuristic: a line "looks like code" when it matches one of
# these. Each entry also votes for a language.
_CODE_LINE = [
    ("python", re.compile(r"^(?:def |class \w+[(:]|import \w|from [\w.]+ import |elif |except\b|async def |@\w+)|:\s*$")),
    ("javascript", re.compile(r"^(?:function\b|const |let |var |export |module\.exports|require\()|=>")),
    ("java/c#", re.compile(r"^(?:public|private|protected|static|final|package|using|namespace)\b")),
    ("c/c++", re.compile(r"^#(?:include|define|ifn?def|endif|pragma)\b|::\w")),
    ("go", re.compile(r"^(?:func |package \w|type \w+ struct)|:= ")),
    ("sql", re.compile(r"(?i)^(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|create\s+(?:table|index|view)|alter\s+table)\b")),
    ("shell", re.compile(r"^(?:#!/|export \w+=|fi$|done$|then$|esac$)")),
    ("generic", re.compile(r"[;{}]\s*$|^[})\]]|^\s*(?://|/\*|\*/)|^(?:if|for|while|switch|return)\s*[(\w]")),
]
MAX_CODE_LINE = 1000


def detect_source_code(text: str, min_lines: int = 8, ratio: float = 0.4) -> tuple[int, int, str] | None:
    """(start, end, language) of a block that looks like source code."""
    if text.count("\n") + 1 < min_lines:
        return None
    code = total = 0
    first = last = None
    votes: dict[str, int] = {}
    pos = 0
    for line in text.split("\n"):
        start, pos = pos, pos + len(line) + 1
        stripped = line.strip()
        if not stripped:
            continue
        total += 1
        if len(stripped) > MAX_CODE_LINE:
            continue
        hit = False
        for lang, rx in _CODE_LINE:
            if rx.search(stripped):
                votes[lang] = votes.get(lang, 0) + 1
                hit = True
        if hit:
            code += 1
            first = start if first is None else first
            last = start + len(line.rstrip())
    if code < min_lines or code < ratio * total:
        return None
    specific = {k: v for k, v in votes.items() if k != "generic"}
    language = max(specific, key=specific.get) if specific else "unknown"
    return first, last, language


# Presidio entity -> (category, severity). Types not listed fall back to PII/MEDIUM.
PRESIDIO_MAP: dict[str, tuple[Category, Severity]] = {
    "PERSON": (C.PII, S.MEDIUM),
    "ORGANIZATION": (C.PII, S.MEDIUM),
    "EMAIL_ADDRESS": (C.PII, S.MEDIUM),
    "PHONE_NUMBER": (C.PII, S.MEDIUM),
    "LOCATION": (C.PII, S.LOW),
    "IP_ADDRESS": (C.PII, S.LOW),
    "CREDIT_CARD": (C.FINANCIAL, S.CRITICAL),
    "IBAN_CODE": (C.FINANCIAL, S.HIGH),
    "US_BANK_NUMBER": (C.FINANCIAL, S.HIGH),
    "CRYPTO": (C.FINANCIAL, S.HIGH),
    "US_SSN": (C.PII, S.CRITICAL),
    "US_PASSPORT": (C.PII, S.HIGH),
    "US_DRIVER_LICENSE": (C.PII, S.HIGH),
    "US_ITIN": (C.PII, S.HIGH),
    "UK_NHS": (C.HEALTH, S.HIGH),
    "MEDICAL_LICENSE": (C.HEALTH, S.HIGH),
}
# High-noise NER types that are not sensitive on their own.
PRESIDIO_IGNORE_DEFAULT = ("DATE_TIME", "NRP", "URL")

# Credit-card-like digit runs that Presidio sometimes flags without a valid
# checksum; the validator is the authority.
_PRESIDIO_VALIDATORS = {"CREDIT_CARD": luhn_ok, "IBAN_CODE": iban_ok, "US_SSN": us_ssn_ok}

SEPARATOR = "\n\u2063\n"  # joins segments for one NER pass; never inside a span


VALIDATORS = {"luhn": luhn_ok, "iban": iban_ok, "israeli_id": israeli_id_ok, "us_ssn": us_ssn_ok}


def compile_custom_rules(rules: list[dict]) -> list[Pattern]:
    out = []
    for rule in rules or []:
        validator = rule.get("validator")
        if validator and validator not in VALIDATORS:
            raise ValueError(f"custom rule {rule['name']}: unknown validator {validator!r}")
        out.append(
            Pattern(
                str(rule["name"]).upper(),
                regex.compile(rule["pattern"], regex.IGNORECASE if rule.get("ignore_case") else 0),
                Category.parse(rule.get("category", "CUSTOM")),
                Severity.parse(rule.get("severity", "HIGH")),
                float(rule.get("confidence", 0.9)),
                VALIDATORS.get(validator) if validator else None,
                int(rule.get("group", 0)),
                CUSTOM_RULE_TIMEOUT,
            )
        )
    return out


def check_rule_performance(pattern: Pattern) -> None:
    """Reject a rule that backtracks catastrophically on simple inputs, so the
    admin gets an error when saving instead of blocked traffic later."""
    for probe in _REDOS_PROBES:
        try:
            list(pattern.regex.finditer(probe, timeout=CUSTOM_RULE_TIMEOUT / 5))
        except TimeoutError:
            raise ValueError(
                f"custom rule {pattern.name}: pattern is too slow (catastrophic "
                "backtracking, e.g. nested quantifiers such as (a+)+)"
            ) from None


class DLPDetector:
    """Engine A. `legacy_engine` is the existing src.dlp_engine.DLPEngine
    (FlashText terms + Presidio); it may be None in tests."""

    def __init__(
        self,
        legacy_engine=None,
        custom_rules: list[dict] | None = None,
        use_presidio: bool = True,
        presidio_ignore=PRESIDIO_IGNORE_DEFAULT,
        presidio_min_score: float = 0.5,
    ):
        self.legacy = legacy_engine
        self.patterns = BUILTIN_PATTERNS + compile_custom_rules(custom_rules or [])
        self.use_presidio = use_presidio
        self.presidio_ignore = set(presidio_ignore or ())
        self.disabled: set[str] = set()  # detector / Presidio entity names switched off
        self.presidio_min_score = presidio_min_score
        # Extended detection (see scan_extended); set up by the runtime.
        self.edm = None  # src.dual.edm.EdmIndex
        self.fingerprints = None  # src.dual.fingerprint.FingerprintIndex
        self.learned = None  # src.dual.learning.SyncLearner
        self.ip_markers = True
        self.source_code = True
        self.source_code_min_lines = 8
        self._code_names: re.Pattern | None = None

    def set_code_names(self, names: list[str]) -> None:
        """Internal project code names, matched as whole words, any case."""
        names = sorted({str(n).strip() for n in names or [] if str(n).strip()}, key=len, reverse=True)
        self._code_names = (
            re.compile(r"(?i)(?<!\w)(?:" + "|".join(re.escape(n) for n in names) + r")(?!\w)") if names else None
        )

    # Pure, synchronous: also used by the masking verifier and responses.
    def scan_patterns(self, segment: Segment) -> list[Finding]:
        findings = []
        text = segment.text
        for pat in self.patterns:
            for m in pat.finditer(text):
                start, end = m.span(pat.group)
                if start < 0 or end <= start:
                    continue
                value = text[start:end]
                if pat.validator is not None and not pat.validator(value):
                    continue
                findings.append(
                    Finding(
                        engine="dlp",
                        segment_id=segment.id,
                        start=start,
                        end=end,
                        entity_type=pat.name,
                        category=pat.category,
                        severity=pat.severity,
                        confidence=pat.confidence,
                        detector="regex+validator" if pat.validator else "regex",
                        value=value,
                        validated=pat.validator is not None,
                    )
                )
        return findings

    def scan_terms(self, segment: Segment) -> list[Finding]:
        if self.legacy is None:
            return []
        from src.dlp_engine import fold_case

        out = []
        hits = self.legacy.keyword_processor.extract_keywords(
            fold_case(segment.text), span_info=True
        )
        for _kw, start, end in hits:
            out.append(
                Finding(
                    engine="dlp",
                    segment_id=segment.id,
                    start=start,
                    end=end,
                    entity_type="CONFIDENTIAL_TERM",
                    category=Category.CONFIDENTIAL,
                    severity=Severity.HIGH,
                    confidence=1.0,
                    detector="keyword",
                    value=segment.text[start:end],
                    validated=True,
                )
            )
        return out

    def scan_extended(self, segment: Segment) -> list[Finding]:
        """EDM, document fingerprints, intellectual property markers and
        values learned from Engine B (see learning.SyncLearner)."""
        out: list[Finding] = []
        off = self.disabled
        for name, index in (("edm", self.edm), ("fingerprint", self.fingerprints), ("learned", self.learned)):
            if index and name not in off:
                out += index.scan_segment(segment)
        if "ip" not in off:
            out += self._scan_ip(segment)
        return out

    def _scan_ip(self, segment: Segment) -> list[Finding]:
        text = segment.text
        out = []

        def add(start, end, etype, category, severity, confidence, reason=""):
            out.append(Finding(
                engine="dlp", segment_id=segment.id, start=start, end=end, entity_type=etype, category=category,
                severity=severity, confidence=confidence, detector="ip", value=text[start:end], reason=reason,
            ))

        if self.ip_markers:
            for pat in IP_PATTERNS:
                if pat.name in self.disabled:
                    continue
                for m in pat.finditer(text):
                    add(*m.span(), pat.name, pat.category, pat.severity, pat.confidence)
        if self._code_names is not None and "PROJECT_CODENAME" not in self.disabled:
            for m in self._code_names.finditer(text):
                add(*m.span(), "PROJECT_CODENAME", C.INTELLECTUAL_PROPERTY, S.HIGH, 0.9, "internal project code name")
        if self.source_code and "SOURCE_CODE" not in self.disabled:
            block = detect_source_code(text, self.source_code_min_lines)
            if block:
                add(block[0], block[1], "SOURCE_CODE", C.SOURCE_CODE, S.MEDIUM, 0.75, f"looks like {block[2]} source code")
        return out

    async def scan_presidio(self, segments: list[Segment], request_id: str) -> list[Finding]:
        legacy = self.legacy
        if not (self.use_presidio and legacy is not None and legacy.ml_enabled and legacy.analyzer):
            return []
        # One NER pass over all segments, mapped back by offset.
        offsets = []
        pieces = []
        cursor = 0
        for seg in segments:
            offsets.append((cursor, cursor + len(seg.text), seg))
            pieces.append(seg.text)
            cursor += len(seg.text) + len(SEPARATOR)
        joined = SEPARATOR.join(pieces)
        if not joined.strip():
            return []
        spans: list = []
        stats = {"pii_types": {}}
        await legacy._analyze_ml(joined, spans, stats, request_id)
        out = []
        for start, end, etype in spans:
            if etype in self.presidio_ignore or etype in self.disabled:
                continue
            for seg_start, seg_end, seg in offsets:
                if seg_start <= start < seg_end:
                    s, e = start - seg_start, min(end, seg_end) - seg_start
                    value = seg.text[s:e]
                    validator = _PRESIDIO_VALIDATORS.get(etype)
                    if validator and not validator(value):
                        break
                    category, severity = PRESIDIO_MAP.get(etype, (C.PII, S.MEDIUM))
                    out.append(
                        Finding(
                            engine="dlp",
                            segment_id=seg.id,
                            start=s,
                            end=e,
                            entity_type=etype,
                            category=category,
                            severity=severity,
                            confidence=0.85,
                            detector="presidio",
                            value=value,
                            validated=validator is not None,
                        )
                    )
                    break
        return out

    async def analyze(self, segments: list[Segment], request_id: str = "unknown") -> EngineResult:
        started = time.perf_counter()
        try:
            findings: list[Finding] = []
            for seg in segments:
                findings += self.scan_patterns(seg)
                findings += self.scan_terms(seg)
                findings += self.scan_extended(seg)
            findings += await self.scan_presidio(segments, request_id)
            status = EngineStatus.OK
            error = ""
        except asyncio.TimeoutError:
            findings, status, error = [], EngineStatus.TIMEOUT, "presidio timeout"
        except Exception as e:  # fail closed upstream: status is not OK
            findings, status, error = [], EngineStatus.FAILED, type(e).__name__
        return EngineResult(
            engine="dlp",
            status=status,
            findings=_dedupe(findings),
            latency_ms=(time.perf_counter() - started) * 1000,
            error=error,
        )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Same span reported by several detectors: keep the most severe."""
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.segment_id, f.start, f.end)
        cur = best.get(key)
        if cur is None or (f.severity, f.validated, f.confidence) > (
            cur.severity,
            cur.validated,
            cur.confidence,
        ):
            best[key] = f
    return sorted(best.values(), key=lambda f: (f.segment_id, f.start or 0))
