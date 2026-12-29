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
import dataclasses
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
    # Not inside a dotted version/build number ("2.20261209.01.00", "10.0.19045.1234").
    _p("PHONE_NUMBER", r"(?<![\w+])(?<!\d\.)\+?\d{1,3}[ \-.]?\(?\d{2,4}\)?[ \-.]?\d{3,4}[ \-.]?\d{3,4}\b(?!\.\d)", C.PII, S.MEDIUM, 0.6),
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

# Source code detection scores several independent characteristics instead of
# trusting any single match: the word "function" or one "SELECT ... FROM"
# line in prose is not source code, but a definition, an import and a few
# variable declarations together are. Every regex below runs on one stripped
# line of at most MAX_CODE_LINE characters and is anchored or starts with a
# literal, so the scan stays linear in the size of the text.
#
# A line "looks like code" when it matches one of these. Each entry also
# votes for a language.
_CODE_LINE = [
    ("python", re.compile(r"^(?:def |class \w+[(:]|import \w|from [\w.]+ import |elif |except\b|async def |@\w+)|:\s*$")),
    ("javascript", re.compile(r"^(?:function\b|const |let |var |export |module\.exports|require\()|=>")),
    ("java/c#", re.compile(r"^(?:public|private|protected|static|final|package|using|namespace)\b|^\[(?:Serializable|Authorize|HttpGet|HttpPost|Obsolete|ApiController|Route)\b")),
    ("c/c++", re.compile(r"^#(?:include|define|ifn?def|endif|pragma)\b|::\w")),
    ("go", re.compile(r"^(?:func |package \w|type \w+ struct)|:= ")),
    ("sql", re.compile(r"(?i)^(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|create\s+(?:table|index|view)|alter\s+table)\b")),
    ("shell", re.compile(r"^(?:#!/|export \w+=|fi$|done$|then$|esac$)")),
    ("powershell", re.compile(r"^(?:\$\w+(?:\.\w+)*\s*[+\-]?=|param\s*\(|\[CmdletBinding)|(?<![\w-])(?:Get|Set|New|Remove|Invoke|Start|Stop|Add|Write|Import|Export|Select|Where|ForEach|ConvertTo|ConvertFrom)-[A-Z][A-Za-z]+\b")),
    ("html", re.compile(r"(?i)^<(?:!DOCTYPE\s+html|/?(?:html|head|body|script|iframe|style|div|span|form|input|meta|link|table|ul|li)\b)")),
    ("dockerfile", re.compile(r"^(?:FROM|RUN|COPY|ADD|CMD|ENTRYPOINT|WORKDIR|ENV|EXPOSE|ARG|USER|LABEL|VOLUME|HEALTHCHECK)\s+\S")),
    ("terraform", re.compile(r'^(?:resource|data|module|provider|variable|output|locals|terraform)\b[\w" -]*\{\s*$')),
    ("generic", re.compile(r"[;{}]\s*$|^[})\]]|^\s*(?://|/\*|\*/)|^(?:if|for|while|switch|return)\s*[(\w]")),
]
MAX_CODE_LINE = 1000

# Characteristics shared by most languages. Counted once each, except
# variable declarations, which need at least two.
_FUNCTION_DECL = re.compile(
    r"^(?:(?:async\s+)?def\s+\w+\s*\("  # python
    r"|(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*[\w$]+\s*\("  # javascript
    r"|(?:export\s+)?(?:const|let|var)\s+[\w$]+\s*=\s*(?:async\s+)?(?:function\b|\([^)\n]*\)\s*=>|[\w$]+\s*=>)"
    r"|(?:(?:public|private|protected|internal|static|final|abstract|override|virtual|async|synchronized)\s+)+[\w<>\[\],.?]+\s+\w+\s*\("  # java/c#
    r"|func\s+(?:\([^)\n]*\)\s*)?\w+\s*\("  # go
    r"|(?i:function)\s+\w+(?:-\w+)+"  # powershell Verb-Noun
    r"|\w+\s*\(\)\s*\{)"  # shell
)
_CLASS_DECL = re.compile(
    r"^(?:export\s+(?:default\s+)?)?(?:(?:public|private|protected|internal|abstract|final|static|sealed|partial|data)\s+)*"
    r"(?:class|interface|struct|enum)\s+\w+(?:<[^>\n]*>)?\s*(?:[:({]|extends\b|implements\b|$)"
    r"|^type\s+\w+\s+(?:struct|interface)\s*\{"
)
_IMPORT = re.compile(
    r"^(?:import\s+(?:[\w.*]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.*]+(?:\s+as\s+\w+)?)*\s*;?$|static\s|[\w*{][^\n]*\sfrom\s+['\"]|['\"])"
    r"|from\s+[\w.]+\s+import\s|(?:const|let|var)\s+[\w${}, ]+=\s*require\s*\("
    r"|require\s*\(?\s*['\"]|using\s+(?:static\s+)?[\w.]+\s*;|#include\s*[<\"]|package\s+[\w.]+\s*;?$"
    r"|Import-Module\s|library\s*\(|use\s+[\w:]+(?:::\w+)*\s*;)"
)
_VARIABLE = re.compile(
    r"^(?:(?:export\s+)?(?:const|let|var)\s+[\w$]+\s*[=:]"
    r"|\w+(?:\s*,\s*\w+)*\s*:=\s"  # go
    r"|\$\w+\s*=[^=]"  # powershell / php
    r"|(?:final\s+)?(?:int|long|short|byte|char|bool|boolean|double|float|decimal|string|String|var|auto)\s+\w+\s*=[^=])"
)
# Language-specific constructs (named by the language they indicate).
_CONSTRUCTS = [
    ("sql", re.compile(r"(?i)^(?:select\s.+\sfrom\b|insert\s+into\s|update\s+\w+\s+set\s|create\s+(?:table|view|index|procedure)\s|alter\s+table\s)")),
    ("powershell", re.compile(r"(?<![\w-])(?:Get|Set|New|Remove|Invoke)-[A-Z][A-Za-z]+\b")),
    ("shell", re.compile(r"^#!\s*/(?:usr/)?bin/(?:env\s+)?(?:ba|z|k)?sh\b")),
    ("html", re.compile(r"(?i)^<(?:!DOCTYPE\s+html|html\b|script\b|iframe\b)|<script\b")),
    ("terraform", re.compile(r'^(?:(?:resource|data)\s+"[\w-]+"\s+"[\w-]+"|(?:module|provider|variable|output)\s+"[\w-]+"|terraform)\s*\{')),
]
_EXCEPTION = re.compile(
    r"^(?:try\s*[:{]|try$|except(?:\s+[\w.(), ]+(?:\s+as\s+\w+)?)?\s*:$|(?:\}\s*)?catch\s*(?:\(|\{)"
    r"|(?:\}\s*)?finally\s*[:{]|finally$)"
)
# A call or control statement opening a block: "if (x) {", "foo(a, b) {".
_CALL_BLOCK = re.compile(r"[\w$]\s*\([^()\n]*\)\s*\{$")
# Decorators, annotations, attributes and module exports.
_LANGUAGE_MARKERS = [
    ("java/c#", re.compile(r"^@(?:Override|Deprecated|Autowired|Component|Service|Repository|Controller|RestController"
                           r"|Entity|Bean|Configuration|Test|SuppressWarnings|FunctionalInterface)\b")),
    ("python", re.compile(r"^@\w+(?:\.\w+)*(?:\(.*\))?$")),
    ("java/c#", re.compile(r"^\[(?:Serializable|Authorize|AllowAnonymous|HttpGet|HttpPost|HttpPut|HttpDelete|Obsolete"
                           r"|ApiController|Route|Fact|Theory|TestMethod|DllImport)\b")),
    ("javascript", re.compile(r"^export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|interface|type|enum)\b")),
]
# Infrastructure as code: two lines of the same kind must both appear.
_IAC = {
    "kubernetes": (re.compile(r"^apiVersion:\s*[\w./-]+\s*$"), re.compile(r"^kind:\s*[A-Z]\w+\s*$")),
    "dockerfile": (re.compile(r"^FROM\s+\S+"), re.compile(r"^(?:RUN|COPY|ADD|CMD|ENTRYPOINT|WORKDIR|EXPOSE)\s+\S")),
    "ansible": (re.compile(r"^-?\s*hosts:\s*\S"), re.compile(r"^-?\s*(?:tasks|roles|handlers):\s*$")),
}
# Secrets inside code raise its score: code that carries credentials is the
# worst case to leak. (They are also reported on their own by the patterns.)
_SECRET_IN_CODE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret)[\"']?\s*[:=]\s*[\"'][^\"'\n]{4,}[\"']"
)
_PRIVATE_KEY_LINE = re.compile(r"^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_CONN_STRING_PARTS = (
    re.compile(r"(?i)\b(?:server|host|data source)\s*="),
    re.compile(r"(?i)\b(?:user id|uid|user)\s*="),
    re.compile(r"(?i)\b(?:password|pwd)\s*="),
)

CODE_EXTENSIONS = frozenset({
    ".py", ".pyw", ".ipynb", ".java", ".kt", ".scala", ".groovy", ".cs", ".vb", ".fs", ".js", ".jsx", ".mjs", ".cjs",
    ".ts", ".tsx", ".go", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".swift", ".rb", ".php", ".pl", ".r",
    ".sql", ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".tf", ".tfvars", ".hcl", ".yaml", ".yml",
})
CODE_FILE_NAMES = frozenset({"dockerfile", "containerfile", "makefile", "jenkinsfile", "vagrantfile"})

# Organisational context: what makes code the organisation's own rather
# than a generic snippet. Generic internal host names and private addresses
# are always checked, inside strings and URLs only (so "threading.local"
# is not a host); domains, namespaces and repositories come from config.
_INTERNAL_HOST = re.compile(
    r"(?i)(?<=[\"'/@=])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:internal|corp|local|lan|intranet|intra|private)(?![\w-])"
)
_PRIVATE_IP = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])"
)
_STRING_LITERAL = re.compile(r"[\"'`]([A-Za-z0-9+/=_\-.]{20,200})[\"'`]")
_HEX_OR_UUID = re.compile(r"[0-9a-fA-F-]+")


def _words_regex(values, before: str = r"(?<![\w.-])", after: str = r"(?![\w-])") -> re.Pattern | None:
    values = sorted({str(v).strip() for v in values or () if str(v).strip()}, key=len, reverse=True)
    if not values:
        return None
    return re.compile(r"(?i)" + before + "(?:" + "|".join(re.escape(v) for v in values) + ")" + after)


@dataclass(frozen=True)
class OrgContext:
    """The organisation's identifiers that mark code as its own."""

    domains: re.Pattern | None = None
    namespaces: re.Pattern | None = None
    repositories: re.Pattern | None = None
    code_names: re.Pattern | None = None

    @classmethod
    def build(cls, domains=(), namespaces=(), repositories=(), code_names: re.Pattern | None = None) -> "OrgContext":
        domains = [str(d).strip().lstrip(".") for d in domains or ()]
        return cls(
            _words_regex(domains, r"(?<![\w-])(?:[a-z0-9-]+\.)*" if domains else ""),
            _words_regex(namespaces, r"(?<![\w.])", r"(?!\w)"),
            _words_regex(repositories),
            code_names,
        )


def _secret_literal(value: str) -> bool:
    return (
        high_entropy(value)
        and any(c.isdigit() for c in value)
        and any(c.isalpha() for c in value)
        and not _HEX_OR_UUID.fullmatch(value)
    )


# Code confidence: points per syntax characteristic. Starting values to be
# tuned against real traffic, not a validated model.
CODE_SCORES = {
    "function": 3, "class": 3, "import": 2, "variables": 2, "exception_handling": 2, "call_block": 2,
    "language_marker": 2, "construct": 2, "iac": 2, "code_lines": 3, "code_extension": 3,
}
# Data sensitivity: points (out of 100) per organisational or secret signal.
SENSITIVITY_SCORES = {
    "secret": 50, "private_key": 60, "high_entropy_string": 30, "internal_repository": 30,  # nosec B105 - not a credential
    "internal_namespace": 25, "project_name": 25, "internal_host": 20, "private_ip": 15,
}
CODE_TIER_MONITOR, CODE_TIER_ALERT, CODE_TIER_REVIEW = 4, 7, 10
SENSITIVITY_ALERT, SENSITIVITY_REVIEW = 25, 50
MIN_CODE_LINES = 3  # "multiple lines of code"
AST_MAX_CHARS = 200_000


@dataclass(frozen=True)
class CodeAssessment:
    start: int
    end: int
    language: str
    score: int  # code points, at most CODE_TIER_REVIEW - 1
    signals: tuple[str, ...]
    ast_verified: bool = False
    sensitivity: int = 0  # data sensitivity, 0-100

    @property
    def code_confidence(self) -> int:
        """0-100: syntax points x 10, plus 10 when a parser accepted the block."""
        return min(100, self.score * 10 + (10 if self.ast_verified else 0))

    @property
    def tier(self) -> str:
        if self.sensitivity >= SENSITIVITY_REVIEW:
            return "review"
        if self.score >= CODE_TIER_ALERT or self.sensitivity >= SENSITIVITY_ALERT:
            return "alert"
        return "monitor"

    @property
    def severity(self) -> Severity:
        if "private_key" in self.signals:
            return Severity.CRITICAL
        return {"review": Severity.HIGH, "alert": Severity.MEDIUM}.get(self.tier, Severity.LOW)

    @property
    def confidence(self) -> float:
        return self.code_confidence / 100


def is_code_file(name: str) -> bool:
    base = re.split(r"[\\/]", name or "")[-1].lower()
    if not base:
        return False
    if base in CODE_FILE_NAMES or base.startswith("dockerfile."):
        return True
    dot = base.rfind(".")
    return dot > 0 and base[dot:] in CODE_EXTENSIONS


def python_ast_ok(text: str) -> bool:
    """True when `text` parses as Python and defines something (a function,
    class, import or assignment), not just a bare expression."""
    import ast
    import textwrap

    if len(text) > AST_MAX_CHARS:
        return False
    try:
        tree = ast.parse(textwrap.dedent(text))
    except Exception:  # SyntaxError, and RecursionError/MemoryError on hostile nesting
        return False
    kinds = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom, ast.Assign,
             ast.AnnAssign)
    return any(isinstance(node, kinds) for node in tree.body)


def _indented_tail(text: str, end: int) -> int:
    """Extend a span past trailing indented lines (e.g. a closing `raise` or
    `pass` that is not itself a code-like line) so the block can parse."""
    while end < len(text):
        nl = text.find("\n", end + 1)
        stop = len(text) if nl < 0 else nl
        line = text[end:stop].lstrip("\n")
        if not line[:1].isspace() or not line.strip():
            break
        end = stop
    return end


class _CodeScan:
    """Per-line code and sensitivity signals for detect_source_code."""

    def __init__(self, org: OrgContext):
        self.org = org
        self.votes: dict[str, int] = {}
        self.found: set[str] = set()
        self.sensitive: set[str] = set()
        self.variables = 0
        self.iac_seen: dict[str, list[bool]] = {k: [False, False] for k in _IAC}
        self.iac_kind = self.construct_kind = None

    def _vote(self, lang: str, n: int = 1) -> None:
        self.votes[lang] = self.votes.get(lang, 0) + n

    def code_line(self, line: str) -> bool:
        """Record the code signatures on one stripped line; True if any."""
        hit = False
        for lang, rx in _CODE_LINE:
            if rx.search(line):
                self._vote(lang)
                hit = True
        for name, rx in (("function", _FUNCTION_DECL), ("class", _CLASS_DECL), ("import", _IMPORT),
                         ("exception_handling", _EXCEPTION)):
            if rx.search(line):
                self.found.add(name)
                hit = True
        if line.endswith("{") and _CALL_BLOCK.search(line):
            self.found.add("call_block")
            hit = True
        if _VARIABLE.search(line):
            self.variables += 1
            hit = True
        for lang, rx in _LANGUAGE_MARKERS:
            if rx.search(line):
                self.found.add("language_marker")
                self._vote(lang, 2)
                hit = True
                break
        for lang, rx in _CONSTRUCTS:
            if rx.search(line):
                self.found.add("construct")
                self.construct_kind = self.construct_kind or lang
                self._vote(lang)
                hit = True
        return self._iac_line(line) or hit

    def _iac_line(self, line: str) -> bool:
        hit = False
        for kind, pair in _IAC.items():
            for i, rx in enumerate(pair):
                if rx.search(line):
                    self.iac_seen[kind][i] = True
                    hit = True
            if self.iac_kind is None and all(self.iac_seen[kind]):
                self.iac_kind = kind
        return hit

    def sensitive_line(self, line: str) -> None:
        """Record secrets and organisational identifiers on one stripped line."""
        sensitive, org = self.sensitive, self.org
        if _SECRET_IN_CODE.search(line) or all(rx.search(line) for rx in _CONN_STRING_PARTS):
            sensitive.add("secret")
        if _PRIVATE_KEY_LINE.match(line):
            sensitive.add("private_key")
        if "high_entropy_string" not in sensitive and any(
            _secret_literal(m.group(1)) for m in _STRING_LITERAL.finditer(line)
        ):
            sensitive.add("high_entropy_string")
        if _INTERNAL_HOST.search(line) or (org.domains and org.domains.search(line)):
            sensitive.add("internal_host")
        if _PRIVATE_IP.search(line):
            sensitive.add("private_ip")
        for name, rx in (("internal_namespace", org.namespaces), ("internal_repository", org.repositories),
                         ("project_name", org.code_names)):
            if rx is not None and rx.search(line):
                sensitive.add(name)

    def language(self) -> str:
        specific = {k: v for k, v in self.votes.items() if k != "generic"}
        return self.iac_kind or (max(specific, key=specific.get) if specific else self.construct_kind or "unknown")


def detect_source_code(
    text: str, min_lines: int = 8, ratio: float = 0.4, file_name: str = "", min_score: int = CODE_TIER_MONITOR,
    org: OrgContext | None = None,
) -> CodeAssessment | None:
    """Rate `text` on two independent scales; None when its code points stay
    below `min_score`.

    * code confidence: how sure we are that it is source code, from syntax
      signatures (and, for Python, whether the block parses);
    * data sensitivity: how much it matters to the organisation, from
      secrets, high-entropy strings and the organisation's identifiers.

    A sustained block (at least `min_lines` code lines making up `ratio` of
    the non-empty lines) has at least the alert tier's code points. Syntax
    alone stays below the review tier: only sensitivity reaches it.
    """
    scan = _CodeScan(org or OrgContext())
    code = total = 0
    first = last = None
    pos = 0
    for line in text.split("\n"):
        start, pos = pos, pos + len(line) + 1
        stripped = line.strip()
        if not stripped:
            continue
        total += 1
        if len(stripped) > MAX_CODE_LINE:
            continue
        hit = scan.code_line(stripped)
        scan.sensitive_line(stripped)
        if hit:
            code += 1
            first = start if first is None else first
            last = start + len(line.rstrip())
    found = scan.found
    if scan.variables >= 2:
        found.add("variables")
    if scan.iac_kind:
        found.add("iac")
    if code >= MIN_CODE_LINES:
        found.add("code_lines")
    if file_name and is_code_file(file_name):
        found.add("code_extension")
    score = sum(CODE_SCORES[s] for s in found)
    if code >= min_lines and code >= ratio * total:
        score = max(score, CODE_TIER_ALERT)
    score = min(score, CODE_TIER_REVIEW - 1)
    if score < min_score or first is None:
        return None
    language = scan.language()
    ast_verified = language == "python" and python_ast_ok(text[first:_indented_tail(text, last)])
    sensitivity = min(100, sum(SENSITIVITY_SCORES[s] for s in scan.sensitive))
    order = list(CODE_SCORES) + list(SENSITIVITY_SCORES)
    signals = tuple(sorted(found | scan.sensitive, key=order.index))
    return CodeAssessment(first, last, language, score, signals, ast_verified, sensitivity)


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
# A name, company or place in a URL or header is a search term, a page slug or
# a product name ("youtube.com/results?search_query=elon musk"), not data
# leaving the organisation. Pattern-based PII there (e-mail, phone, ID, card)
# is still detected; bodies (prompts, forms, uploads) still get full NER.
NER_NAME_TYPES = frozenset({"PERSON", "ORGANIZATION", "LOCATION"})
_GRAPHQL_QUERY_LOCATIONS = ("query:query", "query:variables")


def _url_or_header(location: str) -> bool:
    if location.startswith(_GRAPHQL_QUERY_LOCATIONS):
        return False
    return location == "path" or location.startswith(("path#", "query:", "header:"))


# A browser User-Agent echoed in a body (site telemetry, video players): NER
# reads "AppleWebKit", "KHTML, like Gecko" and version numbers as entities.
_USER_AGENT = re.compile(r"Mozilla/\d\.\d \([^()\n]{1,200}\)[^\n\"]{0,400}")


def _in_user_agent(text: str, start: int, end: int) -> bool:
    return any(m.start() <= start and end <= m.end() for m in _USER_AGENT.finditer(text))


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
        self.source_code_min_score = CODE_TIER_MONITOR
        self.org_context = OrgContext()  # see set_org_context
        self._code_names: re.Pattern | None = None

    def set_code_names(self, names: list[str]) -> None:
        """Internal project code names, matched as whole words, any case."""
        names = sorted({str(n).strip() for n in names or [] if str(n).strip()}, key=len, reverse=True)
        self._code_names = (
            re.compile(r"(?i)(?<!\w)(?:" + "|".join(re.escape(n) for n in names) + r")(?!\w)") if names else None
        )

    def set_org_context(self, domains=(), namespaces=(), repositories=()) -> None:
        """Internal domains, code namespaces / package prefixes and repository
        names: source code that mentions them is the organisation's own."""
        self.org_context = OrgContext.build(domains, namespaces, repositories)

    # Pure, synchronous: also used by the masking verifier and responses.
    def scan_patterns(self, segment: Segment, patterns: list[Pattern] | None = None) -> list[Finding]:
        findings = []
        text = segment.text
        for pat in self.patterns if patterns is None else patterns:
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
            org = dataclasses.replace(self.org_context, code_names=self._code_names)
            code = detect_source_code(
                text, self.source_code_min_lines, file_name=segment.file_name, min_score=self.source_code_min_score,
                org=org,
            )
            if code:
                parsed = ", parsed" if code.ast_verified else ""
                add(code.start, code.end, "SOURCE_CODE", C.SOURCE_CODE, code.severity, code.confidence,
                    f"looks like {code.language} source code{parsed} (code confidence {code.code_confidence}/100, "
                    f"data sensitivity {code.sensitivity}/100, {code.tier}: {', '.join(code.signals)})")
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
                    if etype in NER_NAME_TYPES and _url_or_header(seg.location):
                        break
                    s, e = start - seg_start, min(end, seg_end) - seg_start
                    if "Mozilla/" in seg.text and _in_user_agent(seg.text, s, e):
                        break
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

    def scan_deterministic(self, segments: list[Segment]) -> list[Finding]:
        """Regex, keyword and extended detectors over every segment (CPU only)."""
        findings: list[Finding] = []
        for seg in segments:
            findings += self.scan_patterns(seg)
            findings += self.scan_terms(seg)
            findings += self.scan_extended(seg)
        return findings

    async def analyze(self, segments: list[Segment], request_id: str = "unknown") -> EngineResult:
        started = time.perf_counter()
        try:
            # Off the event loop: a large body must not stall every other connection.
            findings = await asyncio.to_thread(self.scan_deterministic, segments)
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
