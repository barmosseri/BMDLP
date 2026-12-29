"""Shared data types for the dual pipeline.

Nothing here holds a copy of a detected value except `Finding.value`, which
lives only for the duration of one request and is never logged or stored;
events carry `value_hash` instead.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Action(str, Enum):
    ALLOW = "allow"
    ALERT = "alert"  # forwarded unchanged; the security team is alerted, the user is not interrupted
    WARN = "warn"  # forwarded unchanged; logged, alerted, client is notified
    MASK = "mask"
    REVIEW = "review"  # blocked now, analyst case opened
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return _ACTION_RANK[self]

    @staticmethod
    def strictest(*actions: "Action") -> "Action":
        return max(actions, key=lambda a: a.rank, default=Action.ALLOW)


_ACTION_RANK = {Action.ALLOW: 0, Action.ALERT: 1, Action.WARN: 2, Action.MASK: 3, Action.REVIEW: 4, Action.BLOCK: 5}
ACTIONS = tuple(a.value for a in Action)


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value) -> "Severity":
        if isinstance(value, Severity):
            return value
        return cls[str(value).strip().upper()]


class Category(str, Enum):
    PII = "PII"
    FINANCIAL = "FINANCIAL"
    CREDENTIAL = "CREDENTIAL"
    SECRET = "SECRET"  # nosec B105 - not a credential
    HEALTH = "HEALTH"
    CONFIDENTIAL = "CONFIDENTIAL"
    SOURCE_CODE = "SOURCE_CODE"
    INTELLECTUAL_PROPERTY = "INTELLECTUAL_PROPERTY"
    CUSTOM = "CUSTOM"

    @classmethod
    def parse(cls, value) -> "Category":
        try:
            return cls(str(value).strip().upper())
        except ValueError:
            return cls.CUSTOM


class EngineStatus(str, Enum):
    OK = "ok"
    DISABLED = "disabled"
    FAILED = "failed"
    TIMEOUT = "timeout"
    INVALID_OUTPUT = "invalid_output"
    REFUSED = "refused"  # e.g. external runtime not acknowledged


@dataclass
class Segment:
    """One inspectable piece of text and where it came from."""

    id: str
    location: str  # e.g. "body:$.messages[0].content", "query:q", "path"
    text: str
    maskable: bool = True
    file_name: str = ""  # name of the file the text was read from, if any


@dataclass
class Finding:
    engine: str  # "dlp" | "gemma"
    segment_id: str
    start: int | None
    end: int | None
    entity_type: str
    category: Category
    severity: Severity
    confidence: float
    detector: str
    value: str = field(default="", repr=False)
    validated: bool = False
    reason: str = ""

    @property
    def located(self) -> bool:
        return self.start is not None and self.end is not None

    @property
    def value_hash(self) -> str:
        digest = hashlib.sha256(self.value.encode("utf-8", "surrogatepass"))
        return digest.hexdigest()[:16]

    def overlaps(self, other: "Finding") -> bool:
        return (
            self.located
            and other.located
            and self.segment_id == other.segment_id
            and self.start < other.end
            and other.start < self.end
        )

    def summary(self) -> dict:
        """Loggable view: no value, only metadata and a short hash."""
        return {
            "engine": self.engine,
            "segment": self.segment_id,
            "span": [self.start, self.end] if self.located else None,
            "type": self.entity_type,
            "category": self.category.value,
            "severity": self.severity.name,
            "confidence": round(self.confidence, 3),
            "detector": self.detector,
            "validated": self.validated,
            "value_hash": self.value_hash if self.value else None,
        }


@dataclass
class EngineResult:
    engine: str
    status: EngineStatus
    findings: list[Finding] = field(default_factory=list)
    latency_ms: float = 0.0
    error: str = ""
    overall_risk: str = ""
    assessment: dict | None = None  # Engine B's whole-request judgement (intent, risk, recommendation)


@dataclass
class CorrelatedFinding:
    segment_id: str
    start: int | None
    end: int | None
    entity_types: list[str]
    category: Category
    severity: Severity
    sources: set[str]
    status: str  # agreed | dlp_only | gemma_only | gemma_unlocated
    members: list[Finding] = field(default_factory=list, repr=False)
    fp: str = ""  # keyed fingerprint of the value (learning / exceptions), never the value

    def summary(self) -> dict:
        out = {
            "segment": self.segment_id,
            "span": [self.start, self.end] if self.start is not None else None,
            "types": self.entity_types,
            "category": self.category.value,
            "severity": self.severity.name,
            "sources": sorted(self.sources),
            "status": self.status,
        }
        if self.fp:
            out["fp"] = self.fp
        return out


@dataclass
class Decision:
    action: Action
    reason_codes: list[str]
    findings: list[CorrelatedFinding] = field(default_factory=list)
    to_mask: list[CorrelatedFinding] = field(default_factory=list)
