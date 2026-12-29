"""Deterministic policy decision.

Same inputs, same policy -> same decision, with a reason code for every
rule that fired. The order of strictness is ALLOW < ALERT < WARN < MASK < REVIEW < BLOCK
and the final action is the strictest one any rule produced. No rule can
make a decision less strict than another rule's; in particular nothing the
model says can turn a deterministic hit into ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from src.deep_inspect import KEYWORD_ONLY_METHODS, unscannable_kind
from src.dual.models import Action, Category, CorrelatedFinding, Decision, EngineResult, EngineStatus, Severity

DEFAULT_CATEGORY_ACTIONS = {
    "PII": "mask",
    "FINANCIAL": "mask",
    "CREDENTIAL": "block",
    "SECRET": "block",  # nosec B105 - not a credential
    "HEALTH": "mask",
    "CONFIDENTIAL": "mask",
    "SOURCE_CODE": "review",
    "INTELLECTUAL_PROPERTY": "review",
    "CUSTOM": "mask",
}
DEFAULT_UNSCANNABLE = {"encrypted": "block", "oversized": "block", "corrupted": "block", "unsupported": ""}


@dataclass
class Policy:
    min_severity: Severity = Severity.MEDIUM
    category_actions: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_CATEGORY_ACTIONS))
    pattern_actions: dict[str, str] = field(default_factory=dict)
    on_dlp_only: str = "review"
    on_gemma_only: str = "review"
    on_gemma_unlocated: str = "review"
    on_engine_failure: str = "block"
    on_unsupported_content: str = "block"
    # Files that cannot be inspected, by kind; "" follows on_unsupported_content.
    unscannable: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_UNSCANNABLE))
    on_file_type_mismatch: str = "alert"
    min_gemma_confidence: float = 0.5

    @classmethod
    def from_config(cls, cfg) -> "Policy":
        if cfg is None:
            return cls()
        data = cfg if isinstance(cfg, dict) else cfg.model_dump()
        actions = dict(DEFAULT_CATEGORY_ACTIONS)
        actions.update({k.upper(): v for k, v in (data.get("category_actions") or {}).items()})
        return cls(
            min_severity=Severity.parse(data.get("min_severity", "MEDIUM")),
            category_actions=actions,
            pattern_actions={k.upper(): v.lower() for k, v in (data.get("pattern_actions") or {}).items()},
            on_dlp_only=data.get("on_dlp_only", "review"),
            on_gemma_only=data.get("on_gemma_only", "review"),
            on_gemma_unlocated=data.get("on_gemma_unlocated", "review"),
            on_engine_failure=data.get("on_engine_failure") or "block",
            on_unsupported_content=data.get("on_unsupported_content", "block"),
            unscannable={**DEFAULT_UNSCANNABLE, **{k: (v or "").lower() for k, v in (data.get("unscannable") or {}).items()}},
            on_file_type_mismatch=(data.get("on_file_type_mismatch") or "alert").lower(),
            min_gemma_confidence=float(data.get("min_gemma_confidence", 0.5)),
        )

    def unscannable_action(self, kind: str) -> Action:
        """Action for a file that cannot be inspected because it is
        encrypted, oversized, corrupted or of an unsupported type."""
        return Action(self.unscannable.get(kind) or self.on_unsupported_content)

    def category_action(self, category: Category) -> Action:
        return Action(self.category_actions.get(category.value, "block"))

    def finding_action(self, category: Category, entity_types) -> Action:
        """A per-pattern action (pattern_actions) overrides the category's."""
        own = [Action(self.pattern_actions[t]) for t in entity_types if t in self.pattern_actions]
        return Action.strictest(*own) if own else self.category_action(category)


def decide(
    policy: Policy,
    dlp: EngineResult,
    gemma: EngineResult | None,
    correlated: list[CorrelatedFinding],
    unsupported: str | None,
    maskable: dict[str, bool],
    gemma_required: bool = True,
    content=None,
) -> Decision:
    """`content` is the NormalizedRequest: its unscannable files, file type
    mismatches and decoded (derived) segments add rules of their own."""
    actions: list[Action] = [Action.ALLOW]
    reasons: list[str] = []

    if unsupported:
        _unsupported_rule(policy, unsupported, actions, reasons)
    if content is not None:
        correlated = _content_rules(policy, content, correlated, actions, reasons)

    if dlp.status != EngineStatus.OK:
        actions.append(Action(policy.on_engine_failure))
        reasons.append(f"ENGINE_FAILURE:dlp:{dlp.status.value}")
    if gemma_required:
        if gemma is None or gemma.status != EngineStatus.OK:
            status = gemma.status.value if gemma else "missing"
            detail = f":{gemma.error}" if gemma and gemma.error else ""
            actions.append(Action(policy.on_engine_failure))
            reasons.append(f"ENGINE_FAILURE:gemma:{status}{detail}")
    if any(r.startswith("ENGINE_FAILURE:") for r in reasons) and Action(policy.on_engine_failure).rank < Action.MASK.rank:
        reasons.append("FAIL_OPEN")

    relevant = [c for c in correlated if _relevant(policy, c)]
    to_mask: list[CorrelatedFinding] = []
    for c in relevant:
        action = policy.finding_action(c.category, c.entity_types)
        code = f"{c.status.upper()}:{c.category.value}:{'+'.join(c.entity_types)}"
        if c.status == "dlp_only":
            action = Action.strictest(action, Action(policy.on_dlp_only))
        elif c.status == "gemma_only":
            action = Action.strictest(action, Action(policy.on_gemma_only))
        elif c.status == "gemma_unlocated":
            action = Action.strictest(action, Action(policy.on_gemma_unlocated), Action.REVIEW)
        if c.start is not None:
            if action.rank >= Action.MASK.rank:
                to_mask.append(c)
            if action == Action.MASK and not maskable.get(c.segment_id, False):
                action = Action.BLOCK
                code += ":UNMASKABLE_LOCATION"
        actions.append(action)
        reasons.append(f"{code}->{action.value}")

    final = Action.strictest(*actions)
    if final == Action.ALLOW:
        reasons.append("NO_POLICY_RELEVANT_FINDINGS" if not relevant else "ALLOWED_BY_POLICY")
    return Decision(final, reasons, correlated, to_mask if final == Action.MASK else [])


def _unsupported_rule(policy: Policy, unsupported: str, actions, reasons) -> None:
    kind = unscannable_kind(unsupported)
    if kind == "unsupported":
        actions.append(Action(policy.on_unsupported_content))
        reasons.append(f"UNSUPPORTED_CONTENT:{unsupported}")
    else:
        actions.append(policy.unscannable_action(kind))
        reasons.append(f"UNSCANNABLE_{kind.upper()}:request:{unsupported}")


def _content_rules(policy: Policy, content, correlated: list[CorrelatedFinding], actions, reasons):
    seen = set()
    for kind, label, code in getattr(content, "unscannable", None) or ():
        if (kind, code) in seen:
            continue
        seen.add((kind, code))
        actions.append(policy.unscannable_action(kind))
        reasons.append(f"UNSCANNABLE_{kind.upper()}:{label}:{code}")
    for reason in dict.fromkeys(getattr(content, "content_reasons", None) or ()):
        if reason.startswith("FILE_TYPE_MISMATCH:"):
            actions.append(Action(policy.on_file_type_mismatch))
        reasons.append(reason)
    if not getattr(content, "derived", None):
        return correlated
    # A finding in a decoded segment that is also plainly visible in the
    # original text is a duplicate; one that only decoding revealed is the
    # point of decoding and is reported as obfuscation.
    kept, hidden = [], {}
    for c in correlated:
        method = content.derived_method(c.segment_id)
        if method is None:
            kept.append(c)
            continue
        if method in KEYWORD_ONLY_METHODS and "CONFIDENTIAL_TERM" not in c.entity_types:
            continue
        if content.covered(c.segment_id, _finding_value(content, c)):
            continue
        kept.append(c)
        hidden.setdefault(method, set()).update(c.entity_types)
    for method, types in hidden.items():
        reasons.append(f"OBFUSCATION_DETECTED:{method}:{'+'.join(sorted(types))}")
    return kept


def _finding_value(content, c: CorrelatedFinding) -> str:
    for m in c.members:
        if m.value:
            return m.value
    if c.start is not None and c.end is not None:
        try:
            return content.segment(c.segment_id).text[c.start:c.end]
        except (KeyError, AttributeError):
            pass
    return ""


def escalate(decision: Decision, target: Action, reason: str) -> Decision:
    """Make `decision` stricter, never weaker: the AI verdict and the
    behaviour score are advisory signals that can only add caution on top
    of the deterministic rules."""
    if target.rank <= decision.action.rank:
        return decision
    to_mask = decision.to_mask if target == Action.MASK else []
    return Decision(target, decision.reason_codes + [reason], decision.findings, to_mask)


def _relevant(policy: Policy, c: CorrelatedFinding) -> bool:
    if c.severity < policy.min_severity:
        return False
    if c.sources == {"gemma"}:
        conf = max((m.confidence for m in c.members), default=0.0)
        if conf < policy.min_gemma_confidence:
            return False
    return True
