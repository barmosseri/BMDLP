"""Masking engine with verification.

Replaces every span the decision marked for masking with a typed token
(`[EMAIL_ADDRESS_1]`, the number identifying the same value consistently
within one request), then proves the result:

1. no masked original value survives anywhere in the masked segment;
2. the deterministic detectors find nothing policy-relevant in it anymore;
3. the rebuilt body still parses as its declared structure.

Any failure raises MaskingError and the request is blocked.
"""

from __future__ import annotations

import json
import re

from src.dual.models import CorrelatedFinding, Segment, Severity


class MaskingError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def mask_segments(
    segments: dict[str, Segment], to_mask: list[CorrelatedFinding]
) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Returns (segment id -> masked text, segment id -> masked values)."""
    by_seg: dict[str, list[CorrelatedFinding]] = {}
    for c in to_mask:
        if c.start is None:
            continue
        by_seg.setdefault(c.segment_id, []).append(c)

    numbering: dict[tuple[str, str], int] = {}
    counters: dict[str, int] = {}
    replacements: dict[str, str] = {}
    originals: dict[str, list[str]] = {}

    for seg_id, items in by_seg.items():
        seg = segments[seg_id]
        if not seg.maskable:
            raise MaskingError("unmaskable_location")
        text = seg.text
        items.sort(key=lambda c: c.start, reverse=True)
        prev_start = len(text) + 1
        for c in items:
            if c.end > prev_start:
                raise MaskingError("overlapping_spans")
            prev_start = c.start
        # Number tokens in reading order so they are stable for the reader.
        for c in sorted(items, key=lambda c: c.start):
            label = _label(c)
            key = (label, text[c.start : c.end])
            if key not in numbering:
                counters[label] = counters.get(label, 0) + 1
                numbering[key] = counters[label]
        for c in items:
            value = text[c.start : c.end]
            token = f"[{_label(c)}_{numbering[(_label(c), value)]}]"
            text = text[: c.start] + token + text[c.end :]
            originals.setdefault(seg_id, []).append(value)
        replacements[seg_id] = text

    _mask_repeats(segments, numbering, replacements, originals)
    return replacements, originals


def _mask_repeats(segments, numbering, replacements, originals) -> None:
    # The same value elsewhere (another message, a repeated mention NER did
    # not tag twice) is masked too, with the same token, as a whole word.
    tokens: dict[str, str] = {}
    for (label, value), n in numbering.items():
        if len(value.strip()) >= 4:
            tokens[value] = f"[{label}_{n}]"
    if not tokens:
        return
    alternation = "|".join(re.escape(v) for v in sorted(tokens, key=len, reverse=True))
    pattern = re.compile(rf"(?<!\w)(?:{alternation})(?!\w)")
    for seg_id, seg in segments.items():
        if not seg.maskable:
            continue
        current = replacements.get(seg_id, seg.text)
        updated = pattern.sub(lambda m: tokens[m.group(0)], current)
        if updated != current:
            replacements[seg_id] = updated
            originals.setdefault(seg_id, []).extend(
                v for v in tokens if v in current
            )


def _label(c: CorrelatedFinding) -> str:
    top = max(c.members, key=lambda m: (m.severity, m.validated, m.confidence), default=None)
    return top.entity_type if top else c.entity_types[0]


def verify(
    detector,
    segments: dict[str, Segment],
    replacements: dict[str, str],
    originals: dict[str, list[str]],
    min_severity: Severity,
    must_mask=None,
) -> None:
    """`must_mask(finding)`: only findings it accepts count as residue
    (warn/allow findings are left in place on purpose)."""
    for seg_id, masked in replacements.items():
        for value in originals.get(seg_id, []):
            if len(value.strip()) >= 3 and re.search(
                rf"(?<!\w){re.escape(value)}(?!\w)", masked
            ):
                raise MaskingError("original_value_survived")
        probe = Segment(seg_id, segments[seg_id].location, masked)
        residue = [
            f
            for f in detector.scan_patterns(probe) + detector.scan_terms(probe)
            if f.severity >= min_severity and (must_mask is None or must_mask(f))
        ]
        if residue:
            raise MaskingError("residual_sensitive_data")


def verify_body(body_kind: str, body: bytes | None) -> None:
    if body is None:
        return
    if body_kind == "json":
        try:
            json.loads(body.decode("utf-8"))
        except ValueError as exc:
            raise MaskingError("rebuilt_body_invalid") from exc
