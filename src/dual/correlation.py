"""Result correlation.

Clusters findings that overlap in the same segment, across both engines,
and labels every cluster with who saw it:

* agreed          - both engines flagged (at least partly) the same text
* dlp_only        - Engine A flagged it, Gemma did not
* gemma_only      - Gemma flagged it (and its evidence was located), Engine A did not
* gemma_unlocated - Gemma flagged something whose evidence is not in the request

Partial overlaps are merged into one cluster covering the union of the
spans, so masking always covers everything either engine pointed at.
Block-level findings (a whole source-code block, a fingerprinted document
excerpt) are clustered separately, so they do not swallow the individual
values inside them.

Synchronisation (`reconcile`): both engines first analyse the request
independently and concurrently. Clusters only Engine A found (dlp_only)
are then sent back to Engine B as hints in one targeted second pass, which
confirms or refutes each one and may report anything DLP missed in those
segments. Confirmed hints become agreed clusters; refuted ones stay
dlp_only (nothing is ever relaxed by the AI). If the second pass fails, the
first-pass result is kept unchanged.
"""

from __future__ import annotations

import time

from src.dual.models import CorrelatedFinding, EngineStatus, Finding, Segment

BLOCK_TYPES = frozenset({"SOURCE_CODE", "DOC_FINGERPRINT"})


def correlate(dlp: list[Finding], gemma: list[Finding]) -> list[CorrelatedFinding]:
    located = [f for f in dlp + gemma if f.located]
    unlocated = [f for f in gemma if not f.located]

    by_segment: dict[tuple[str, bool], list[Finding]] = {}
    for f in located:
        by_segment.setdefault((f.segment_id, f.entity_type in BLOCK_TYPES), []).append(f)

    out: list[CorrelatedFinding] = []
    for (seg_id, _block), items in by_segment.items():
        items.sort(key=lambda f: (f.start, f.end))
        cluster: list[Finding] = []
        cluster_end = -1
        for f in items:
            if cluster and f.start < cluster_end:
                cluster.append(f)
                cluster_end = max(cluster_end, f.end)
            else:
                if cluster:
                    out.append(_build(seg_id, cluster))
                cluster, cluster_end = [f], f.end
        if cluster:
            out.append(_build(seg_id, cluster))

    for f in unlocated:
        out.append(
            CorrelatedFinding(
                segment_id=f.segment_id,
                start=None,
                end=None,
                entity_types=[f.entity_type],
                category=f.category,
                severity=f.severity,
                sources={"gemma"},
                status="gemma_unlocated",
                members=[f],
            )
        )
    return out


def _build(seg_id: str, members: list[Finding]) -> CorrelatedFinding:
    sources = {m.engine for m in members}
    if sources == {"dlp", "gemma"}:
        status = "agreed"
    elif sources == {"dlp"}:
        status = "dlp_only"
    else:
        status = "gemma_only"
    top = max(members, key=lambda m: (m.severity, m.validated, m.confidence))
    return CorrelatedFinding(
        segment_id=seg_id,
        start=min(m.start for m in members),
        end=max(m.end for m in members),
        entity_types=sorted({m.entity_type for m in members}),
        category=top.category,
        severity=top.severity,
        sources=sources,
        status=status,
        members=members,
    )


def agreement_stats(correlated: list[CorrelatedFinding]) -> dict[str, int]:
    stats = {"agreed": 0, "dlp_only": 0, "gemma_only": 0, "gemma_unlocated": 0}
    for c in correlated:
        stats[c.status] = stats.get(c.status, 0) + 1
    return stats


async def reconcile(analyzer, segments: list[Segment], dlp: list[Finding], gemma: list[Finding],
                    correlated: list[CorrelatedFinding], context: str = "", max_segments: int = 8,
                    max_chars: int = 20000) -> tuple[list[Finding], list[CorrelatedFinding], dict]:
    """Second, targeted Engine B pass over the clusters only Engine A found.
    Returns (gemma findings, correlated clusters, stats). Only span metadata
    and types are sent as hints; the segment text was already sent in the
    first pass."""
    stats = {"hints": 0, "segments": 0, "confirmed": 0, "refuted": 0, "added": 0, "status": "skipped",
             "latency_ms": 0.0}
    by_id = {s.id: s for s in segments}
    hints: list[dict] = []
    chosen: list[str] = []
    for c in correlated:
        if c.status != "dlp_only" or c.start is None or c.segment_id not in by_id:
            continue
        if len(by_id[c.segment_id].text) > max_chars:
            continue
        if c.segment_id not in chosen:
            if len(chosen) >= max_segments:
                continue
            chosen.append(c.segment_id)
        hints.append({"hint_id": f"h{len(hints) + 1}", "segment_id": c.segment_id, "start": c.start, "end": c.end,
                      "types": list(c.entity_types), "category": c.category.value, "cluster": c})
    if not hints:
        return gemma, correlated, stats
    stats.update(hints=len(hints), segments=len(chosen))
    started = time.perf_counter()
    try:
        result, verdicts = await analyzer.reconcile(
            [by_id[s] for s in chosen], [{k: v for k, v in h.items() if k != "cluster"} for h in hints], context
        )
    except Exception as e:
        stats.update(status="failed", error=type(e).__name__)
        return gemma, correlated, stats
    stats["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
    if result.status != EngineStatus.OK:
        stats.update(status=result.status.value, error=result.error)
        return gemma, correlated, stats
    by_hint = {h["hint_id"]: h for h in hints}
    confirmations: list[Finding] = []
    for v in verdicts:
        hint = by_hint.get(str(v.get("hint_id")))
        if hint is None:
            continue
        if not v.get("confirmed"):
            stats["refuted"] += 1
            continue
        stats["confirmed"] += 1
        top = max(hint["cluster"].members, key=lambda m: (m.severity, m.confidence))
        seg = by_id[hint["segment_id"]]
        confirmations.append(Finding(
            engine="gemma", segment_id=seg.id, start=hint["start"], end=hint["end"], entity_type=top.entity_type,
            category=top.category, severity=top.severity, confidence=float(v.get("confidence") or 0.8),
            detector="gemma_reconcile", value=seg.text[hint["start"]:hint["end"]],
            reason=str(v.get("reason") or "")[:200],
        ))
    stats["added"] = len(result.findings)
    stats["status"] = "ok"
    merged = gemma + confirmations + result.findings
    return merged, correlate(dlp, merged), stats
