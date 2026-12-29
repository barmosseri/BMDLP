"""Server-rendered SVG charts for the Overview page.

Plain SVG, no JavaScript: the dashboard's CSP forbids inline scripts and the page
reloads itself every few seconds anyway. Hover text comes from <title> elements.
"""

from __future__ import annotations

import ipaddress
import math
import time
from collections import Counter, defaultdict

from markupsafe import Markup, escape

ACTION_ORDER = ("allow", "alert", "warn", "mask", "review", "block")
COLORS = {
    "allow": "#2e6b3f",
    "alert": "#8e5bb5",
    "warn": "#e0670b",
    "mask": "#121212",
    "review": "#f2cc0c",
    "block": "#c8102e",
}
# span seconds, bucket seconds, label every N buckets, label format
RANGES = {
    "30d": (30 * 86400, 86400, 5, "%b %d"),
    "7d": (7 * 86400, 6 * 3600, 4, "%a %d"),
    "24h": (86400, 3600, 3, "%H:%M"),
    "today": (86400, 3600, 3, "%H:%M"),
    "1h": (3600, 60, 10, "%H:%M"),
}
RANGE_LABELS = {"30d": "Last 30 days", "7d": "Last 7 days", "24h": "Last 24 hours", "today": "Today", "1h": "Last hour"}
INK, GRAPHITE, RULE = "#121212", "#5a5a5a", "#d4d4d4"
FONT = 'font-family="Bahnschrift,Arial Narrow,sans-serif"'
EMPTY = Markup('<p class="empty">No traffic in this period yet.</p>')


def _nice_max(v: float) -> int:
    """Round up to an axis top whose quarters are whole, readable numbers."""
    if v <= 4:
        return 4
    mag = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 4, 6, 8, 10):
        top = m * mag
        if v <= top and (top / 4).is_integer():
            return int(top)
    return int(math.ceil(v / 4) * 4)


def _fmt(ts: float, fmt: str) -> str:
    return time.strftime(fmt, time.localtime(ts))


def _breakdown(counts: Counter) -> str:
    return ", ".join(f"{a} {counts[a]}" for a in ACTION_ORDER if counts.get(a))


def _svg(w: int, h: int, body: list[str], label: str) -> Markup:
    # Callers escape all user-derived text; the rest is numbers and fixed names.
    return Markup(  # nosec B704
        f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="{escape(label)}" {FONT} font-size="12">'
        + "".join(body) + "</svg>"
    )


def _client_label(e: dict) -> str:
    ip = (e.get("client") or "").removeprefix("::ffff:")
    try:
        if ipaddress.ip_address(ip).is_loopback:
            return "this server"
    except ValueError:
        pass
    host, user = e.get("host") or "", e.get("user") or ""
    if host and user:
        return f"{user} @ {host}"
    return host or user or ip or "unknown"


def human_bytes(n) -> str:
    """1536 -> '1.5 KB'. Binary units, short enough for an axis label."""
    v = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(v) < 1024 or unit == "TB":
            return f"{v:.0f} {unit}" if unit == "B" or abs(v) >= 100 else f"{v:.1f} {unit}"
        v /= 1024
    return f"{v:.0f} TB"


def _a(href: str | None, inner: str) -> str:
    """Wrap an SVG element in a link (drill-down) when there is somewhere to go."""
    return f'<a href="{escape(href)}">{inner}</a>' if href else inner


def _grid(out: list[str], w: int, left: int, right: int, top: int, ph: float, ymax: float, fmt_val=None) -> None:
    for i in range(5):
        y = top + ph - ph * i / 4
        v = ymax * i / 4
        shown = fmt_val(v) if fmt_val else round(v)
        out.append(f'<line x1="{left}" x2="{w - right}" y1="{y:.1f}" y2="{y:.1f}" stroke="{RULE}"/>')
        out.append(f'<text x="{left - 6}" y="{y + 4:.1f}" text-anchor="end" fill="{GRAPHITE}">{shown}</text>')


def _xlabels(out: list[str], starts: list[float], every: int, fmt: str, left: int, slot: float, h: int) -> None:
    for i, t0 in enumerate(starts):
        if i % every == 0:
            out.append(f'<text x="{left + i * slot:.1f}" y="{h - 8}" fill="{GRAPHITE}">{_fmt(t0, fmt)}</text>')


def timeline(buckets: list[Counter], starts: list[float], step: int, every: int, fmt: str, link=None) -> Markup:
    """Stacked bars by decision. `link(i, action)` returns the drill-down URL for one segment."""
    if not any(buckets):
        return EMPTY
    w, h, left, right, top, bottom = 900, 240, 44, 8, 10, 28
    pw, ph = w - left - right, h - top - bottom
    ymax = _nice_max(max(sum(b.values()) for b in buckets))
    out: list[str] = []
    _grid(out, w, left, right, top, ph, ymax)
    slot = pw / len(buckets)
    bw = max(1.0, slot * 0.78)
    for i, (b, t0) in enumerate(zip(buckets, starts)):
        x = left + i * slot + (slot - bw) / 2
        total = sum(b.values())
        if total:
            out.append("<g>")
            out.append(f"<title>{_fmt(t0, fmt)} to {_fmt(t0 + step, fmt)}: {total} requests ({_breakdown(b)})</title>")
            y = top + ph
            for a in ACTION_ORDER:
                if b.get(a):
                    hh = ph * b[a] / ymax
                    y -= hh
                    rect = f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{hh:.1f}" fill="{COLORS[a]}"/>'
                    out.append(_a(link(i, a) if link else None, rect))
            out.append("</g>")
    _xlabels(out, starts, every, fmt, left, slot, h)
    out.append(f'<line x1="{left}" x2="{w - right}" y1="{top + ph}" y2="{top + ph}" stroke="{INK}" stroke-width="2"/>')
    return _svg(w, h, out, "Requests over time, stacked by decision")


def donut(counts: Counter, link=None, label: str = "Decisions", unit: str = "requests",
          order=ACTION_ORDER, colors=None) -> Markup:
    """`link(key)` returns the drill-down URL for one slice (and its legend row)."""
    colors = colors or COLORS
    total = sum(counts.values())
    if not total:
        return EMPTY
    w, h, cx, cy, r, sw = 420, max(190, 26 * len(order) + 20), 95, 95, 64, 30
    circ = 2 * math.pi * r
    out = [f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{RULE}" stroke-width="{sw}"/>']
    offset = 0.0
    for a in order:
        n = counts.get(a, 0)
        if not n:
            continue
        seg = circ * n / total
        out.append(_a(link(a) if link else None,
                      f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{colors[a]}" stroke-width="{sw}" '
                      f'stroke-dasharray="{seg:.2f} {circ - seg:.2f}" stroke-dashoffset="{-offset:.2f}" '
                      f'transform="rotate(-90 {cx} {cy})"><title>{escape(a)}: {n} ({100 * n / total:.1f}%)</title></circle>'))
        offset += seg
    out.append(f'<text x="{cx}" y="{cy + 2}" text-anchor="middle" font-size="26" font-weight="700" fill="{INK}">{total}</text>')
    out.append(f'<text x="{cx}" y="{cy + 20}" text-anchor="middle" fill="{GRAPHITE}">{escape(unit)}</text>')
    y = 30
    for a in order:
        n = counts.get(a, 0)
        row = (f'<g><rect x="210" y="{y - 11}" width="14" height="14" fill="{colors[a]}"/>'
               f'<text x="232" y="{y}" font-size="14" fill="{INK if n else GRAPHITE}">{escape(str(a).capitalize())}</text>'
               f'<text x="410" y="{y}" font-size="14" text-anchor="end" fill="{INK if n else GRAPHITE}">'
               f'{n} <tspan fill="{GRAPHITE}">({100 * n / total:.0f}%)</tspan></text></g>')
        out.append(_a(link(a) if link and n else None, row))
        y += 26
    return _svg(w, h, out, label)


def hbars(rows: list[tuple[str, Counter | int]], label: str, empty: Markup = EMPTY, link=None, fmt=str) -> Markup:
    """Horizontal bars. A Counter value is stacked by action; an int is a single ink bar.
    `link(name, action_or_None)` returns the drill-down URL for a bar segment."""
    if not rows:
        return empty
    w, row_h, lw, rw = 460, 26, 170, 60
    h = row_h * len(rows) + 4
    vmax = max((sum(v.values()) if isinstance(v, Counter) else v) for _, v in rows) or 1
    bw = w - lw - rw
    out = []
    for i, (name, v) in enumerate(rows):
        y = i * row_h + 4
        total = sum(v.values()) if isinstance(v, Counter) else v
        short = name if len(name) <= 26 else name[:25] + "\u2026"
        detail = f" ({_breakdown(v)})" if isinstance(v, Counter) else ""
        out.append(f"<g><title>{escape(name)}: {fmt(total)}{escape(detail)}</title>")
        out.append(_a(link(name, None) if link else None, f'<text x="0" y="{y + 14}" fill="{INK}">{escape(short)}</text>'))
        x = lw
        parts = [(COLORS[a], v[a], a) for a in ACTION_ORDER if v.get(a)] if isinstance(v, Counter) else [(INK, v, None)]
        for color, n, a in parts:
            seg = bw * n / vmax
            rect = f'<rect x="{x:.1f}" y="{y + 2}" width="{max(seg, 1):.1f}" height="16" fill="{color}"/>'
            out.append(_a(link(name, a) if link else None, rect))
            x += seg
        out.append(f'<text x="{x + 6:.1f}" y="{y + 14}" fill="{GRAPHITE}">{escape(fmt(total))}</text></g>')
    return _svg(w, h, out, label)


def bars(rows: list[dict], label: str, empty: Markup = EMPTY, fmt=str) -> Markup:
    """Horizontal bars with their own colour and link: rows of
    {"name", "value", "color"?, "href"?, "title"?}."""
    if not rows or not any(r["value"] for r in rows):
        return empty
    w, row_h, lw, rw = 460, 26, 190, 70
    h = row_h * len(rows) + 4
    vmax = max(r["value"] for r in rows) or 1
    bw = w - lw - rw
    out = []
    for i, r in enumerate(rows):
        y = i * row_h + 4
        seg = bw * r["value"] / vmax
        body = (f'<title>{escape(r.get("title") or r["name"])}: {escape(fmt(r["value"]))}</title>'
                f'<text x="0" y="{y + 14}" fill="{INK}">{escape(r["name"][:30])}</text>'
                f'<rect x="{lw}" y="{y + 2}" width="{max(seg, 1 if r["value"] else 0):.1f}" height="16" '
                f'fill="{r.get("color") or INK}"/>'
                f'<text x="{lw + seg + 6:.1f}" y="{y + 14}" fill="{GRAPHITE}">{escape(fmt(r["value"]))}</text>')
        out.append("<g>" + _a(r.get("href"), body) + "</g>")
    return _svg(w, h, out, label)


def lines(series: list[tuple], starts: list[float], every: int, fmt: str, label: str,
          fmt_val=None, link=None, note: str = "") -> Markup:
    """Line chart. `series`: (name, colour, values with None gaps, filled_area).
    `link(i)` returns the drill-down URL for the points of interval i."""
    vals = [v for _, _, values, _ in series for v in values if v is not None]
    if not vals or not any(vals):
        return EMPTY
    w, h, left, right, top, bottom = 900, 200, 64, 8, 26, 28
    pw, ph = w - left - right, h - top - bottom
    ymax = _nice_max(max(vals))
    slot = pw / len(starts)
    out: list[str] = []
    _grid(out, w, left, right, top, ph, ymax, fmt_val)
    show = fmt_val or (lambda v: f"{v:.0f}")
    for name, color, values, area in series:
        path, pen, pts = [], "M", []
        for i, v in enumerate(values):
            if v is None:
                pen = "M"
                continue
            x, y = left + (i + 0.5) * slot, top + ph - ph * min(v, ymax) / ymax
            path.append(f"{pen}{x:.1f},{y:.1f}")
            pts.append((x, y))
            pen = "L"
            dot = (f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{color}"><title>{escape(name)} '
                   f'{_fmt(starts[i], fmt)}: {escape(show(v))}</title></circle>')
            out.append(_a(link(i) if link else None, dot))
        if area and len(pts) > 1 and "M" not in "".join(p[0] for p in path[1:]):
            poly = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
            out.insert(0, f'<polygon points="{pts[0][0]:.1f},{top + ph} {poly} {pts[-1][0]:.1f},{top + ph}" '
                          f'fill="{color}" fill-opacity=".15"/>')
        if path:
            out.append(f'<path d="{" ".join(path)}" fill="none" stroke="{color}" stroke-width="2"/>')
    _xlabels(out, starts, every, fmt, left, slot, h)
    out.append(f'<line x1="{left}" x2="{w - right}" y1="{top + ph}" y2="{top + ph}" stroke="{INK}" stroke-width="2"/>')
    keys = " ".join(f'<tspan fill="{c}">\u25a0 {escape(n)}</tspan>' for n, c, _, _ in series)
    out.append(f'<text x="{w - right}" y="12" text-anchor="end" fill="{GRAPHITE}">{escape(note)} {keys}</text>')
    return _svg(w, h, out, label)


def columns(values: list[int], starts: list[float], step: int, every: int, fmt: str, label: str,
            color: str = INK, link=None, unit: str = "events") -> Markup:
    """One series of vertical bars; `link(i)` returns the drill-down URL of bar i."""
    if not any(values):
        return EMPTY
    w, h, left, right, top, bottom = 900, 150, 44, 8, 10, 28
    pw, ph = w - left - right, h - top - bottom
    ymax = _nice_max(max(values))
    out: list[str] = []
    _grid(out, w, left, right, top, ph, ymax)
    slot = pw / len(values)
    bw = max(1.0, slot * 0.7)
    for i, v in enumerate(values):
        if not v:
            continue
        hh = ph * v / ymax
        x = left + i * slot + (slot - bw) / 2
        rect = (f'<rect x="{x:.1f}" y="{top + ph - hh:.1f}" width="{bw:.1f}" height="{hh:.1f}" fill="{color}">'
                f'<title>{_fmt(starts[i], fmt)} to {_fmt(starts[i] + step, fmt)}: {v} {escape(unit)}</title></rect>')
        out.append(_a(link(i) if link else None, rect))
    _xlabels(out, starts, every, fmt, left, slot, h)
    out.append(f'<line x1="{left}" x2="{w - right}" y1="{top + ph}" y2="{top + ph}" stroke="{INK}" stroke-width="2"/>')
    return _svg(w, h, out, label)


LEVEL_ORDER = ("low", "medium", "high", "critical")
LEVEL_COLORS = {"low": "#2e6b3f", "medium": "#f2cc0c", "high": "#e0670b", "critical": "#c8102e"}


def heatmap(matrix: list[list[float]], rows: tuple | list, label: str, link=None, mark: tuple | None = None,
            title=None) -> Markup:
    """Grid of shaded cells (values 0 to 1), e.g. 7 days x 24 hours. `link(r, c)`
    returns a drill-down URL for a cell, `mark` (r, c) outlines one cell (now)
    and `title(r, c, v)` gives its hover text."""
    if not matrix or not any(v for row in matrix for v in row):
        return Markup('<p class="empty">Not enough activity yet to show working hours.</p>')
    cols = max(len(r) for r in matrix)
    left, top, cw, ch, gap = 40, 18, 34, 22, 2
    w, h = left + cols * cw + 4, top + len(matrix) * ch + 4
    out: list[str] = []
    for c in range(0, cols, 3):
        out.append(f'<text x="{left + c * cw + cw / 2:.0f}" y="12" text-anchor="middle" fill="{GRAPHITE}">{c:02d}</text>')
    for r, row in enumerate(matrix):
        y = top + r * ch
        out.append(f'<text x="0" y="{y + ch - 7}" fill="{INK}">{escape(str(rows[r]) if r < len(rows) else "")}</text>')
        for c, v in enumerate(row):
            v = max(0.0, min(1.0, float(v or 0)))
            tip = title(r, c, v) if title else f"{rows[r] if r < len(rows) else r} {c:02d}:00: {v:.0%} of the busiest hour"
            fill = INK if v else "#f3f3f3"
            op = f' fill-opacity="{0.12 + 0.88 * v:.2f}"' if v else ""
            stroke = f' stroke="{COLORS["review"]}" stroke-width="3"' if mark == (r, c) else ""
            cell = (f'<rect x="{left + c * cw:.0f}" y="{y}" width="{cw - gap}" height="{ch - gap}" fill="{fill}"{op}{stroke}>'
                    f'<title>{escape(tip)}</title></rect>')
            out.append(_a(link(r, c) if link and v else None, cell))
    return _svg(w, h, out, label)


def gauge(score: float, color: str, label: str = "Risk score", caption: str = "") -> Markup:
    """Half-circle gauge for a 0 to 100 score."""
    v = max(0.0, min(100.0, float(score or 0)))
    w, h, cx, cy, r, sw = 220, 130, 110, 110, 84, 22
    half = math.pi * r
    arc = f"M{cx - r},{cy} A{r},{r} 0 0 1 {cx + r},{cy}"
    seg = half * v / 100
    out = [f'<path d="{arc}" fill="none" stroke="{RULE}" stroke-width="{sw}"/>']
    if seg:
        out.append(f'<path d="{arc}" fill="none" stroke="{color}" stroke-width="{sw}" '
                   f'stroke-dasharray="{seg:.2f} {half:.2f}"/>')
    out.append(f'<text x="{cx}" y="{cy - 12}" text-anchor="middle" font-size="40" font-weight="700" fill="{INK}">{v:.0f}</text>')
    if caption:
        out.append(f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" fill="{GRAPHITE}">{escape(caption)}</text>')
    out.append(f'<text x="{cx - r}" y="{cy + 14}" text-anchor="middle" fill="{GRAPHITE}">0</text>')
    out.append(f'<text x="{cx + r}" y="{cy + 14}" text-anchor="middle" fill="{GRAPHITE}">100</text>')
    return _svg(w, h + 6, out, f"{label}: {v:.0f} of 100")


def _pct(vals: list[float], p: int) -> float:
    s = sorted(vals)
    return s[min(len(s) - 1, int(p / 100 * len(s)))]


def latency(lat: list[list[float]], starts: list[float], every: int, fmt: str, link=None,
            label: str = "Inspection latency over time") -> Markup:
    """p50, p95 and p99 per interval, in milliseconds."""
    if not any(lat):
        return EMPTY
    series = [(name, color, [_pct(v, p) if v else None for v in lat], False)
              for name, color, p in (("p99", COLORS["warn"], 99), ("p95", COLORS["block"], 95), ("p50", INK, 50))]
    return lines(series, starts, every, fmt, label, fmt_val=lambda v: f"{v:.0f}", link=link, note="ms per interval:")


def day_start(now: float) -> float:
    """Local midnight at the start of the day containing `now`."""
    t = time.localtime(now)
    return time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1))


def range_bounds(range_key: str, now: float) -> tuple[float, float]:
    """[start, end) of a range: "today" runs midnight to midnight, others end at the current bucket."""
    span, step = RANGES[range_key][:2]
    if range_key == "today":
        start = day_start(now)
        return start, start + span
    off = time.localtime(now).tm_gmtoff
    end = (math.floor((now + off) / step) + 1) * step - off
    return end - span, end


def frame(range_key: str, now: float) -> dict:
    """Bucket layout of a range: aligned to local time, newest bucket last."""
    range_key = range_key if range_key in RANGES else "24h"
    span, step, every, fmt = RANGES[range_key]
    start, end = range_bounds(range_key, now)
    n = span // step
    return {"range": range_key, "span": span, "step": step, "every": every, "fmt": fmt, "start": start,
            "end": end, "n": n, "starts": [start + i * step for i in range(n)]}


def build(events: list[dict], range_key: str = "24h", now: float | None = None, capacity: int = 0) -> dict:
    """Bucket the request events that fall inside the chosen range and render every chart."""
    range_key = range_key if range_key in RANGES else "24h"
    span, step, every, fmt = RANGES[range_key]
    now = time.time() if now is None else now
    start, end = range_bounds(range_key, now)
    n = span // step
    starts = [start + i * step for i in range(n)]
    buckets = [Counter() for _ in range(n)]
    lat: list[list[float]] = [[] for _ in range(n)]
    actions: Counter = Counter()
    entities: Counter = Counter()
    dests: dict[str, Counter] = defaultdict(Counter)
    clients: dict[str, Counter] = defaultdict(Counter)
    oldest = now
    for e in events:
        ts = e.get("ts") or 0
        oldest = min(oldest, ts)
        if e.get("direction", "request") != "request" or not start <= ts < end:
            continue
        a = e.get("action") or "allow"
        i = int((ts - start) // step)
        buckets[i][a] += 1
        if e.get("latency_ms") is not None:
            lat[i].append(float(e["latency_ms"]))
        actions[a] += 1
        for f in e.get("findings") or []:
            for t in f.get("types") or []:
                entities[t] += 1
        dests[e.get("destination") or "unknown"][a] += 1
        clients[_client_label(e)][a] += 1

    def top(d):
        return sorted(d.items(), key=lambda kv: -sum(kv[1].values()))[:8]

    total = sum(actions.values())
    return {
        "range": range_key,
        "ranges": RANGE_LABELS,
        "colors": COLORS,
        "order": ACTION_ORDER,
        "total": total,
        "flagged": total - actions.get("allow", 0),
        "blocked": actions.get("block", 0),
        "truncated": bool(capacity and len(events) >= capacity and oldest > start),
        "timeline": timeline(buckets, starts, step, every, fmt),
        "donut": donut(actions),
        "entities": hbars(entities.most_common(8), "What was found",
                          Markup('<p class="empty">Nothing sensitive found in this period.</p>') if total else EMPTY),
        "destinations": hbars(top(dests), "Top destinations"),
        "clients": hbars(top(clients), "Busiest machines"),
        "latency": latency(lat, starts, every, fmt),
    }
