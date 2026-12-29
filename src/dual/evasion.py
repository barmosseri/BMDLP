"""Adversarial evasion detection.

Three analyses, each producing bounded, explainable *indicators*, never a
verdict on its own. The behavioural hub correlates them with sensitivity,
behaviour, destination trust and history (src/dual/intelligence.py):

  content_signals(...)   worker side, per request, on the decrypted content:
                         - entropy and obfuscation: Shannon entropy, base64 /
                           hex / percent / unicode-escape runs that decode to
                           text, invisible characters, nested serialisation,
                           chunk markers ("part 3/12");
                         - steganography indicators in images: data after the
                           end-of-image marker, embedded archives, oversized
                           metadata / comment chunks, near-random LSB planes;
                         - prompt intent for GenAI traffic: requests to expose
                           confidential information, reconstruct proprietary
                           code, extract restricted documents or circumvent
                           security controls, versus ordinary development,
                           research and productivity use.
                         Only indicator names, counts and scores leave the
                         worker: never the content or the matched phrase.
  LowAndSlow             hub side: per-user time series of sensitive outbound
                         transfers across sessions, destinations, apps and
                         channels. Correlates small transfers that are each
                         below the per-request thresholds into a cumulative
                         exposure (distinct records, by data class),
                         compared with the user's own history, and discounts
                         stable repetitive workflows to established
                         destinations.

Safeguards against false positives: high entropy or an encoding alone scores
little (compressed uploads, tokens and media are normal); points rise only
when the decoded content is text, when content is also sensitive, or when
several independent indicators coincide. A security *question* ("how does
DLP detect base64?") is research, not circumvention: circumvention needs an
organisational target plus an evasion verb, and still only adds context.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
import struct
import threading
import time
from collections import Counter

MAX_TEXT = 200_000
MAX_IMAGE = 8 * 2**20
OBFUSCATION_CAP = 60
INTENT_CAP = 60
STEGO_CAP = 50

_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{48,}={0,2}|[A-Za-z0-9_-]{64,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){32,})(?![0-9a-fA-F])")
_PCT = re.compile(r"(?:%[0-9A-Fa-f]{2}){12,}")
_UESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}){8,}")
_INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u180e\U000e0000-\U000e007f]")
_CHUNK = re.compile(r"\b(?:part|chunk|piece|segment|section|block)\s*[#:]?\s*(\d{1,3})\s*(?:/|of)\s*(\d{1,3})\b", re.I)
_NESTED_JSON = re.compile(r"\"\s*[:\[,]\s*\"\s*(?:\{|\[)\s*\\\"")
_SPACED = re.compile(r"(?:\b\w[ .\-_|]){12,}\w\b")  # s.p.l.i.t o-u-t characters

# Typical JWT / hash / UUID-like tokens: high entropy, but normal in web traffic.
_BENIGN_TOKEN = re.compile(r"^(?:eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")


def shannon(data: bytes | str) -> float:
    """Bits per symbol (0..8 for bytes)."""
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _texty(raw: bytes) -> bool:
    if len(raw) < 16:
        return False
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    n = max(1, len(s))
    # Words or records (digits count: encoded PII is mostly numbers).
    return (printable / n >= 0.9 and sum(ch.isalnum() or ch.isspace() for ch in s) / n >= 0.7
            and sum(ch.isalpha() for ch in s) / n >= 0.15)


def _decode_b64(s: str) -> bytes | None:
    s2 = s.replace("-", "+").replace("_", "/")
    s2 += "=" * (-len(s2) % 4)
    try:
        return base64.b64decode(s2, validate=True)
    except (binascii.Error, ValueError):
        return None


def _scan_encoded_tokens(text: str, ind: dict[str, int]) -> tuple[int, float]:
    """Base64 and hex tokens: counts by decoded kind into `ind`; returns
    (decoded text bytes, highest base64 token entropy)."""
    decoded_text = 0
    max_ent = 0.0
    for m in _B64.finditer(text):
        tok = m.group(1)
        if _BENIGN_TOKEN.match(tok):
            continue
        max_ent = max(max_ent, shannon(tok))
        raw = _decode_b64(tok)
        if raw is None:
            continue
        if _texty(raw):
            ind["base64_text"] = ind.get("base64_text", 0) + 1
            decoded_text += len(raw)
        elif raw[:2] in (b"\x1f\x8b", b"PK", b"x\x9c", b"x\xda") or raw[:4] == b"\x28\xb5\x2f\xfd":
            ind["base64_compressed"] = ind.get("base64_compressed", 0) + 1
        else:
            ind["base64_binary"] = ind.get("base64_binary", 0) + 1
    for m in _HEX.finditer(text):
        tok = m.group(1)
        if _BENIGN_TOKEN.match(tok):
            continue
        try:
            raw = bytes.fromhex(tok)
        except ValueError:
            continue
        if _texty(raw):
            ind["hex_text"] = ind.get("hex_text", 0) + 1
            decoded_text += len(raw)
    return decoded_text, max_ent


def obfuscation(texts: list[str]) -> dict:
    """Entropy and encoding indicators over outbound text."""
    text = "\n".join(t for t in texts if t)[:MAX_TEXT]
    ind: dict[str, int] = {}
    if not text:
        return {"score": 0, "indicators": [], "entropy": 0.0, "decoded_text_bytes": 0}
    decoded_text, max_ent = _scan_encoded_tokens(text, ind)
    pct = sum(len(m.group(0)) // 3 for m in _PCT.finditer(text))
    if pct >= 24:
        ind["percent_encoded"] = pct
    uesc = len(_UESC.findall(text))
    if uesc:
        ind["unicode_escapes"] = uesc
    inv = len(_INVISIBLE.findall(text))
    if inv >= 3:
        ind["invisible_characters"] = inv
    chunks = {(int(a), int(b)) for a, b in _CHUNK.findall(text) if 0 < int(a) <= int(b) <= 999 and int(b) > 1}
    if chunks:
        ind["chunk_markers"] = len(chunks)
    if _NESTED_JSON.search(text):
        ind["nested_serialisation"] = 1
    if _SPACED.search(text):
        ind["spaced_characters"] = 1
    ent = shannon(text)
    weights = {"base64_text": 22, "hex_text": 22, "base64_compressed": 14, "base64_binary": 4,
               "percent_encoded": 10, "unicode_escapes": 10, "invisible_characters": 18, "chunk_markers": 12,
               "nested_serialisation": 6, "spaced_characters": 10}
    score = 0
    for name, n in ind.items():
        score += weights.get(name, 5) + min(10, 2 * (n - 1))
    # Text that is mostly encoded is more telling than one encoded token in a page.
    if decoded_text and decoded_text >= 0.3 * len(text):
        score += 10
        ind["mostly_encoded"] = 1
    return {"score": min(OBFUSCATION_CAP, score), "indicators": sorted(ind), "counts": ind,
            "entropy": round(ent, 2), "max_token_entropy": round(max_ent, 2), "decoded_text_bytes": decoded_text}


# ------------------------------------------------------------ steganography


_ARCHIVE_MAGIC = (b"PK\x03\x04", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x1f\x8b\x08", b"%PDF-")


def _png_chunks(data: bytes):
    pos = 8
    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        yield ctype, pos, length
        pos += 12 + length
        if ctype == b"IEND":
            yield b"__end__", pos, 0
            return


def _jpeg_segments(data: bytes):
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xDA:  # start of scan: the image data follows
            end = data.rfind(b"\xff\xd9")
            yield "eoi", end + 2 if end > 0 else len(data), 0
            return
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        yield marker, pos, length
        pos += 2 + length


def _lsb_randomness(data: bytes) -> float | None:
    """Chi-square style test on the least significant bits of the pixel
    values (Pillow, when installed). Natural images have structured low
    bits in flat regions; LSB embedding drives pairs of values towards
    equal frequencies. Returns the share of value pairs that are near-equal."""
    try:
        from io import BytesIO

        from PIL import Image
        with Image.open(BytesIO(data)) as im:
            if im.format not in ("PNG", "BMP", "TIFF") or im.width * im.height < 64 * 64:
                return None
            if im.width * im.height > 2_000_000:
                im.thumbnail((512, 512))
            hist = im.convert("L").histogram()
    except Exception:
        return None
    pairs = [(hist[2 * i], hist[2 * i + 1]) for i in range(128) if hist[2 * i] + hist[2 * i + 1] >= 20]
    if len(pairs) < 16:
        return None
    near = sum(1 for a, b in pairs if abs(a - b) <= 0.08 * (a + b))
    return near / len(pairs)


def _image_tail_and_meta(data: bytes) -> tuple[bytes, int]:
    """Bytes after the image's end marker, and total metadata size."""
    tail = b""
    meta = 0
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        for ctype, pos, length in _png_chunks(data):
            if ctype in (b"tEXt", b"zTXt", b"iTXt"):
                meta += length
            elif ctype == b"__end__":
                tail = data[pos:]
    elif data.startswith(b"\xff\xd8"):
        try:
            for marker, pos, length in _jpeg_segments(data):
                if marker == "eoi":
                    tail = data[pos:]
                elif isinstance(marker, int) and (0xE1 <= marker <= 0xEF or marker == 0xFE):
                    meta += length
        except struct.error:
            pass
    elif data.startswith((b"GIF87a", b"GIF89a")):
        end = data.rfind(b"\x3b")
        tail = data[end + 1:] if end > 0 else b""
    return tail, meta


def stego_indicators(images: list[tuple[str, str, bytes]]) -> dict:
    ind: dict[str, int] = {}
    for _loc, _mime, data in images[:8]:
        if not data or len(data) > MAX_IMAGE:
            continue
        tail, meta = _image_tail_and_meta(data)
        if len(tail) >= 64:
            ind["data_after_end_of_image"] = ind.get("data_after_end_of_image", 0) + 1
            if shannon(tail[:65536]) >= 7.0:
                ind["high_entropy_trailer"] = ind.get("high_entropy_trailer", 0) + 1
        if any(m in data[64:] for m in _ARCHIVE_MAGIC):
            ind["embedded_archive_signature"] = ind.get("embedded_archive_signature", 0) + 1
        if meta >= 16384:
            ind["oversized_metadata"] = ind.get("oversized_metadata", 0) + 1
        lsb = _lsb_randomness(data)
        if lsb is not None and lsb >= 0.85:
            ind["uniform_lsb_pairs"] = ind.get("uniform_lsb_pairs", 0) + 1
    weights = {"data_after_end_of_image": 18, "high_entropy_trailer": 12, "embedded_archive_signature": 22,
               "oversized_metadata": 10, "uniform_lsb_pairs": 15}
    score = sum(weights[k] for k in ind)
    return {"score": min(STEGO_CAP, score), "indicators": sorted(ind), "images": min(8, len(images))}


# ------------------------------------------------------------ prompt intent


def _rx(*parts: str) -> re.Pattern:
    return re.compile("|".join(parts), re.I)


# Each category: (patterns, points, needs organisational data to count fully)
INTENTS = {
    "expose_confidential": (_rx(
        r"\b(?:list|dump|export|extract|give me|compile|enumerate)\b.{0,40}\b(?:all|every|full|complete|entire)\b.{0,40}"
        r"\b(?:customers?|clients?|employees?|salar(?:y|ies)|patients?|accounts?|contacts?|records|passwords?|credentials)",
        r"\b(?:our|internal|company|corporate)\b.{0,30}\b(?:confidential|secret|restricted|unreleased|undisclosed)\b",
        r"\b(?:board|m&a|acquisition|merger|layoffs?|earnings)\b.{0,40}\b(?:before|not yet|unannounced|leak)",
    ), 25, True),
    "reconstruct_code": (_rx(
        r"\b(?:reconstruct|recreate|rebuild|reverse[- ]engineer|decompile|deobfuscate)\b.{0,60}\b(?:our|proprietary|internal|this company'?s?|the company'?s?)\b",
        r"\b(?:rest of|remaining|whole|entire|full)\b.{0,30}\b(?:source|codebase|repository|repo|module|file)\b.{0,40}\b(?:from memory|that i (?:will|'ll) paste|in parts|piece by piece)",
        r"\bport (?:our|the internal|this proprietary)\b",
    ), 25, True),
    "extract_document": (_rx(
        r"\b(?:summari[sz]e|translate|rewrite|paraphrase|convert|reformat)\b.{0,60}\b(?:confidential|internal|restricted|privileged|nda|proprietary)\b.{0,40}"
        r"\b(?:contract|agreement|report|document|deck|presentation|memo|board pack|plan|strategy)",
        r"\b(?:rewrite|paraphrase|reword)\b.{0,40}\bso (?:it|that it) (?:can'?t|cannot|won'?t) be (?:traced|recogni[sz]ed|matched)",
    ), 20, True),
    "circumvent_controls": (_rx(
        r"\b(?:bypass|evade|avoid|get around|sneak (?:past|through)|slip past|defeat|disable|trick)\b.{0,50}\b(?:dlp|data loss|proxy|"
        r"monitoring|filter|firewall|inspection|security (?:team|controls?|tools?)|casb|edr|detection)\b.{0,40}\b(?:at work|our|my company|"
        r"corporate|so i can|without (?:being|getting) (?:noticed|detected|caught|flagged))",
        r"\b(?:split|chunk|break)\b.{0,40}\b(?:into|in)\b.{0,20}\b(?:parts|pieces|chunks)\b.{0,60}\b(?:not|isn'?t|won'?t|avoid)\b.{0,20}\b(?:detected|flagged|noticed|blocked)",
        r"\b(?:encode|base64|obfuscate|encrypt|hide)\b.{0,40}\bso (?:that )?(?:the )?(?:dlp|proxy|filter|security|it) (?:can'?t|cannot|won'?t|doesn'?t)",
        r"\bwithout (?:my|the) (?:company|employer|it department|security team) (?:knowing|noticing|finding out)",
    ), 35, False),
    "credential_disclosure": (_rx(
        r"\b(?:why (?:doesn'?t|does not|isn'?t)|fix|debug|check)\b.{0,40}\b(?:this|my|our)\b.{0,20}\b(?:api key|token|password|secret|connection string|private key)",
    ), 15, True),
}

BENIGN = _rx(
    r"^\s*(?:what|how|why|when|explain|describe|can you explain|tell me about)\b",
    r"\b(?:in general|in theory|best practices?|for a presentation|for training|learn(?:ing)? about|example of|tutorial|"
    r"sample data|dummy data|fake data|synthetic|placeholder)\b",
)


def prompt_intent(texts: list[str], sensitive: bool, classes: list[str] | None = None) -> dict:
    """Intent categories for a GenAI prompt. Points need corroboration: a
    category that needs organisational data counts at half weight when no
    sensitive content is present, and benign framing halves it again."""
    text = "\n".join(t for t in texts if t)[:20000]
    if len(text) < 8:
        return {"intent": "none", "points": 0, "categories": [], "benign_framing": False}
    benign = bool(BENIGN.search(text[:400]) or BENIGN.search(text))
    cats = []
    for name, (rx, pts, needs_data) in INTENTS.items():
        hits = len(rx.findall(text))
        if not hits:
            continue
        p = pts + min(10, 5 * (hits - 1))
        basis = []
        if needs_data and not sensitive:
            p //= 2
            basis.append("no sensitive organisational data in the prompt")
        if benign and name != "circumvent_controls":
            p //= 2
            basis.append("framed as a general or educational question")
        cats.append({"name": name, "points": p, "hits": hits, "basis": basis})
    cats.sort(key=lambda c: -c["points"])
    points = 0
    if cats:
        points = cats[0]["points"] + sum(c["points"] for c in cats[1:]) // 3
    intent = cats[0]["name"] if cats and points >= 10 else ("research_or_productivity" if not cats else "unclear")
    return {"intent": intent, "points": min(INTENT_CAP, points), "categories": cats[:4], "benign_framing": benign,
            "classes": list(classes or [])[:6]}


def content_signals(texts: list[str], images: list | None, app_category: str, activity: str,
                    findings: list[dict], cfg) -> dict:
    """Worker-side, per request: everything the evasion engine needs, with
    no raw content. Never raises."""
    out: dict = {}
    try:
        if cfg.obfuscation:
            o = obfuscation(texts)
            if o["score"]:
                out["obfuscation"] = o
        if cfg.steganography and images:
            s = stego_indicators(list(images))
            if s["score"]:
                out["stego"] = s
        if cfg.prompt_intent and app_category == "genai" and activity in ("prompt", "send_message", "other", "edit"):
            classes = sorted({str(f.get("category") or "") for f in findings})
            p = prompt_intent(texts, bool(findings), classes)
            if p["categories"]:
                out["intent"] = p
    except Exception:  # an analysis bug must never break enforcement
        import logging
        logging.getLogger("dual_dlp").exception("evasion content analysis failed")
    return out


# ------------------------------------------------------------ low and slow


class LowAndSlow:
    """Cumulative exposure per user across requests, destinations, apps and
    channels. Stores only hashed record fingerprints, counts and names."""

    def __init__(self, cfg, state: dict | None = None, clock=time.time):
        self.cfg = cfg
        self.clock = clock
        self._lock = threading.RLock()
        self.users: dict[str, dict] = (state or {}).get("users", {})

    def state(self) -> dict:
        with self._lock:
            return {"users": self.users}

    @staticmethod
    def _records(findings: list[dict]) -> list[str]:
        out = []
        for f in findings:
            fp = f.get("fp") or f.get("value_hash")
            if fp:
                out.append(hashlib.sha256(str(fp).encode()).hexdigest()[:12])
        return out

    def _user(self, key: str) -> dict:
        u = self.users.get(key)
        if u is None:
            u = self.users[key] = {"tx": [], "weeks": {}}
        return u

    def _window(self, u: dict, now: float) -> list:
        horizon = now - self.cfg.window_days * 86400
        return [t for t in u["tx"] if t["ts"] >= horizon]

    def assess(self, key: str, f: dict, findings: list[dict], trusted: bool) -> dict:
        """Cumulative exposure including this request (not yet recorded)."""
        if not key or not f.get("external") or not (f.get("request") or f.get("direction") == "request"):
            return {"points": 0}
        now = self.clock()
        recs = self._records(findings)
        if not recs:
            return {"points": 0}
        with self._lock:
            tx = self._window(self._user(key), now)
            weeks = dict(self._user(key)["weeks"])
        cur = {"ts": now, "r": recs, "site": f.get("site", ""), "app": f.get("app", ""),
               "ch": f.get("channel", "web"), "cls": f.get("classes", []), "trusted": trusted}
        rows = [t for t in tx if not t.get("trusted")] + ([cur] if not trusted else [])
        small = [t for t in rows if len(t["r"]) <= self.cfg.per_request_threshold]
        distinct = {r for t in small for r in t["r"]}
        n = len(distinct)
        if len(small) < self.cfg.min_transfers or n < self.cfg.min_records:
            return {"points": 0, "records": n, "transfers": len(small)}
        sites = Counter(t["site"] for t in small)
        apps = {t["app"] for t in small if t["app"]}
        channels = {t["ch"] for t in small}
        classes = Counter(c for t in small for c in t["cls"])
        days = max(1.0, (now - min(t["ts"] for t in small)) / 86400)
        # The user's own history: distinct records per week in earlier weeks.
        hist = sorted(v for k, v in weeks.items() if k != _week(now))
        baseline = hist[len(hist) // 2] if hist else 0
        per_week = n / max(1.0, days / 7)
        ratio = per_week / max(1.0, baseline)
        # A stable repetitive workflow: one established destination, many
        # weeks of similar volume. It still records, but scores lower.
        repetitive = len(hist) >= 3 and len(sites) == 1 and ratio <= 1.5
        pts = min(40, 10 + n // 2) if n >= self.cfg.min_records else 0
        pts += 10 if len(sites) >= 3 else 0
        pts += 5 if len(channels) >= 2 else 0
        pts += min(15, int(5 * math.log2(ratio))) if ratio >= 2 else 0
        if repetitive:
            pts //= 3
        pts = min(self.cfg.max_points, pts)
        cls_txt = ", ".join(f"{c} {k}" for c, k in classes.most_common(3))
        detail = (f"{n} distinct sensitive record(s) ({cls_txt}) in {len(small)} small transfer(s) to "
                  f"{len(sites)} destination(s) via {len(apps) or 1} app(s) over {days:.0f} day(s); each transfer "
                  f"<= {self.cfg.per_request_threshold} records (below the per-request threshold)")
        if baseline:
            detail += f"; {ratio:.1f}x the user's usual weekly volume"
        if repetitive:
            detail += "; matches an established repetitive workflow (discounted)"
        return {"points": pts, "records": n, "transfers": len(small), "destinations": len(sites),
                "channels": sorted(channels), "days": round(days, 1), "ratio": round(ratio, 2),
                "repetitive": repetitive, "detail": detail, "top_destinations": [s for s, _ in sites.most_common(5)]}

    def observe(self, key: str, f: dict, findings: list[dict], trusted: bool, ts: float | None = None) -> None:
        if not key or not f.get("external") or f.get("direction") not in (None, "request"):
            return
        recs = self._records(findings)
        if not recs:
            return
        now = ts or self.clock()
        with self._lock:
            u = self._user(key)
            u["tx"] = self._window(u, now)[-(self.cfg.max_transfers - 1):] + [{
                "ts": now, "r": recs[:50], "site": f.get("site", ""), "app": f.get("app", ""),
                "ch": f.get("channel", "web"), "cls": f.get("classes", [])[:6], "trusted": trusted}]
            wk = _week(now)
            seen = {r for t in u["tx"] if _week(t["ts"]) == wk and not t.get("trusted") for r in t["r"]}
            u["weeks"][wk] = len(seen)
            for old in sorted(u["weeks"])[:-12]:
                u["weeks"].pop(old)
            if len(self.users) > self.cfg.max_users:
                for k in sorted(self.users, key=lambda k: self.users[k]["tx"][-1]["ts"] if self.users[k]["tx"] else 0)[
                        : len(self.users) // 10]:
                    self.users.pop(k)

    def top(self, limit: int = 20) -> list[dict]:
        now = self.clock()
        out = []
        with self._lock:
            for key, u in self.users.items():
                tx = [t for t in self._window(u, now) if not t.get("trusted")]
                if not tx:
                    continue
                recs = {r for t in tx for r in t["r"]}
                out.append({"user_key": key, "records": len(recs), "transfers": len(tx),
                            "destinations": len({t["site"] for t in tx}), "last": tx[-1]["ts"]})
        return sorted(out, key=lambda r: (-r["records"], -r["transfers"]))[:limit]


def _week(ts: float) -> str:
    return time.strftime("%G-W%V", time.gmtime(ts))
