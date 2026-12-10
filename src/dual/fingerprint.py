"""Document fingerprinting.

An administrator registers sensitive documents (contracts, designs, source
files, board decks). For each one we keep:

* the SHA-256 of the file bytes (exact copy detection), and
* a winnowed set of keyed 64-bit hashes of k-word shingles (Schleimer,
  Wilkerson and Aiken, "Winnowing", 2003), which survives the document being
  cut, pasted into a prompt, reformatted or embedded in other text.

Neither the text nor the shingles are stored, only their keyed hashes.

Scanning computes the same fingerprints for the inspected text. The score
is the overlap coefficient |common| / min(|document|, |text|), so both "a
paragraph of the document pasted into a prompt" and "the whole document
uploaded" score high, and at least `min_matches` common fingerprints are
required so a single shared phrase never matches.
"""

from __future__ import annotations

import hashlib
import html
import io
import re
import secrets
import threading
import time
import zipfile
from collections import defaultdict

from src.dual.models import Category, Finding, Segment, Severity

_WORD = re.compile(r"\w+")
MAX_DOC_TEXT = 20_000_000
_OOXML_TEXT = re.compile(r"<(?:w|a):t(?:\s[^>]*)?>([^<]*)</(?:w|a):t>|<t(?:\s[^>]*)?>([^<]*)</t>")
_OOXML_BREAK = re.compile(r"</(?:w|a):p>|</si>|</row>")


def extract_text(data: bytes | str, filename: str = "") -> str:
    """Readable text of a .docx/.pptx/.xlsx, PDF or text file."""
    if isinstance(data, str):
        return data
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return _ooxml_text(data)
    if data.startswith(b"%PDF-"):
        return _pdf_text(data)
    for enc in ("utf-8-sig", "utf-16"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def _ooxml_text(data: bytes) -> str:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return data.decode("latin-1")
    parts = []
    prefixes = ("word/document", "word/header", "word/footer", "ppt/slides/slide", "ppt/notesSlides/")
    names = sorted(
        n for n in archive.namelist()
        if n.endswith(".xml") and (n.startswith(prefixes) or n == "xl/sharedStrings.xml")
    )
    budget = MAX_DOC_TEXT
    for name in names:
        info = archive.getinfo(name)
        if info.file_size > budget:
            break
        budget -= info.file_size
        xml = archive.read(name).decode("utf-8", errors="replace")
        xml = _OOXML_BREAK.sub(lambda m: m.group(0) + "\n<t>\n</t>", xml)
        runs = [a or b for a, b in _OOXML_TEXT.findall(xml)]
        parts.append(html.unescape("".join(runs)))
    return "\n".join(parts)


def _pdf_text(data: bytes) -> str:
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            return ""
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    except Exception:
        return ""


class FingerprintIndex:
    def __init__(self, file=None, k: int = 5, window: int = 4, threshold: float = 0.3, min_matches: int = 3):
        self.file = file
        self.k = max(2, int(k))
        self.window = max(1, int(window))
        self.threshold = float(threshold)
        self.min_matches = max(1, int(min_matches))
        self._lock = threading.Lock()
        data = file.load() if file is not None else {}
        self._key = bytes.fromhex(data.get("key") or secrets.token_hex(16))
        self._docs: dict[str, dict] = data.get("docs", {})
        if data.get("k") and int(data["k"]) != self.k:
            self.k = int(data["k"])  # stored fingerprints were made with this k
        self._rebuild()
        if file is not None and "key" not in data:
            self._save()

    def _save(self) -> None:
        if self.file is not None:
            with self._lock:
                data = {"key": self._key.hex(), "k": self.k, "docs": self._docs}
                self.file.save(data)

    def _rebuild(self) -> None:
        inverted: dict[int, set[str]] = defaultdict(set)
        sha: dict[str, str] = {}
        for name, doc in self._docs.items():
            for h in doc["hashes"]:
                inverted[h].add(name)
            if doc.get("sha256"):
                sha[doc["sha256"]] = name
        self._tables = (dict(inverted), sha)

    # ---------------------------------------------------------- fingerprints

    def _shingles(self, text: str) -> list[tuple[int, int, int]]:
        words = [(m.start(), m.end(), m.group(0).casefold()) for m in _WORD.finditer(text)]
        k = self.k
        out = []
        for i in range(len(words) - k + 1):
            joined = " ".join(w for _, _, w in words[i:i + k])
            h = int.from_bytes(hashlib.blake2b(joined.encode("utf-8", "surrogatepass"), digest_size=8,
                                               key=self._key).digest(), "big")
            out.append((h, words[i][0], words[i + k - 1][1]))
        return out

    def fingerprints(self, text: str) -> list[tuple[int, int, int]]:
        """Winnowed (hash, start, end): the minimum hash of every window of
        `window` consecutive shingles (rightmost on ties)."""
        shingles = self._shingles(text)
        w = self.window
        if len(shingles) <= w:
            return [min(shingles, key=lambda s: s[0])] if shingles else []
        chosen: dict[int, tuple[int, int, int]] = {}
        for i in range(len(shingles) - w + 1):
            window = shingles[i:i + w]
            low = min(s[0] for s in window)
            j = max(x for x in range(w) if window[x][0] == low)
            chosen[i + j] = window[j]
        return [chosen[i] for i in sorted(chosen)]

    # ----------------------------------------------------------------- admin

    def register(self, name: str, data: bytes | str, filename: str = "", category: str = "INTELLECTUAL_PROPERTY",
                 severity: str = "HIGH", threshold: float | None = None) -> dict:
        name = re.sub(r"[^\w.\- ]+", "_", str(name or filename or "").strip())[:120]
        if not name:
            raise ValueError("a document needs a name")
        text = extract_text(data, filename)
        hashes = sorted({h for h, _, _ in self.fingerprints(text)})
        if not hashes:
            raise ValueError(f"the document has too little text to fingerprint (fewer than {self.k} words)")
        raw = data.encode("utf-8") if isinstance(data, str) else data
        doc = {
            "name": name, "filename": filename, "hashes": hashes,
            "sha256": hashlib.sha256(raw).hexdigest(), "words": len(_WORD.findall(text)),
            "category": Category.parse(category).value, "severity": Severity.parse(severity).name,
            "threshold": float(threshold) if threshold else None, "created": time.time(),
        }
        with self._lock:
            self._docs[name] = doc
        self._rebuild()
        self._save()
        return self._meta(doc)

    @staticmethod
    def _meta(doc: dict) -> dict:
        return {k: doc.get(k) for k in ("name", "filename", "sha256", "words", "category", "severity",
                                        "threshold", "created")} | {"fingerprints": len(doc["hashes"])}

    def documents(self) -> list[dict]:
        with self._lock:
            return [self._meta(d) for d in self._docs.values()]

    def remove(self, name: str) -> bool:
        with self._lock:
            found = self._docs.pop(name, None) is not None
        if found:
            self._rebuild()
            self._save()
        return found

    def __bool__(self) -> bool:
        return bool(self._docs)

    # ------------------------------------------------------------------ scan

    def match(self, text: str) -> list[dict]:
        """[{document, similarity, coverage, start, end}] above the threshold."""
        inverted, _ = self._tables
        if not inverted or not text:
            return []
        fps = self.fingerprints(text)
        text_set = {h for h, _, _ in fps}
        common: dict[str, set[int]] = defaultdict(set)
        spans: dict[str, list[tuple[int, int]]] = defaultdict(list)
        for h, start, end in fps:
            for name in inverted.get(h, ()):
                common[name].add(h)
                spans[name].append((start, end))
        out = []
        for name, shared in common.items():
            doc = self._docs.get(name)
            if doc is None or len(shared) < self.min_matches:
                continue
            similarity = len(shared) / max(1, min(len(doc["hashes"]), len(text_set)))
            if similarity < (doc.get("threshold") or self.threshold):
                continue
            out.append({"document": name, "similarity": round(similarity, 3),
                        "coverage": round(len(shared) / max(1, len(doc["hashes"])), 3),
                        "start": min(s for s, _ in spans[name]), "end": max(e for _, e in spans[name])})
        return sorted(out, key=lambda m: -m["similarity"])

    def scan(self, text: str, segment_id: str = "") -> list[Finding]:
        out = []
        for m in self.match(text):
            doc = self._docs[m["document"]]
            out.append(Finding(
                engine="dlp", segment_id=segment_id, start=m["start"], end=m["end"], entity_type="DOC_FINGERPRINT",
                category=Category.parse(doc["category"]), severity=Severity.parse(doc["severity"]),
                confidence=min(0.99, 0.5 + m["similarity"] / 2), detector="fingerprint",
                value=text[m["start"]:m["end"]], validated=True,
                reason=f"matches registered document {m['document']} (similarity {m['similarity']:.0%})",
            ))
        return out

    def scan_segment(self, segment: Segment) -> list[Finding]:
        return self.scan(segment.text, segment.id)

    def scan_file(self, data: bytes, filename: str = "") -> list[dict]:
        """Matches for a whole file: exact copies by SHA-256, then text similarity."""
        _, sha = self._tables
        digest = hashlib.sha256(data).hexdigest()
        out = []
        if digest in sha:
            out.append({"document": sha[digest], "similarity": 1.0, "coverage": 1.0, "exact": True})
        seen = {m["document"] for m in out}
        for m in self.match(extract_text(data, filename)):
            if m["document"] not in seen:
                out.append({**m, "exact": False})
        return out
