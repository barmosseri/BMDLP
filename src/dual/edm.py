"""Exact Data Matching (EDM).

An administrator loads a CSV of sensitive records (customers, employees,
patients). Only salted SHA-256 hashes of the normalised cell values are kept,
per column, never the plaintext. Scanning tokenises the text, builds the same
normalised forms for every token and token n-gram (multi-word names, card
numbers written in groups), hashes them and looks them up.

A finding needs `min_fields` different columns of the SAME record within
`window` characters (e.g. ID number + name), which keeps common first names
or a phone number alone from matching. Columns marked `unique` (an ID, an
e-mail address, a card number) match on their own.

Normalisation: `number` columns keep digits only; `text`, `name` and
`email` columns are case-folded with whitespace collapsed.
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
import secrets
import threading
import time
from collections import defaultdict
from pathlib import Path

from src.dual.models import Category, Finding, Segment, Severity

COLUMN_TYPES = ("number", "text", "name", "email")
MIN_DIGITS = 4
MIN_TEXT = 3
MAX_TEXT_WORDS = 6
MAX_DIGIT_GROUPS = 5
MAX_ROWS = 2_000_000

_TOKEN = re.compile(r"[^\s,;:|\"'()<>\[\]{}]+")
_UNIQUE_HINT = re.compile(r"(?i)(?:^|_|\b)(?:id|tz|ssn|passport|card|pan|account|iban|email|e-mail|mail|customer_?no)(?:$|_|\b)")


def _kind_class(kind: str) -> bytes:
    return b"n" if kind == "number" else b"t"


def normalize(value: str, kind: str) -> str:
    value = (value or "").strip()
    if kind == "number":
        digits = re.sub(r"\D", "", value)
        return digits if len(digits) >= MIN_DIGITS else ""
    text = re.sub(r"\s+", " ", value).casefold().strip(".!?")
    return text if len(text) >= MIN_TEXT else ""


def infer_type(column: str, sample: list[str]) -> str:
    name = column.lower()
    if "mail" in name or (sample and all("@" in v for v in sample if v)):
        return "email"
    if any(k in name for k in ("name", "first", "last", "surname")):
        return "name"
    values = [v for v in sample if v]
    if values and all(sum(c.isdigit() for c in v) >= max(MIN_DIGITS, len(v.strip()) * 0.6) for v in values):
        return "number"
    return "text"


class EdmIndex:
    """Hash-only index of one or more datasets. `file` is anything with
    load() -> dict and save(dict) (e.g. store.SecureFile); None keeps it in
    memory only."""

    def __init__(self, file=None, min_fields: int = 2, window: int = 300):
        self.file = file
        self.default_min_fields = max(1, int(min_fields))
        self.default_window = max(10, int(window))
        self._lock = threading.Lock()
        data = file.load() if file is not None else {}
        self._salt = bytes.fromhex(data.get("salt") or secrets.token_hex(16))
        self._datasets: dict[str, dict] = data.get("datasets", {})
        self._rebuild()
        if file is not None and "salt" not in data:
            self._save()

    # ------------------------------------------------------------- storage

    def _save(self) -> None:
        if self.file is not None:
            with self._lock:
                data = {"salt": self._salt.hex(), "datasets": self._datasets}
                self.file.save(data)

    def _hash(self, kind_class: bytes, value: str) -> str:
        digest = hashlib.sha256(self._salt + b"\x1f" + kind_class + b"\x1f" + value.encode("utf-8", "surrogatepass"))
        return digest.hexdigest()[:32]

    def _rebuild(self) -> None:
        lookup: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
        digit_lengths: set[int] = set()
        text_words: set[int] = set()
        for name, ds in self._datasets.items():
            cols = ds["column_order"]
            for row_no, row in enumerate(ds["rows"]):
                for col, h in zip(cols, row):
                    if h:
                        lookup[h].append((name, row_no, col))
            digit_lengths.update(ds.get("digit_lengths", []))
            text_words.update(ds.get("text_words", []))
        # One reference swap: scans in flight keep the old tables.
        self._tables = (dict(lookup), frozenset(digit_lengths), frozenset(text_words))

    # --------------------------------------------------------------- admin

    def load_csv(self, source, dataset_name: str, columns_config: dict | None = None, *,
                 category: str = "PII", severity: str = "HIGH", min_fields: int | None = None,
                 window: int | None = None) -> dict:
        """Load (or replace) a dataset from a CSV file path or its bytes. The
        first row is the header. `columns_config` maps column name to a type
        (number|text|name|email) or to {"type": ..., "unique": bool};
        columns it leaves out are not indexed. None indexes every column
        with an inferred type."""
        name = re.sub(r"[^\w.\- ]+", "_", str(dataset_name or "").strip())[:80]
        if not name:
            raise ValueError("a dataset needs a name")
        if isinstance(source, (str, Path)):
            raw = Path(source).read_bytes()
        elif isinstance(source, (bytes, bytearray)):
            raw = bytes(source)
        else:
            raise ValueError("source must be a file path or the CSV bytes")
        text = raw.decode("utf-8-sig", errors="replace")
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.reader(io.StringIO(text), dialect)
        header = [h.strip() for h in next(reader, [])]
        if not header or not any(header):
            raise ValueError("the CSV has no header row")
        rows = []
        for i, row in enumerate(reader):
            if i >= MAX_ROWS:
                raise ValueError(f"too many rows (limit {MAX_ROWS})")
            if any(c.strip() for c in row):
                rows.append(row)
        if not rows:
            raise ValueError("the CSV has no records")
        columns = self._columns(header, rows, columns_config)
        order = list(columns)
        hashed_rows, digit_lengths, text_words = self._hash_rows(header, rows, columns)
        ds = {
            "name": name,
            "category": Category.parse(category).value,
            "severity": Severity.parse(severity).name,
            "min_fields": max(1, int(min_fields or self.default_min_fields)),
            "window": max(10, int(window or self.default_window)),
            "columns": columns,
            "column_order": order,
            "rows": hashed_rows,
            "digit_lengths": sorted(digit_lengths),
            "text_words": sorted(text_words),
            "created": time.time(),
        }
        with self._lock:
            self._datasets[name] = ds
        self._rebuild()
        self._save()
        return self._meta(ds)

    def _hash_rows(self, header: list[str], rows: list[list[str]], columns: dict[str, dict]):
        index = [(header.index(c), columns[c]["type"]) for c in columns]
        hashed_rows = []
        digit_lengths: set[int] = set()
        text_words: set[int] = set()
        for row in rows:
            out = []
            for pos, kind in index:
                norm = normalize(row[pos] if pos < len(row) else "", kind)
                if norm and kind == "number":
                    digit_lengths.add(len(norm))
                elif norm:
                    words = len(norm.split(" "))
                    if words > MAX_TEXT_WORDS:
                        norm = ""
                    else:
                        text_words.add(words)
                out.append(self._hash(_kind_class(kind), norm) if norm else "")
            hashed_rows.append(out)
        return hashed_rows, digit_lengths, text_words

    @staticmethod
    def _columns(header: list[str], rows: list[list[str]], config: dict | None) -> dict[str, dict]:
        out: dict[str, dict] = {}
        wanted = config if config else {h: None for h in header if h}
        for col, spec in wanted.items():
            if col not in header:
                raise ValueError(f"column {col!r} is not in the CSV header")
            if isinstance(spec, str):
                spec = {"type": spec}
            spec = dict(spec or {})
            pos = header.index(col)
            kind = spec.get("type") or infer_type(col, [r[pos] for r in rows[:50] if pos < len(r)])
            if kind not in COLUMN_TYPES:
                raise ValueError(f"column {col!r}: type must be one of {', '.join(COLUMN_TYPES)}")
            unique = spec.get("unique")
            if unique is None:
                unique = kind == "email" or (kind == "number" and bool(_UNIQUE_HINT.search(col)))
            out[col] = {"type": kind, "unique": bool(unique)}
        if not out:
            raise ValueError("no columns to index")
        return out

    @staticmethod
    def _meta(ds: dict) -> dict:
        return {k: ds[k] for k in ("name", "category", "severity", "min_fields", "window", "columns", "created")} | {
            "records": len(ds["rows"])}

    def datasets(self) -> list[dict]:
        with self._lock:
            return [self._meta(ds) for ds in self._datasets.values()]

    def remove(self, name: str) -> bool:
        with self._lock:
            found = self._datasets.pop(name, None) is not None
        if found:
            self._rebuild()
            self._save()
        return found

    def __bool__(self) -> bool:
        return bool(self._datasets)

    # ---------------------------------------------------------------- scan

    def _candidates(self, text: str, digit_lengths, text_words):
        tokens = []
        for m in _TOKEN.finditer(text):
            start, end = m.span()
            while end > start and text[end - 1] in ".!?":
                end -= 1
            if end > start:
                tokens.append((start, end))
        max_words = max(text_words, default=0)
        for i, (start, _end) in enumerate(tokens):
            digits = ""
            for n in range(1, max(MAX_DIGIT_GROUPS, max_words) + 1):
                if i + n > len(tokens):
                    break
                end = tokens[i + n - 1][1]
                piece = text[start:end]
                if digit_lengths and n <= MAX_DIGIT_GROUPS:
                    added = re.sub(r"\D", "", text[tokens[i + n - 1][0]:end])
                    digits = digits + added
                    if added and len(digits) in digit_lengths and (n == 1 or piece[0].isdigit() or piece[0] == "+"):
                        yield start, end, b"n", digits
                if n in text_words:
                    norm = normalize(piece, "text")
                    if norm:
                        yield start, end, b"t", norm

    def scan(self, text: str, segment_id: str = "") -> list[Finding]:
        lookup, digit_lengths, text_words = self._tables
        if not lookup or not text:
            return []
        hits: dict[tuple[str, int], list[tuple[str, int, int]]] = defaultdict(list)
        for start, end, kc, norm in self._candidates(text, digit_lengths, text_words):
            for ds_name, row, col in lookup.get(self._hash(kc, norm), ()):
                hits[(ds_name, row)].append((col, start, end))
        found: dict[tuple[int, int], Finding] = {}
        datasets = self._datasets
        for (ds_name, _row), items in hits.items():
            ds = datasets.get(ds_name)
            if ds is None:
                continue
            for col, start, end in self._qualifying(ds, items):
                cols = sorted({c for c, _, _ in items})
                f = Finding(
                    engine="dlp", segment_id=segment_id, start=start, end=end, entity_type="EDM_MATCH",
                    category=Category.parse(ds["category"]), severity=Severity.parse(ds["severity"]),
                    confidence=0.99, detector="edm", value=text[start:end], validated=True,
                    reason=f"matches a record of dataset {ds_name} ({'+'.join(cols)})",
                )
                cur = found.get((start, end))
                if cur is None or f.severity > cur.severity:
                    found[(start, end)] = f
        return sorted(found.values(), key=lambda f: f.start)

    @staticmethod
    def _qualifying(ds: dict, items: list[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
        columns = ds["columns"]
        if any(columns.get(c, {}).get("unique") for c, _, _ in items):
            return items
        need, window = ds["min_fields"], ds["window"]
        items = sorted(items, key=lambda x: x[1])
        out: set[tuple[str, int, int]] = set()
        for i, (_c, start, _e) in enumerate(items):
            group = [it for it in items[i:] if it[1] - start <= window]
            if len({c for c, _, _ in group}) >= need:
                out.update(group)
        return sorted(out, key=lambda x: x[1])

    def scan_segment(self, segment: Segment) -> list[Finding]:
        return self.scan(segment.text, segment.id)
