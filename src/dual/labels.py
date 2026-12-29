"""Sensitivity labels: read, auto-label, apply and enforce.

Labels are ordered from least to most sensitive (default Public < Internal <
Confidential < Highly Confidential, configurable). A file can already carry
a label (manual): Microsoft Purview / MIP properties in an Office file's
docProps/custom.xml (MSIP_Label_<guid>_Name and _Enabled), a "Sensitivity"
custom property or PDF metadata entry, or a visible marking such as
"CONFIDENTIAL" in the text. Otherwise the label is computed from the DLP
findings with ordered rules (auto). Labels can be written back into OOXML
custom properties and PDF metadata, and a label + destination category
policy says whether the file may leave.

Integration (addon / upload path):

    label, source, new_bytes = runtime.detection.label_file(name, data, findings)
    action = runtime.detection.label_decision(label, app_category)  # None = allowed
    # action is "block" | "review" | "warn" | "alert"; reason code
    # runtime.detection.labeler.reason(label, app_category, action)
"""

from __future__ import annotations

import io
import logging
import os
import re
import threading
import uuid
import zipfile
from collections import Counter
from typing import NamedTuple
from xml.sax.saxutils import escape  # nosec B406 - escapes output; nothing is parsed

logger = logging.getLogger("dual_dlp")
DEFAULT_NAMES = ["Public", "Internal", "Confidential", "Highly Confidential"]

DEFAULT_RULES = [
    {"label": "Highly Confidential", "categories": ["CREDENTIAL", "SECRET"],
     "types": ["CREDIT_CARD", "IBAN", "EDM_MATCH", "US_SSN", "PRIVATE_KEY"]},
    {"label": "Confidential",
     "categories": ["PII", "FINANCIAL", "HEALTH", "CONFIDENTIAL", "INTELLECTUAL_PROPERTY", "SOURCE_CODE"],
     "types": ["DOC_FINGERPRINT", "CONFIDENTIALITY_MARKING"]},
]

DEFAULT_POLICY = {
    "Highly Confidential": {"*": "block", "internal": "allow", "sanctioned": "allow"},
    "Confidential": {"genai": "block", "cloud_storage": "block", "email": "block", "file_sharing": "block",
                     "social_media": "block"},
    "Internal": {"social_media": "warn"},
}

APP_CATEGORIES = ("genai", "cloud_storage", "email", "file_sharing", "social_media", "code_hosting",
                  "collaboration", "internal", "sanctioned", "other")
POLICY_ACTIONS = ("allow", "alert", "warn", "review", "block")

ALIASES = {
    "general": "Internal", "personal": "Public", "non-business": "Public", "unrestricted": "Public",
    "internal use only": "Internal", "restricted": "Highly Confidential", "secret": "Highly Confidential",  # nosec B105
    "top secret": "Highly Confidential", "strictly confidential": "Highly Confidential",
    "highly confidential": "Highly Confidential", "confidential": "Confidential", "internal": "Internal",
    "public": "Public",
}

_OOXML_CUSTOM = "docProps/custom.xml"
_CUSTOM_NS = "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
_VT_NS = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"
_FMTID = "{D5CDD505-2E9C-101B-9397-08002B2CF9AE}"
_CUSTOM_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties"
_CUSTOM_CT = "application/vnd.openxmlformats-officedocument.custom-properties+xml"
_PROPERTY = re.compile(r"<property\b[^>]*\bname=\"([^\"]+)\"[^>]*>(.*?)</property>", re.S)
_VT_VALUE = re.compile(r"<vt:\w+>(.*?)</vt:\w+>", re.S)
_MSIP = re.compile(r"^MSIP_Label_([0-9a-fA-F-]{36})_(\w+)$")
_XMP_LABEL = re.compile(rb"<(?:pdfx:|custom:)?Sensitivity>([^<]{1,80})</|Sensitivity=\"([^\"]{1,80})\"")
_LABEL_NS = uuid.UUID("6b1f3c1e-6a39-4c55-9e7e-2b0d3b0a1f00")
MAX_ZIP_PART = 50_000_000


class LabelResult(NamedTuple):
    """(label, source, new_bytes). str() gives the label name, so callers
    that only want the label can use it as a string."""

    label: str | None
    source: str
    new_bytes: bytes | None

    def __str__(self) -> str:
        return self.label or ""


def _unescape(text: str) -> str:
    return text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'") \
        .replace("&amp;", "&")


def is_ooxml(data: bytes) -> bool:
    if data[:4] != b"PK\x03\x04":
        return False
    try:
        return "[Content_Types].xml" in zipfile.ZipFile(io.BytesIO(data)).namelist()
    except zipfile.BadZipFile:
        return False


class Labeler:
    def __init__(self, names: list[str] | None = None, rules: list[dict] | None = None,
                 policy: dict | None = None, default_label: str = "Internal", label_ids: dict | None = None,
                 site_id: str = "00000000-0000-0000-0000-000000000000", auto_label: bool = True):
        self.names = list(names or DEFAULT_NAMES)
        self.default_label = default_label if default_label in self.names else self.names[0]
        self.rules = self.validate_rules(rules if rules is not None else DEFAULT_RULES)
        self.policy = self.validate_policy(policy if policy is not None else DEFAULT_POLICY)
        self.label_ids = dict(label_ids or {})
        self.site_id = site_id
        self.auto_label_enabled = auto_label
        self._lock = threading.Lock()
        self.counts = {"by_label": Counter(), "manual": 0, "auto": 0, "rewritten": 0, "under_labelled": 0,
                       "decisions": Counter()}

    # ------------------------------------------------------------ helpers

    def rank(self, label: str | None) -> int:
        canon = self.canonical(label)
        return self.names.index(canon) if canon else -1

    def canonical(self, label: str | None) -> str | None:
        if not label:
            return None
        text = re.sub(r"\s+", " ", str(label)).strip()
        for name in self.names:
            if name.casefold() == text.casefold():
                return name
        alias = ALIASES.get(text.casefold())
        if alias and alias in self.names:
            return alias
        # "Confidential \ Finance", "Highly Confidential - All Employees"
        parent = re.split(r"\s*[\\/|:-]\s*", text)[0]
        if parent != text:
            return self.canonical(parent)
        return None

    def highest(self, *labels: str | None) -> str | None:
        known = [self.canonical(x) for x in labels if self.canonical(x)]
        return max(known, key=self.rank) if known else None

    def validate_rules(self, rules: list[dict]) -> list[dict]:
        out = []
        for i, rule in enumerate(rules or []):
            if not isinstance(rule, dict):
                raise ValueError(f"rule {i + 1} must be an object")
            label = self.canonical(rule.get("label"))
            if not label:
                raise ValueError(f"rule {i + 1}: unknown label {rule.get('label')!r}")
            clean = {"label": label}
            for key in ("categories", "types", "detectors"):
                values = rule.get(key) or []
                if isinstance(values, str):
                    values = [values]
                clean[key] = [str(v).strip().upper() if key != "detectors" else str(v).strip() for v in values if v]
            clean["min_count"] = max(1, int(rule.get("min_count", 1)))
            if not (clean["categories"] or clean["types"] or clean["detectors"]):
                raise ValueError(f"rule {i + 1} needs at least one category, type or detector")
            out.append(clean)
        return out

    def validate_policy(self, policy: dict) -> dict:
        out: dict[str, dict[str, str]] = {}
        for label, mapping in (policy or {}).items():
            canon = self.canonical(label)
            if not canon:
                raise ValueError(f"unknown label {label!r} in the label policy")
            if not isinstance(mapping, dict):
                raise ValueError(f"the policy for {label} must map destination categories to actions")
            clean = {}
            for cat, action in mapping.items():
                action = str(action).strip().lower()
                if action not in POLICY_ACTIONS:
                    raise ValueError(f"{label}/{cat}: action must be one of {', '.join(POLICY_ACTIONS)}")
                clean[str(cat).strip().lower()] = action
            out[canon] = clean
        return out

    # --------------------------------------------------------------- read

    def read_label(self, data: bytes, filename: str = "", text: str | None = None) -> dict | None:
        """{"label", "source": "mip"|"property"|"pdf"|"xmp"|"marking", "label_id"} or None."""
        if is_ooxml(data):
            found = self._read_ooxml(data)
            if found:
                return found
        elif data.startswith(b"%PDF-"):
            found = self._read_pdf(data)
            if found:
                return found
        if text is None:
            from src.dual.fingerprint import extract_text

            text = extract_text(data, filename)
        return self.read_marking(text)

    def _read_ooxml(self, data: bytes) -> dict | None:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            info = archive.getinfo(_OOXML_CUSTOM)
        except (KeyError, zipfile.BadZipFile):
            return None
        if info.file_size > MAX_ZIP_PART:
            return None
        xml = archive.read(info).decode("utf-8", errors="replace")
        props = {}
        for name, body in _PROPERTY.findall(xml):
            value = _VT_VALUE.search(body)
            props[_unescape(name)] = _unescape(value.group(1)).strip() if value else ""
        best = None
        for name, value in props.items():
            m = _MSIP.match(name)
            if not m or m.group(2) != "Name":
                continue
            enabled = props.get(f"MSIP_Label_{m.group(1)}_Enabled", "true").lower() == "true"
            canon = self.canonical(value)
            if enabled and canon and (best is None or self.rank(canon) > self.rank(best["label"])):
                best = {"label": canon, "source": "mip", "label_id": m.group(1)}
        if best:
            return best
        canon = self.canonical(props.get("Sensitivity") or props.get("Classification"))
        return {"label": canon, "source": "property", "label_id": None} if canon else None

    def _read_pdf(self, data: bytes) -> dict | None:
        try:
            from pypdf import PdfReader

            meta = PdfReader(io.BytesIO(data)).metadata or {}
            for key in ("/Sensitivity", "/Classification"):
                canon = self.canonical(meta.get(key))
                if canon:
                    return {"label": canon, "source": "pdf", "label_id": None}
            for key, value in meta.items():
                m = _MSIP.match(str(key).lstrip("/"))
                if m and m.group(2) == "Name" and self.canonical(value):
                    return {"label": self.canonical(value), "source": "pdf", "label_id": m.group(1)}
        except Exception:
            logger.debug("PDF label metadata unreadable; falling back to XMP", exc_info=True)
        m = _XMP_LABEL.search(data[:4_000_000])
        if m:
            canon = self.canonical((m.group(1) or m.group(2)).decode("utf-8", "replace"))
            if canon:
                return {"label": canon, "source": "xmp", "label_id": None}
        return None

    def read_marking(self, text: str) -> dict | None:
        """Visible classification markings. Only upper-case words count, so
        "confidential" in a sentence does not label a document."""
        best = None
        candidates = set(self.names) | {k for k in ALIASES}
        for phrase in sorted(candidates, key=len, reverse=True):
            pattern = r"(?<![\w-])" + r"\s+".join(map(re.escape, phrase.upper().split())) + r"(?![\w-])"
            if re.search(pattern, text or ""):
                canon = self.canonical(phrase)
                if canon and canon != self.names[0] and (best is None or self.rank(canon) > self.rank(best)):
                    best = canon
        return {"label": best, "source": "marking", "label_id": None} if best else None

    # --------------------------------------------------------- auto-label

    def auto_label(self, findings) -> str:
        """First rule that matches the findings wins; rules are checked from
        the most to the least sensitive label."""
        cats: Counter = Counter()
        types: Counter = Counter()
        dets: Counter = Counter()
        for f in findings or ():
            cat, typ, det = _finding_keys(f)
            cats[cat] += 1
            types.update(typ)
            dets[det] += 1
        for rule in sorted(self.rules, key=lambda r: -self.rank(r["label"])):
            hits = sum(cats[c] for c in rule["categories"]) + sum(types[t] for t in rule["types"]) + \
                sum(dets[d] for d in rule["detectors"])
            if hits >= rule["min_count"]:
                return rule["label"]
        return self.default_label

    # -------------------------------------------------------------- apply

    def label_id(self, label: str) -> str:
        return str(self.label_ids.get(label) or uuid.uuid5(_LABEL_NS, label))

    def apply_label(self, data, label: str, filename: str = "") -> bytes | None:
        """Relabelled bytes of an Office (OOXML) or PDF file, None for other
        formats. `data` may also be a file path: the file is then rewritten
        in place (atomically) and the new bytes are returned."""
        canon = self.canonical(str(label))
        if not canon:
            raise ValueError(f"unknown label {label!r}")
        if isinstance(data, (str, os.PathLike)):
            path = os.fspath(data)
            with open(path, "rb") as fh:
                new = self.apply_label(fh.read(), canon, path)
            if new is not None:
                tmp = path + ".labeltmp"
                with open(tmp, "wb") as fh:
                    fh.write(new)
                os.replace(tmp, path)
            return new
        if is_ooxml(data):
            return self._apply_ooxml(data, canon)
        if data.startswith(b"%PDF-"):
            return self._apply_pdf(data, canon)
        return None

    def _apply_ooxml(self, data: bytes, label: str) -> bytes:
        src = zipfile.ZipFile(io.BytesIO(data))
        names = src.namelist()
        existing: list[tuple[str, str]] = []
        if _OOXML_CUSTOM in names:
            xml = src.read(_OOXML_CUSTOM).decode("utf-8", errors="replace")
            for m in re.finditer(r"<property\b[^>]*\bname=\"([^\"]+)\"[^>]*>(.*?)</property>", xml, re.S):
                name = _unescape(m.group(1))
                if not name.startswith("MSIP_Label_") and name != "Sensitivity":
                    existing.append((name, m.group(2)))
        gid = self.label_id(label)
        new = [
            (f"MSIP_Label_{gid}_Enabled", "true"), (f"MSIP_Label_{gid}_Name", label),
            (f"MSIP_Label_{gid}_SiteId", self.site_id), (f"MSIP_Label_{gid}_Method", "Standard"),
            (f"MSIP_Label_{gid}_ContentBits", "0"), ("Sensitivity", label),
        ]
        props = [f'<property fmtid="{_FMTID}" pid="{i + 2}" name="{escape(n, {chr(34): "&quot;"})}">{body}</property>'
                 for i, (n, body) in enumerate(existing)]
        start = len(props) + 2
        props += [f'<property fmtid="{_FMTID}" pid="{start + i}" name="{escape(n)}"><vt:lpwstr>{escape(v)}</vt:lpwstr>'
                  f'</property>' for i, (n, v) in enumerate(new)]
        custom = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Properties xmlns="{_CUSTOM_NS}" '
                  f'xmlns:vt="{_VT_NS}">' + "".join(props) + "</Properties>").encode("utf-8")
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                if info.filename == _OOXML_CUSTOM:
                    continue
                body = src.read(info)
                if info.filename == "[Content_Types].xml" and b"/docProps/custom.xml" not in body:
                    body = body.replace(b"</Types>", f'<Override PartName="/docProps/custom.xml" '
                                                     f'ContentType="{_CUSTOM_CT}"/></Types>'.encode())
                elif info.filename == "_rels/.rels" and _CUSTOM_REL.encode() not in body:
                    ids = {int(x) for x in re.findall(rb'Id="rId(\d+)"', body)}
                    rid = max(ids, default=0) + 1
                    body = body.replace(b"</Relationships>", f'<Relationship Id="rId{rid}" Type="{_CUSTOM_REL}" '
                                                             f'Target="docProps/custom.xml"/></Relationships>'.encode())
                dst.writestr(info, body)
            dst.writestr(_OOXML_CUSTOM, custom)
        return out.getvalue()

    def _apply_pdf(self, data: bytes, label: str) -> bytes | None:
        try:
            from pypdf import PdfReader, PdfWriter

            reader = PdfReader(io.BytesIO(data))
            if reader.is_encrypted:
                return None
            writer = PdfWriter(clone_from=reader)
            gid = self.label_id(label)
            writer.add_metadata({"/Sensitivity": label, f"/MSIP_Label_{gid}_Name": label,
                                 f"/MSIP_Label_{gid}_Enabled": "true"})
            out = io.BytesIO()
            writer.write(out)
            return out.getvalue()
        except Exception:
            return None

    # ------------------------------------------------------------- policy

    def label_decision(self, label: str | None, app_category: str | None) -> str | None:
        """Action for sending a file with `label` to a destination of
        `app_category`, or None when it is allowed."""
        canon = self.canonical(label)
        if not canon:
            return None
        mapping = self.policy.get(canon, {})
        cat = str(app_category or "other").strip().lower()
        action = mapping.get(cat, mapping.get("*", "allow"))
        with self._lock:
            self.counts["decisions"][f"{canon}:{action}"] += 1
        return None if action == "allow" else action

    @staticmethod
    def reason(label: str, app_category: str | None, action: str) -> str:
        code = re.sub(r"[^A-Z0-9]+", "_", str(label).upper()).strip("_")
        return f"LABEL_{code}:{(app_category or 'other').lower()}->{action}"

    # ------------------------------------------------------------ combined

    def label_file(self, name: str, data: bytes, findings=None, apply: bool = True) -> LabelResult:
        """(effective label, "manual"|"auto", relabelled bytes or None).
        A label the file already carries is kept and never rewritten; when
        the findings call for a higher label the higher one is enforced and
        the file is counted as under-labelled."""
        existing = self.read_label(data, name)
        computed = self.auto_label(findings) if self.auto_label_enabled else self.default_label
        with self._lock:
            if existing:
                label = self.highest(existing["label"], computed)
                self.counts["manual"] += 1
                if self.rank(computed) > self.rank(existing["label"]):
                    self.counts["under_labelled"] += 1
                self.counts["by_label"][label] += 1
                return LabelResult(label, "manual", None)
            self.counts["auto"] += 1
            self.counts["by_label"][computed] += 1
        new_bytes = None
        if apply:
            new_bytes = self.apply_label(data, computed, name)
            if new_bytes is not None:
                with self._lock:
                    self.counts["rewritten"] += 1
        return LabelResult(computed, "auto", new_bytes)

    def status(self) -> dict:
        with self._lock:
            return {
                "names": list(self.names),
                "by_label": {n: self.counts["by_label"].get(n, 0) for n in self.names},
                "manual": self.counts["manual"], "auto": self.counts["auto"],
                "rewritten": self.counts["rewritten"], "under_labelled": self.counts["under_labelled"],
                "decisions": dict(self.counts["decisions"]),
                "rules": len(self.rules), "auto_label": self.auto_label_enabled,
            }


def _finding_keys(f) -> tuple[str, list[str], str]:
    if isinstance(f, dict):
        cat = str(f.get("category", "")).upper()
        types = f.get("types") or ([f["type"]] if f.get("type") else [])
        det = f.get("detector") or ""
        return cat, [str(t).upper() for t in types], det
    if hasattr(f, "entity_types"):
        return f.category.value, [t.upper() for t in f.entity_types], ",".join(sorted(m.detector for m in f.members))
    return f.category.value, [f.entity_type.upper()], getattr(f, "detector", "")


_default = Labeler()


def configure(labeler: Labeler) -> None:
    global _default
    _default = labeler


def default() -> Labeler:
    return _default


def read_label(data: bytes, filename: str = "") -> dict | None:
    return _default.read_label(data, filename)


def auto_label(findings) -> str:
    return _default.auto_label(findings)


def apply_label(data, label: str, filename: str = "") -> bytes | None:
    return _default.apply_label(data, label, filename)


def label_file(name: str, data: bytes, findings=None) -> LabelResult:
    return _default.label_file(name, data, findings)


def label_decision(label: str | None, app_category: str | None) -> str | None:
    return _default.label_decision(label, app_category)


def labels_status() -> dict:
    return _default.status()
