"""Content disarm: remove hidden metadata from outgoing files.

`sanitize` strips author and company names, comments, tracked changes and
custom properties from Office files, document properties, JavaScript and
attached files from PDFs, and EXIF/XMP/GPS data from images. It returns the
file unchanged (with an empty list) when there is nothing to remove or the
file cannot be parsed, so it never breaks an upload.

`apply_to_request(request, norm)` rewrites an uploaded request body (a
multipart form or a body that is one file) with the sanitized files and
returns what was removed, for the event's `cdr` field.
"""
from __future__ import annotations

import io
import logging
import posixpath
import re
import struct
import zipfile

from src.dual import filetype

log = logging.getLogger(__name__)

# ------------------------------------------------------------------- OOXML

_CORE_FIELDS = {
    "creator": "author",
    "lastModifiedBy": "last modified by",
    "description": "comments property",
    "keywords": "keywords",
    "category": "category",
    "lastPrinted": "last printed date",
    "revision": "revision number",
    "contentStatus": "content status",
}
_APP_FIELDS = {"Company": "company", "Manager": "manager", "HyperlinkBase": "hyperlink base"}

_DROP_PARTS = (
    (re.compile(r"^docProps/custom\.xml$"), "custom properties"),
    (re.compile(r"^word/comments[A-Za-z]*\.xml$"), "comments"),
    (re.compile(r"^word/people\.xml$"), "reviewer names"),
    (re.compile(r"^ppt/comments/.+\.xml$"), "comments"),
    (re.compile(r"^ppt/commentAuthors\.xml$"), "reviewer names"),
    (re.compile(r"^ppt/authors\.xml$"), "reviewer names"),
    (re.compile(r"^xl/comments\d*\.xml$"), "comments"),
    (re.compile(r"^xl/threadedComments/.+\.xml$"), "comments"),
    (re.compile(r"^xl/persons/.+\.xml$"), "reviewer names"),
)

# Word body markup: comment anchors, tracked changes and revision ids.
_WORD_RULES = (
    (re.compile(rb"<w:commentRange(?:Start|End)\b[^>]*/>"), "comments"),
    (re.compile(rb"<w:commentReference\b[^>]*/>"), "comments"),
    (re.compile(rb"<w:(del|moveFrom)\b[^>]*/>"), "tracked changes"),
    (re.compile(rb"<w:(del|moveFrom)\b[^>]*>.*?</w:\1>", re.S), "tracked changes"),
    (re.compile(rb"<w:(rPrChange|pPrChange|sectPrChange|tblPrChange|trPrChange|tcPrChange)\b[^>]*>.*?</w:\1>", re.S),
     "tracked changes"),
    (re.compile(rb"</?w:(?:ins|moveTo)(?=[\s>/])[^>]*>"), "tracked changes"),
    (re.compile(rb"<w:(?:moveFromRange|moveToRange)(?:Start|End)\b[^>]*/>"), "tracked changes"),
    (re.compile(rb"<w:rsids\b[^>]*>.*?</w:rsids>", re.S), "revision ids"),
    (re.compile(rb"\sw:rsid[A-Za-z]*=\"[^\"]*\""), "revision ids"),
)
_WORD_PART = re.compile(r"^word/(document|header\d*|footer\d*|footnotes|endnotes|settings)\.xml$")


def _strip_fields(xml: bytes, fields: dict[str, str], removed: list[str]) -> bytes:
    for tag, what in fields.items():
        pattern = re.compile(rb"<(?:\w+:)?" + tag.encode() + rb"\b[^>]*?(?:/>|>(.*?)</(?:\w+:)?" + tag.encode() + rb">)", re.S)
        # Empty fields are dropped too but only filled ones are reported.
        if any((m.group(1) or b"").strip() for m in pattern.finditer(xml)):
            removed.append(what)
        xml = pattern.sub(b"", xml)
    return xml


def _word_markup(xml: bytes, removed: list[str]) -> bytes:
    for pattern, what in _WORD_RULES:
        xml, n = pattern.subn(b"", xml)
        if n and what not in removed:
            removed.append(what)
    return xml


def _rels_base(rels_name: str) -> str:
    folder = posixpath.dirname(posixpath.dirname(rels_name))
    return folder


def _drop_relationships(xml: bytes, rels_name: str, dropped: set[str]) -> bytes:
    base = _rels_base(rels_name)

    def keep(match: re.Match) -> bytes:
        target = re.search(rb'Target="([^"]*)"', match.group(0))
        if not target or b'TargetMode="External"' in match.group(0):
            return match.group(0)
        path = target.group(1).decode("utf-8", "replace")
        full = path.lstrip("/") if path.startswith("/") else posixpath.normpath(posixpath.join(base, path))
        return b"" if full in dropped else match.group(0)

    return re.sub(rb"<Relationship\b[^>]*/>", keep, xml)


def _drop_overrides(xml: bytes, dropped: set[str]) -> bytes:
    def keep(match: re.Match) -> bytes:
        part = re.search(rb'PartName="/?([^"]*)"', match.group(0))
        return b"" if part and part.group(1).decode("utf-8", "replace") in dropped else match.group(0)

    return re.sub(rb"<Override\b[^>]*/>", keep, xml)


def _sanitize_ooxml(data: bytes) -> tuple[bytes, list[str]]:
    removed: list[str] = []
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        if any(i.flag_bits & 0x1 for i in infos):
            return data, []
        dropped = set()
        for info in infos:
            for pattern, what in _DROP_PARTS:
                if pattern.match(info.filename):
                    dropped.add(info.filename)
                    removed.append(what)
        parts = []
        for info in infos:
            if info.filename in dropped:
                continue
            body = zf.read(info)
            name = info.filename
            if name == "docProps/core.xml":
                body = _strip_fields(body, _CORE_FIELDS, removed)
            elif name == "docProps/app.xml":
                body = _strip_fields(body, _APP_FIELDS, removed)
            elif _WORD_PART.match(name):
                body = _word_markup(body, removed)
            elif dropped and name.endswith(".rels"):
                body = _drop_relationships(body, name, dropped)
            elif dropped and name == "[Content_Types].xml":
                body = _drop_overrides(body, dropped)
            parts.append((info, body))
    if not removed:
        return data, []
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zw:
        for info, body in parts:
            zw.writestr(info, body, compress_type=zipfile.ZIP_DEFLATED)
    return out.getvalue(), list(dict.fromkeys(removed))


# --------------------------------------------------------------------- PDF


def _pdf_has_js(root) -> bool:
    action = root.get("/OpenAction")
    if hasattr(action, "get_object"):
        action = action.get_object()
    return bool(root.get("/AA")) or (isinstance(action, dict) and action.get("/S") == "/JavaScript")


def _pdf_findings(reader) -> list[str]:
    root = reader.trailer["/Root"]
    names = root.get("/Names")
    names = names.get_object() if names is not None else {}
    found = []
    info = reader.metadata
    if info and any(k != "/Producer" for k in info):
        found.append("document properties")
    if root.get("/Metadata") is not None:
        found.append("XMP metadata")
    if _pdf_has_js(root) or "/JavaScript" in names:
        found.append("JavaScript")
    if "/EmbeddedFiles" in names:
        found.append("embedded files")
    return found


def _clean_pdf_page(page, removed: list[str]) -> None:
    from pypdf.generic import ArrayObject, NameObject

    if "/AA" in page:
        del page[NameObject("/AA")]
        removed.append("JavaScript")
    annots = page.get("/Annots")
    if annots is None:
        return
    kept = ArrayObject()
    for ref in annots.get_object():
        annot = ref.get_object()
        action = annot.get("/A")
        action = action.get_object() if action is not None else {}
        if annot.get("/Subtype") == "/FileAttachment":
            removed.append("embedded files")
        elif action.get("/S") == "/JavaScript" or "/AA" in annot:
            removed.append("JavaScript")
        else:
            kept.append(ref)
    page[NameObject("/Annots")] = kept


def _sanitize_pdf(data: bytes) -> tuple[bytes, list[str]]:
    from pypdf import PdfReader, PdfWriter

    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        return data, []
    removed = _pdf_findings(reader)
    # A fresh writer takes the pages only: the catalog's document-level
    # JavaScript, attached files and XMP stream are left behind.
    writer = PdfWriter()
    writer.append(reader)
    writer.metadata = None
    for key in ("/Metadata", "/OpenAction", "/AA"):
        if key in writer._root_object:
            del writer._root_object[key]
    for page in writer.pages:
        _clean_pdf_page(page, removed)
    if not removed:
        return data, []
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue(), list(dict.fromkeys(removed))


# ------------------------------------------------------------------ images


def _has_gps(data: bytes) -> bool:
    try:
        from PIL import Image

        with Image.open(io.BytesIO(data)) as img:
            return bool(img.getexif().get_ifd(0x8825))
    except Exception:
        return False


def _sanitize_jpeg(data: bytes) -> tuple[bytes, list[str]]:
    out = bytearray(data[:2])
    removed: list[str] = []
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xDA:
            break
        size = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        segment = data[pos:pos + 2 + size]
        payload = segment[4:]
        if marker == 0xE1 and payload.startswith(b"Exif"):
            removed.append("EXIF metadata")
        elif marker == 0xE1:
            removed.append("XMP metadata")
        elif marker == 0xED:
            removed.append("IPTC metadata")
        elif marker == 0xFE:
            removed.append("image comment")
        else:
            out += segment
        pos += 2 + size
    if not removed:
        return data, []
    if "EXIF metadata" in removed and _has_gps(data):
        removed.append("GPS location")
    out += data[pos:]
    return bytes(out), removed


_PNG_DROP = {b"tEXt": "text metadata", b"zTXt": "text metadata", b"iTXt": "XMP metadata",
             b"eXIf": "EXIF metadata", b"tIME": "timestamp"}


def _sanitize_png(data: bytes) -> tuple[bytes, list[str]]:
    out = bytearray(data[:8])
    removed: list[str] = []
    pos = 8
    while pos + 8 <= len(data):
        size = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        end = pos + 12 + size
        if kind in _PNG_DROP:
            removed.append(_PNG_DROP[kind])
        else:
            out += data[pos:end]
        pos = end
        if kind == b"IEND":
            break
    if not removed:
        return data, []
    if "EXIF metadata" in removed and _has_gps(data):
        removed.append("GPS location")
    return bytes(out), list(dict.fromkeys(removed))


def _sanitize_webp(data: bytes) -> tuple[bytes, list[str]]:
    chunks = []
    removed: list[str] = []
    pos = 12
    while pos + 8 <= len(data):
        kind = data[pos:pos + 4]
        size = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        end = pos + 8 + size + (size & 1)
        if kind == b"EXIF":
            removed.append("EXIF metadata")
        elif kind == b"XMP ":
            removed.append("XMP metadata")
        else:
            chunks.append(bytearray(data[pos:end]))
        pos = end
    if not removed:
        return data, []
    if "EXIF metadata" in removed and _has_gps(data):
        removed.append("GPS location")
    for chunk in chunks:
        if chunk[:4] == b"VP8X":
            chunk[8] &= ~0x0C & 0xFF
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body, removed


def _sanitize_tiff(data: bytes) -> tuple[bytes, list[str]]:
    from PIL import Image

    with Image.open(io.BytesIO(data)) as img:
        if getattr(img, "n_frames", 1) > 1:
            return data, []
        tags = set(getattr(img, "tag_v2", {}) or {})
        # Artist, copyright, host, software, date, XMP, IPTC, EXIF and GPS.
        if not tags & {315, 33432, 316, 305, 306, 700, 33723, 34665, 34853}:
            return data, []
        gps = 34853 in tags
        out = io.BytesIO()
        img.save(out, format="TIFF")
    removed = ["image metadata"] + (["GPS location"] if gps else [])
    return out.getvalue(), removed


_HANDLERS = {
    "docx": _sanitize_ooxml, "xlsx": _sanitize_ooxml, "pptx": _sanitize_ooxml,
    "pdf": _sanitize_pdf, "jpeg": _sanitize_jpeg, "png": _sanitize_png,
    "webp": _sanitize_webp, "tiff": _sanitize_tiff,
}


def supported(true_type: str) -> bool:
    return true_type in _HANDLERS


def sanitize(name: str, data: bytes, true_type: str | None = None) -> tuple[bytes, list[str]]:
    """The file without its hidden metadata, and what was removed. The
    input comes back unchanged when nothing applies or parsing fails."""
    kind = true_type or filetype.sniff(data)
    handler = _HANDLERS.get(kind)
    if handler is None or not data:
        return data, []
    try:
        return handler(data)
    except Exception as exc:  # a malformed file is left alone, never broken
        log.debug("CDR skipped %s (%s): %s", name or "file", kind, exc)
        return data, []


# ----------------------------------------------------------------- requests


def _enabled() -> bool:
    from src.dual.normalize import SETTINGS

    return SETTINGS.cdr_enabled and SETTINGS.cdr_uploads


def _label(info: dict, item: str) -> str:
    return f"{info.get('name') or info.get('label') or 'file'}: {item}"


def sanitize_request(norm) -> tuple[bytes | None, list[str]]:
    """New request body with sanitized files (None when nothing changed),
    and what was removed. Only plain multipart file parts and bodies that
    are one file are rewritten; encoded parts and upload chunks are not."""
    if not _enabled() or norm.body_kind == "upload_chunk":
        return None, []
    removed: list[str] = []
    if norm.body_kind == "multipart" and norm._file_parts:
        changed = False
        for i, info in norm._file_parts.items():
            if not info.get("identity") or i >= len(norm._multipart):
                continue
            clean, what = sanitize(info.get("name", ""), info["data"], info.get("true_type"))
            if not what or b"\r\n--" + norm._multipart_boundary in clean:
                continue
            head, _body, sid = norm._multipart[i]
            norm._multipart[i] = (head, clean, sid)
            info["data"] = clean
            removed += [_label(info, w) for w in what]
            changed = True
        return (norm.multipart_body() if changed else None), removed
    if norm.body_kind == "document" and norm._raw_file:
        info = norm._raw_file
        clean, what = sanitize(info.get("name", ""), info["data"], info.get("true_type"))
        if what:
            info["data"] = clean
            return clean, [_label(info, w) for w in what]
    return None, []


def apply_to_request(request, norm) -> list[str]:
    """Rewrite `request` (a mitmproxy Request) with sanitized files. Call it
    after the decision allows the request and before masking, which then
    rebuilds from the sanitized parts."""
    try:
        body, removed = sanitize_request(norm)
    except Exception as exc:
        log.warning("CDR failed, request forwarded unchanged: %s", exc)
        return []
    if body is not None:
        request.content = body
    return removed
