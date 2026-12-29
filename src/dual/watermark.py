"""Dynamic watermarking of document transfers.

Adds an organisational tracking reference to supported documents without
changing what the reader sees (or, with visible=True, with a small visible
stamp as well):

  OOXML (docx / xlsx / pptx)  a custom document property in docProps/custom.xml
  PDF                         an Info dictionary entry; visible: a FreeText
                              annotation in the page margin
  plain text                  a zero-width encoded reference after the last
                              line (visible: a footer line)

The reference is an opaque token (e.g. WM-3f9c0a1b2d4e5f60). It contains no
personal data; the mapping from reference to transaction, identity and
policy decision lives only in the platform's encrypted audit store.

Anything that cannot be watermarked safely (encrypted or signed PDFs,
macro-enabled or malformed archives, unknown types) is returned unchanged:
watermarking must never corrupt a document or block a transfer.
"""

from __future__ import annotations

import io
import logging
import re
import zipfile
from xml.sax.saxutils import escape  # nosec B406 - escapes output; nothing is parsed

log = logging.getLogger("dual_dlp")

PROPERTY = "BMDLP-Reference"
CLASS_PROPERTY = "BMDLP-Classification"
ZW = ("\u200b", "\u200c")  # 0 / 1
ZW_MARK = "\u2060"
OOXML = {"docx", "xlsx", "pptx"}
_CUSTOM_CT = "application/vnd.openxmlformats-officedocument.custom-properties+xml"
_CUSTOM_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties"
_FMTID = "{D5CDD505-2E9C-101B-9397-08002B2CF9AE}"
_REF = re.compile(r"WM-[0-9a-f]{16}")


def kind_of(name: str, data: bytes) -> str:
    ext = (name or "").rsplit(".", 1)[-1].lower() if "." in (name or "") else ""
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:4] == b"PK\x03\x04" and ext in OOXML:
        return ext
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = set(z.namelist())
            if "word/document.xml" in names:
                return "docx"
            if "xl/workbook.xml" in names:
                return "xlsx"
            if "ppt/presentation.xml" in names:
                return "pptx"
        except zipfile.BadZipFile:
            return ""
        return ""
    if ext in ("txt", "md", "log"):
        return "txt"
    return ""


def apply(data: bytes, name: str, ref: str, classification: str = "", visible: bool = False) -> bytes | None:
    """Watermarked bytes, or None when the document is unsupported or the
    watermark could not be added safely."""
    if not data or not _REF.fullmatch(ref):
        return None
    kind = kind_of(name, data)
    try:
        if kind in OOXML:
            return _ooxml(data, ref, classification)
        if kind == "pdf":
            return _pdf(data, ref, classification, visible)
        if kind == "txt":
            return _text(data, ref, visible)
    except Exception as exc:  # never corrupt or block a transfer
        log.info("watermark skipped: %s", type(exc).__name__)
    return None


def extract(data: bytes, name: str = "") -> str | None:
    """The reference in a watermarked document, if any."""
    kind = kind_of(name, data)
    try:
        if kind in OOXML:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if "docProps/custom.xml" in z.namelist():
                    m = _REF.search(z.read("docProps/custom.xml").decode("utf-8", "replace"))
                    return m.group(0) if m else None
        elif kind == "pdf":
            from pypdf import PdfReader
            meta = PdfReader(io.BytesIO(data)).metadata or {}
            v = str(meta.get("/" + PROPERTY.replace("-", ""), "") or "")
            return v if _REF.fullmatch(v) else None
        else:
            text = data.decode("utf-8", "replace")
            i = text.rfind(ZW_MARK)
            if i >= 0:
                bits = "".join("0" if c == ZW[0] else "1" for c in text[i + 1:] if c in ZW)
                if len(bits) >= 8 and len(bits) % 8 == 0:
                    ref = bytes(int(bits[j:j + 8], 2) for j in range(0, len(bits), 8)).decode("ascii", "replace")
                    return ref if _REF.fullmatch(ref) else None
            m = _REF.search(text[-400:])
            return m.group(0) if m else None
    except Exception:
        return None
    return None


def _ooxml(data: bytes, ref: str, classification: str) -> bytes | None:
    src = zipfile.ZipFile(io.BytesIO(data))
    names = src.namelist()
    if "[Content_Types].xml" not in names or any(n.lower().endswith("vbaproject.bin") for n in names):
        return None  # not OOXML, or macro-enabled: leave it alone
    if any(i.flag_bits & 0x1 for i in src.infolist()):
        return None  # encrypted entries
    props = [(PROPERTY, ref)] + ([(CLASS_PROPERTY, classification)] if classification else [])
    existing = src.read("docProps/custom.xml").decode("utf-8") if "docProps/custom.xml" in names else ""
    custom = _custom_xml(existing, props)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for info in src.infolist():
            body = src.read(info.filename)
            if info.filename == "docProps/custom.xml":
                continue
            if info.filename == "[Content_Types].xml" and _CUSTOM_CT.encode() not in body:
                body = body.replace(b"</Types>", (
                    b'<Override PartName="/docProps/custom.xml" ContentType="' + _CUSTOM_CT.encode() + b'"/></Types>'))
            if info.filename == "_rels/.rels" and b"custom-properties" not in body:
                body = body.replace(b"</Relationships>", (
                    b'<Relationship Id="rIdBMDLP1" Type="' + _CUSTOM_REL.encode()
                    + b'" Target="docProps/custom.xml"/></Relationships>'))
            dst.writestr(info, body)
        dst.writestr("docProps/custom.xml", custom)
    return out.getvalue()


def _custom_xml(existing: str, props: list[tuple[str, str]]) -> str:
    keep = []
    pid = 2
    if existing:
        for m in re.finditer(r"<property\b[^>]*>.*?</property>", existing, re.S):
            block = m.group(0)
            if f'name="{PROPERTY}"' in block or f'name="{CLASS_PROPERTY}"' in block:
                continue
            keep.append(block)
            ids = re.search(r'pid="(\d+)"', block)
            pid = max(pid, int(ids.group(1)) + 1 if ids else pid)
    for name, value in props:
        keep.append(f'<property fmtid="{_FMTID}" pid="{pid}" name="{escape(name)}">'
                    f"<vt:lpwstr>{escape(value)}</vt:lpwstr></property>")
        pid += 1
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
            'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
            + "".join(keep) + "</Properties>")


def _pdf(data: bytes, ref: str, classification: str, visible: bool) -> bytes | None:
    from pypdf import PdfReader, PdfWriter
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        return None
    root = reader.trailer["/Root"]
    if "/Perms" in root or ("/AcroForm" in root and "/SigFlags" in root["/AcroForm"]):
        return None  # signed: any change would invalidate the signature
    writer = PdfWriter(clone_from=reader)
    meta = {"/" + PROPERTY.replace("-", ""): ref}
    if classification:
        meta["/" + CLASS_PROPERTY.replace("-", "")] = classification
    writer.add_metadata(meta)
    if visible and writer.pages:
        from pypdf.annotations import FreeText
        from pypdf.generic import NameObject, NumberObject
        for i, page in enumerate(writer.pages[:50]):
            box = page.mediabox
            x0, y0 = float(box.left) + 18, float(box.bottom) + 6
            note = FreeText(text=f"{classification or 'Internal'} - {ref}", rect=(x0, y0, x0 + 260, y0 + 14),
                            font="Helvetica", font_size="7pt", font_color="808080", border_color=None,
                            background_color=None)
            note[NameObject("/F")] = NumberObject(4)  # print flag
            writer.add_annotation(page_number=i, annotation=note)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _text(data: bytes, ref: str, visible: bool) -> bytes | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    nl = "\r\n" if "\r\n" in text else "\n"
    bits = "".join(f"{b:08b}" for b in ref.encode("ascii"))
    tail = ZW_MARK + "".join(ZW[int(b)] for b in bits)
    if visible:
        tail = f"{nl}[{ref}]" + tail
    return (text + tail).encode("utf-8")


def apply_to_request(request, norm, ref: str, classification: str = "", visible: bool = False) -> list[str]:
    """Watermark the files of an allowed upload (mitmproxy Request), like
    CDR: plain multipart file parts and bodies that are one file. Returns
    the names watermarked."""
    marked: list[str] = []
    if norm.body_kind == "multipart" and norm._file_parts:
        changed = False
        for i, info in norm._file_parts.items():
            if not info.get("identity") or i >= len(norm._multipart):
                continue
            new = apply(info["data"], info.get("name", ""), ref, classification, visible)
            if new is None or b"\r\n--" + norm._multipart_boundary in new:
                continue
            head, _body, sid = norm._multipart[i]
            norm._multipart[i] = (head, new, sid)
            info["data"] = new
            marked.append(info.get("name") or f"part {i}")
            changed = True
        if changed:
            request.content = norm.multipart_body()
    elif norm.body_kind == "document" and norm._raw_file:
        info = norm._raw_file
        new = apply(info["data"], info.get("name", ""), ref, classification, visible)
        if new is not None:
            info["data"] = new
            request.content = new
            marked.append(info.get("name") or "document")
    return marked
