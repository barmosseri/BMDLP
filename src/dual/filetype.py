"""True file type identification from magic bytes.

A file's name and declared MIME type are chosen by the sender; the bytes are
what the recipient opens. `sniff` reads the bytes, `check` compares them with
the name and declared type so a renamed file (an .xlsx sent as report.txt)
is reported and then inspected as what it really is.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from dataclasses import dataclass

TEXT_TYPES = frozenset({"text", "json", "xml", "html", "csv", "rtf"})
IMAGE_TYPES = frozenset({"png", "jpeg", "gif", "bmp", "tiff", "webp"})
OOXML_TYPES = frozenset({"docx", "xlsx", "pptx"})
OLE_TYPES = frozenset({"doc", "xls", "ppt", "ole", "ooxml_encrypted"})
ARCHIVE_TYPES = frozenset({"zip", "7z", "rar", "gzip", "bzip2", "xz", "tar"})
EXECUTABLE_TYPES = frozenset({"exe", "elf"})

IMAGE_MIME = {
    "png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif",
    "bmp": "image/bmp", "tiff": "image/tiff", "webp": "image/webp",
}

_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

# Extension -> types its bytes may legitimately be.
_EXTENSIONS: dict[str, frozenset[str]] = {
    ".pdf": frozenset({"pdf"}),
    ".zip": frozenset({"zip", "docx", "xlsx", "pptx", "odf", "jar"}),
    ".docx": frozenset({"docx", "ooxml_encrypted"}),
    ".docm": frozenset({"docx", "ooxml_encrypted"}),
    ".xlsx": frozenset({"xlsx", "ooxml_encrypted"}),
    ".xlsm": frozenset({"xlsx", "ooxml_encrypted"}),
    ".pptx": frozenset({"pptx", "ooxml_encrypted"}),
    ".doc": frozenset({"doc", "ole", "rtf"}),
    ".xls": frozenset({"xls", "ole"}),
    ".ppt": frozenset({"ppt", "ole"}),
    ".msg": frozenset({"ole"}),
    ".odt": frozenset({"odf"}), ".ods": frozenset({"odf"}), ".odp": frozenset({"odf"}),
    ".jar": frozenset({"jar", "zip"}),
    ".7z": frozenset({"7z"}),
    ".rar": frozenset({"rar"}),
    ".gz": frozenset({"gzip"}), ".tgz": frozenset({"gzip"}),
    ".bz2": frozenset({"bzip2"}),
    ".xz": frozenset({"xz"}),
    ".tar": frozenset({"tar"}),
    ".png": frozenset({"png"}),
    ".jpg": frozenset({"jpeg"}), ".jpeg": frozenset({"jpeg"}), ".jfif": frozenset({"jpeg"}),
    ".gif": frozenset({"gif"}),
    ".bmp": frozenset({"bmp"}),
    ".tif": frozenset({"tiff"}), ".tiff": frozenset({"tiff"}),
    ".webp": frozenset({"webp"}),
    ".exe": frozenset({"exe"}), ".dll": frozenset({"exe"}), ".sys": frozenset({"exe"}),
    ".mp4": frozenset({"mp4"}), ".m4a": frozenset({"mp4"}), ".mov": frozenset({"mp4"}),
    ".sqlite": frozenset({"sqlite"}), ".db": frozenset({"sqlite"}),
    ".rtf": frozenset({"rtf"}),
}
for _ext in (".txt", ".text", ".log", ".md", ".json", ".xml", ".html", ".htm", ".csv", ".tsv",
             ".yaml", ".yml", ".ini", ".cfg", ".conf", ".py", ".js", ".ts", ".java", ".c", ".h",
             ".cpp", ".cs", ".go", ".rb", ".php", ".sh", ".ps1", ".sql", ".svg", ".eml"):
    _EXTENSIONS[_ext] = TEXT_TYPES

# Declared MIME -> types. Generic types (octet-stream, empty) say nothing.
_MIMES: dict[str, frozenset[str]] = {
    "application/pdf": frozenset({"pdf"}),
    "application/zip": frozenset({"zip", "docx", "xlsx", "pptx", "odf", "jar"}),
    "application/x-zip-compressed": frozenset({"zip", "docx", "xlsx", "pptx", "odf", "jar"}),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
        frozenset({"docx", "ooxml_encrypted"}),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
        frozenset({"xlsx", "ooxml_encrypted"}),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation":
        frozenset({"pptx", "ooxml_encrypted"}),
    "application/msword": frozenset({"doc", "ole", "rtf"}),
    "application/vnd.ms-excel": frozenset({"xls", "ole", "csv", "text"}),
    "application/vnd.ms-powerpoint": frozenset({"ppt", "ole"}),
    "application/x-7z-compressed": frozenset({"7z"}),
    "application/vnd.rar": frozenset({"rar"}),
    "application/x-rar-compressed": frozenset({"rar"}),
    "application/gzip": frozenset({"gzip"}),
    "application/x-gzip": frozenset({"gzip"}),
    "application/x-bzip2": frozenset({"bzip2"}),
    "application/x-xz": frozenset({"xz"}),
    "application/x-tar": frozenset({"tar"}),
    "application/rtf": frozenset({"rtf"}),
    "application/json": TEXT_TYPES,
    "application/xml": TEXT_TYPES,
    "application/x-msdownload": frozenset({"exe"}),
    "video/mp4": frozenset({"mp4"}),
    "application/vnd.sqlite3": frozenset({"sqlite"}),
}
_MIMES.update({mime: frozenset({t}) for t, mime in IMAGE_MIME.items()})
_MIMES["image/jpg"] = frozenset({"jpeg"})
_GENERIC_MIMES = frozenset({"", "application/octet-stream", "binary/octet-stream", "application/unknown"})


@dataclass
class TypeCheck:
    true_type: str
    declared: str  # what the name / MIME claim ("" when they claim nothing)
    mismatch: bool


def sniff(data: bytes) -> str:
    """The format `data` really is, from its leading bytes and structure.
    "binary" when no known signature matches and it is not text."""
    if not data:
        return "empty"
    head = data[:16]
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _zip_kind(data)
    if head.startswith(_OLE_MAGIC):
        return _ole_kind(data)
    if head.startswith(b"MZ") and _is_pe(data):
        return "exe"
    for magic, kind in _MAGIC:
        if head.startswith(magic):
            return kind
    if head[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if head[:2] == b"BM" and len(data) > 26 and data[6:10] == b"\x00\x00\x00\x00":
        return "bmp"
    if data[4:8] == b"ftyp":
        return "mp4"
    if data[257:262] == b"ustar":
        return "tar"
    return _text_kind(data)


_MAGIC = (
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"II*\x00", "tiff"),
    (b"MM\x00*", "tiff"),
    (b"\x7fELF", "elf"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"{\\rtf", "rtf"),
)


def _is_pe(data: bytes) -> bool:
    if len(data) < 64:
        return False
    offset = int.from_bytes(data[60:64], "little")
    return data[offset:offset + 4] == b"PE\x00\x00" or b"This program cannot be run" in data[:1024]


def _zip_names(data: bytes) -> list[str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return zf.namelist()
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError):
        pass
    # A truncated or damaged zip: read the local file headers directly.
    names, pos = [], 0
    while len(names) < 200:
        pos = data.find(b"PK\x03\x04", pos)
        if pos < 0 or pos + 30 > len(data):
            break
        n = int.from_bytes(data[pos + 26:pos + 28], "little")
        names.append(data[pos + 30:pos + 30 + n].decode("utf-8", "replace"))
        pos += 30 + n
    return names


def _zip_kind(data: bytes) -> str:
    names = _zip_names(data)
    if "[Content_Types].xml" in names:
        for prefix, kind in (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx")):
            if any(n.startswith(prefix) for n in names):
                return kind
    if "mimetype" in names and b"application/vnd.oasis.opendocument" in data[:200]:
        return "odf"
    if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
        return "jar"
    return "zip"


def _ole_kind(data: bytes) -> str:
    def has(name: str) -> bool:
        return name.encode("utf-16-le") in data

    if has("EncryptedPackage"):
        return "ooxml_encrypted"
    if has("WordDocument"):
        return "doc"
    if has("Workbook") or has("Book"):
        return "xls"
    if has("PowerPoint Document"):
        return "ppt"
    return "ole"


def _text_kind(data: bytes) -> str:
    sample = data[:65536]
    if sample.startswith(b"\xef\xbb\xbf"):
        sample = sample[3:]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as e:
        # A cut in the middle of a multi-byte character at the end of the sample.
        if e.start < len(sample) - 4:
            return "binary"
        text = sample[:e.start].decode("utf-8")
    if not text:
        return "binary"
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t\f")
    if printable < 0.9 * len(text):
        return "binary"
    stripped = text.lstrip()
    low = stripped[:200].lower()
    if stripped[:1] in "{[":
        try:
            json.loads(data.decode("utf-8-sig"))
            return "json"
        except ValueError:
            pass
    if low.startswith(("<!doctype html", "<html")):
        return "html"
    if low.startswith("<?xml") or (low.startswith("<") and low.rstrip().endswith(">")):
        return "xml"
    lines = [ln for ln in text.splitlines()[:20] if ln.strip()]
    if len(lines) >= 2:
        for sep in (",", ";", "\t"):
            counts = {ln.count(sep) for ln in lines}
            if len(counts) == 1 and counts.pop() >= 1:
                return "csv"
    return "text"


def mime_for(kind: str) -> str:
    return IMAGE_MIME.get(kind, "application/octet-stream")


def _base_mime(mime: str) -> str:
    return (mime or "").split(";", 1)[0].strip().lower()


def check(name: str, declared_mime: str, data: bytes) -> TypeCheck:
    """Compare the true type of `data` with its file name and declared MIME
    type. `mismatch` is True when either names a specific type the bytes
    are not."""
    true_type = sniff(data)
    ext = os.path.splitext((name or "").strip().lower())[1]
    mime = _base_mime(declared_mime)
    claims = []
    if ext in _EXTENSIONS:
        claims.append((ext, _EXTENSIONS[ext]))
    if mime not in _GENERIC_MIMES:
        if mime in _MIMES:
            claims.append((mime, _MIMES[mime]))
        elif mime.startswith("text/"):
            claims.append((mime, TEXT_TYPES))
        elif mime.startswith("image/"):
            claims.append((mime, IMAGE_TYPES))
    mismatch = False
    if true_type not in ("empty",):
        mismatch = any(true_type not in allowed for _, allowed in claims)
    return TypeCheck(true_type, ext or mime, mismatch)
