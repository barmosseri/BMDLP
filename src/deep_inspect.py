"""Recover text hidden from a plain scan of the request.

Redaction rewrites what it can see. These helpers produce what an upstream
could still read after that -- decoded escapes, base64 payloads, multipart
parts in their own encoding, compressed or archived documents -- so the
proxy can verify nothing sensitive is left and block the request otherwise.
"""

import base64
import binascii
import bz2
import codecs
import functools
import html
import io
import lzma
import quopri
import re
import struct
import tarfile
import unicodedata
import urllib.parse
import zipfile
import zlib
from dataclasses import dataclass, field

# Ceiling on bytes produced by decompression across one request. Large
# enough for real documents; a zip or gzip bomb hits it and is refused.
MAX_EXPANDED_BYTES = 50 * 1024 * 1024
MAX_DEPTH = 4
MAX_ARCHIVE_MEMBERS = 1000
MAX_BASE64_TOKENS = 2000
# ExtractionError codes `extract` skips instead of raising, because the
# policy lets such content through (set by src.dual.normalize.configure).
TOLERATED_CODES: set[str] = set()

# Runs of base64 / base64url long enough to carry a word once decoded.
_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_DATA_URL_PREFIX = re.compile(r"data:[^,;]*(?:;[^,;]*)*;base64,", re.IGNORECASE)
_PDF_STREAM = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)


class ExtractionError(Exception):
    """Content that cannot be inspected and therefore must not be relayed."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class Budget:
    def __init__(self, limit: int = MAX_EXPANDED_BYTES):
        self.remaining = limit

    def take(self, n: int) -> None:
        self.remaining -= n
        if self.remaining < 0:
            raise ExtractionError(
                413,
                "expanded_too_large",
                "Embedded content expands beyond the inspection limit",
            )


@functools.lru_cache(maxsize=4)
def deobfuscate(text: str) -> str:
    """Undo encodings that hide a term from keyword matching but not from a
    reader: percent-encoding (twice, for double-encoded paths), HTML
    entities, compatibility forms (full-width letters, ligatures) and
    invisible format characters (zero-width space, soft hyphen).

    Pure, and called several times on the same body by the residual checks,
    so recent results are memoised."""
    out = text
    for _ in range(2):
        decoded = urllib.parse.unquote_plus(out) if "%" in out or "+" in out else out
        if decoded == out:
            break
        out = decoded
    if "&" in out:
        out = html.unescape(out)
    if out.isascii():
        # NFKC and the Cf / confusable passes cannot change ASCII text.
        return out
    out = unicodedata.normalize("NFKC", out)
    out = strip_format_chars(out)
    return fold_confusables(out)


def strip_format_chars(text: str) -> str:
    """`text` without invisible format (Cf) characters."""
    if text.isascii():
        return text
    return "".join(c for c in text if c.isascii() or unicodedata.category(c) != "Cf")


def printable_ratio(text: str, extra: str = "\r\n\t") -> float:
    """Share of characters in `text` that are printable or in `extra`."""
    if not text:
        return 0.0
    if text.isprintable():
        return 1.0
    stripped = text.translate({ord(c): None for c in extra})
    if stripped.isprintable():
        return 1.0
    return sum(1 for c in text if c.isprintable() or c in extra) / len(text)


# Cyrillic and Greek letters drawn like Latin ones ("ѕесrеt" in Cyrillic
# reads as "secret"). NFKC leaves them alone: they are different letters.
_CONFUSABLES = {
    "а": "a", "в": "b", "с": "c", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "м": "m", "н": "h",
    "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "т": "t", "у": "y", "ԝ": "w", "х": "x", "ӏ": "l", "ь": "b",
    "А": "A", "В": "B", "С": "C", "Е": "E", "Н": "H", "І": "I", "Ј": "J", "К": "K", "М": "M", "О": "O",
    "Р": "P", "Ѕ": "S", "Т": "T", "У": "Y", "Х": "X", "Ԝ": "W",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
    "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)
_CONFUSABLE_CHARS = "".join(_CONFUSABLES)
# A word made only of Latin letters, digits and look-alikes, with at least one
# look-alike. Ordinary Russian or Greek words almost always contain a letter
# with no Latin twin and are left as they are.
_CONFUSABLE_WORD = re.compile(
    f"(?<![^\\W_])[A-Za-z0-9{_CONFUSABLE_CHARS}]*+(?<=[{_CONFUSABLE_CHARS}A-Za-z0-9])(?![^\\W_])"
)


_CONFUSABLE_ANY = re.compile(f"[{_CONFUSABLE_CHARS}]")


def fold_confusables(text: str) -> str:
    if text.isascii() or not _CONFUSABLE_ANY.search(text):
        return text

    def fold(m):
        word = m.group(0)
        return word.translate(_CONFUSABLE_TABLE) if _CONFUSABLE_ANY.search(word) else word

    return _CONFUSABLE_WORD.sub(fold, text)


# "s e c r e t" (any single characters split by single spaces) and
# "s.e.c.r.e.t" / "s-e-c-r-e-t" (letters split by punctuation). Possessive
# (`{3,}+`), so a long run of single letters that ends in a longer word fails
# in linear time.
_SPACED = re.compile(r"(?<!\S)(?:\S[ \t]){3,}+\S(?!\S)")
_DOTTED = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z0-9][._*|/\\-]){3,}+[A-Za-z0-9](?![A-Za-z0-9])")
_DOTTED_SEP = re.compile(r"[._*|/\\-]")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){6,}")
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)
MAX_VARIANT_CHARS = 2_000_000
# Derived-segment methods (see dual.normalize.add_disguised) in which only a
# custom term counts: reversed or ROT13 text yields chance pattern matches.
KEYWORD_ONLY_METHODS = frozenset({"reversed", "rot13"})


def evasion_variants(text: str) -> list[str]:
    """Other readings of `text` a person could trivially undo: letters
    spaced out, hex-encoded UTF-8, reversed, ROT13. For keyword matching
    only (custom terms are specific enough not to appear by chance)."""
    if not text or len(text) > MAX_VARIANT_CHARS:
        return []
    out = []
    spaced = _SPACED.sub(lambda m: re.sub(r"[ \t]", "", m.group(0)), text)
    spaced = _DOTTED.sub(lambda m: _DOTTED_SEP.sub("", m.group(0)), spaced)
    if spaced != text:
        out.append(spaced)
    decoded = []
    for m in _HEX_RUN.finditer(text):
        try:
            s = bytes.fromhex(m.group(0)).decode("utf-8")
        except ValueError:
            continue
        if s.isprintable():
            decoded.append(s)
        if len(decoded) >= MAX_BASE64_TOKENS:
            break
    if decoded:
        out.append("\n".join(decoded))
    out.append(text[::-1])
    out.append(text.translate(_ROT13))
    return out


def as_text(data: bytes) -> str | None:
    """`data` as text when it is UTF-8 that reads like text, else None."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    return text if printable_ratio(text) >= 0.85 else None


def base64_payloads(text: str) -> list[bytes]:
    """Decode every base64 / base64url run (and data: URL) in `text`."""
    text = _DATA_URL_PREFIX.sub(" ", text)
    payloads = []
    for i, match in enumerate(_BASE64_TOKEN.finditer(text)):
        if i >= MAX_BASE64_TOKENS:
            raise ExtractionError(
                413, "too_many_encoded_payloads", "Too many encoded payloads to inspect"
            )
        token = match.group(0).rstrip("=")
        padded = token + "=" * (-len(token) % 4)
        try:
            if "-" in token or "_" in token:
                payloads.append(base64.urlsafe_b64decode(padded))
            else:
                payloads.append(base64.b64decode(padded, validate=True))
        except (binascii.Error, ValueError):
            continue
    return payloads


_BASE64_VALUE = re.compile(r"[A-Za-z0-9+/_-]{4,}={0,2}")


def base64_payloads_exact(value: str) -> list[bytes]:
    """Decode `value` if the whole of it is base64 / base64url. For short,
    discrete values (a query parameter, a path segment) where the 20-character
    floor of base64_payloads would miss a short encoded word."""
    value = value.strip()
    if not _BASE64_VALUE.fullmatch(value):
        return []
    token = value.rstrip("=")
    padded = token + "=" * (-len(token) % 4)
    try:
        if "-" in token or "_" in token:
            return [base64.urlsafe_b64decode(padded)]
        return [base64.b64decode(padded, validate=True)]
    except (binascii.Error, ValueError):
        return []


def _inflate(data: bytes, wbits: int, budget: Budget) -> bytes | None:
    try:
        obj = zlib.decompressobj(wbits)
        out = obj.decompress(data, max(budget.remaining, 0) + 1)
    except zlib.error:
        return None
    budget.take(len(out))
    return out


_STREAM_MAGIC = {"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ\x00"}


def decompress_members(kind: str, data: bytes, limit: int) -> tuple[bytes, bool]:
    """Every member of a gzip, bzip2 or xz stream, at most `limit` bytes.

    The standard tools decode concatenated members as one file, so reading
    only the first would leave the rest unseen. Returns the bytes and
    whether the last member ended; raises ValueError on bytes after a
    member that are neither another member nor zero padding.
    """
    out, size, rest = [], 0, data
    while size < limit:
        if kind == "gzip":
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out.append(decoder.decompress(rest, limit - size))
        else:
            decoder = bz2.BZ2Decompressor() if kind == "bzip2" else lzma.LZMADecompressor()
            out.append(decoder.decompress(rest, max_length=limit - size))
        size += len(out[-1])
        if not decoder.eof:
            return b"".join(out), False
        rest = decoder.unused_data
        if not rest.strip(b"\0"):
            break
        magic = _STREAM_MAGIC[kind]
        if not (rest.startswith(magic) or magic.startswith(rest)):
            raise ValueError("data after the compressed stream")
    return b"".join(out), True


def zip_outside(data: bytes, infos: list) -> bytes:
    """The bytes of a zip that no entry's name or data accounts for: what
    lies before, between and after the entries, extra fields, the central
    directory and the archive comment. Extraction skips them, but they
    reach the recipient (`unzip -z` prints the comment)."""
    spans = []
    for info in infos:
        at = info.header_offset
        if data[at:at + 4] != b"PK\x03\x04" or at + 30 > len(data):
            continue
        name_len, extra_len = struct.unpack_from("<HH", data, at + 26)
        start = at + 30 + name_len + extra_len
        spans += [(at, at + 30 + name_len), (start, start + info.compress_size)]
    out, pos = [], 0
    for a, b in sorted(spans):
        if a > pos:
            out.append(data[pos:a])
        pos = max(pos, b)
    out.append(data[pos:])
    return b"\0".join(out)


def _extract_zip(data: bytes, budget: Budget, depth: int):
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        members = archive.infolist()
    except (zipfile.BadZipFile, ValueError, OSError):
        return None
    if len(members) > MAX_ARCHIVE_MEMBERS:
        raise ExtractionError(
            413, "too_many_archive_members", "Archive has too many members to inspect"
        )
    outside = binary_strings(zip_outside(data, members))
    texts = [(outside, False)] if outside.strip() else []
    for info in members:
        if info.flag_bits & 0x1:
            if "encrypted_content" in TOLERATED_CODES:
                continue
            raise ExtractionError(
                415, "encrypted_content", "Encrypted archives cannot be inspected"
            )
        if info.is_dir():
            continue
        budget.take(info.file_size)
        try:
            member = archive.read(info)
        except Exception as exc:
            if "unreadable_archive" in TOLERATED_CODES:
                continue
            raise ExtractionError(
                415, "unreadable_archive", "Archive member cannot be read"
            ) from exc
        texts.extend(extract(member, budget, depth + 1))
    return texts


def _extract_pdf(data: bytes, budget: Budget, depth: int):
    if b"/Encrypt" in data:
        if "encrypted_content" in TOLERATED_CODES:
            return [(data.decode("latin-1"), False)]
        raise ExtractionError(
            415, "encrypted_content", "Encrypted PDFs cannot be inspected"
        )
    texts = [(data.decode("latin-1"), False)]
    for match in _PDF_STREAM.finditer(data):
        inner = _inflate(match.group(1), zlib.MAX_WBITS, budget)
        if inner:
            texts.extend(extract(inner, budget, depth + 1))
    return texts


def extract(data: bytes, budget: Budget, depth: int = 0) -> list[tuple[str, bool]]:
    """Texts readable from `data`, each with whether ML detection applies.

    Containers (gzip, zip and the OOXML/ODF formats built on it, PDF
    streams) are opened; plain text is returned as is; anything else is
    returned as Latin-1 for the keyword stage, which still finds ASCII
    terms sitting in otherwise binary content.
    """
    if depth > MAX_DEPTH:
        raise ExtractionError(
            415, "nested_too_deep", "Embedded content is nested too deeply to inspect"
        )

    if data.startswith(b"\x1f\x8b"):
        try:
            inner, _ = decompress_members("gzip", data, max(budget.remaining, 0) + 1)
        except (zlib.error, ValueError):
            inner = None
        if inner is not None:
            budget.take(len(inner))
            return extract(inner, budget, depth + 1)

    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        texts = _extract_zip(data, budget, depth)
        if texts is not None:
            return texts

    if data.startswith(b"%PDF-"):
        return _extract_pdf(data, budget, depth)

    text = as_text(data)
    if text is not None:
        return [(text, True)]
    return [(data.decode("latin-1"), False)]


def multipart_parts(content: bytes, boundary: bytes) -> list[tuple[dict, bytes]]:
    """(lower-cased headers, body) for each part of a multipart body."""
    parts = []
    for chunk in content.split(b"--" + boundary)[1:]:
        if chunk.startswith(b"--"):
            break
        chunk = chunk[2:] if chunk.startswith(b"\r\n") else chunk
        head, sep, body = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        headers = {}
        for line in head.decode("latin-1").split("\r\n"):
            name, colon, value = line.partition(":")
            if colon:
                headers[name.strip().lower()] = value.strip()
        if body.endswith(b"\r\n"):
            body = body[:-2]
        parts.append((headers, body))
    return parts


def decode_part(headers: dict, body: bytes) -> bytes | str | None:
    """The part as its recipient reads it, or None when that is the raw
    UTF-8 the whole-body scan already covered."""
    cte = headers.get("content-transfer-encoding", "").lower()
    if cte == "base64":
        try:
            body = base64.b64decode(re.sub(rb"\s+", b"", body))
        except (binascii.Error, ValueError) as exc:
            raise ExtractionError(
                400, "invalid_encoding", "Multipart part is not valid base64"
            ) from exc
    elif cte == "quoted-printable":
        body = quopri.decodestring(body)

    charset = None
    for param in headers.get("content-type", "").split(";")[1:]:
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset":
            charset = value.strip().strip('"').lower()
    if charset:
        try:
            charset = codecs.lookup(charset).name
        except LookupError as exc:
            raise ExtractionError(
                415, "unsupported_charset", f"Unsupported charset: {charset}"
            ) from exc
        if charset not in ("utf-8", "ascii"):
            return body.decode(charset, errors="replace")

    if cte in ("base64", "quoted-printable"):
        return body
    try:
        body.decode("utf-8")
    except UnicodeDecodeError:
        return body
    return None


# --------------------------------------------------------- obfuscation

# Markers searched for inside each whitespace-delimited token. A single
# `\S*marker\S*` regex backtracks quadratically over long runs without
# whitespace (minified JavaScript in a web page took minutes and starved the
# proxy), so tokens are split first and each one is searched once.
_TOKEN = re.compile(r"\S+")
_PCT_TOKEN = re.compile(r"%[0-9A-Fa-f]{2}")
_ENTITY_TOKEN = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,9});")
_ESCAPE_TOKEN = re.compile(r"\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})")
_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\x([0-9A-Fa-f]{2})")
_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_STRING_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){0,200})"|\'((?:[^\'\\\n]|\\.){0,200})\'')
# What may sit between two string literals that are joined into one value:
# + (most languages), || (SQL), .. (Lua), & (VB), commas (arrays, join()
# calls), .concat( and plain adjacency ("a" "b" in C and Python).
_JOIN_GAP = re.compile(r"\s*(?:\+|\|\||\.\.|&|,|\)?\s*\.\s*concat\s*\(|)\s*")
_NEW_TOKEN = re.compile(r"[A-Za-z0-9@._+\-]{9,}")
MAX_DECODED_VARIANTS = 24
MAX_FRAGMENT_CHARS = 10
MAX_FRAGMENTS = 64


def _plain_token(word: str) -> str:
    out = unicodedata.normalize("NFKC", word)
    out = "".join(c for c in out if unicodedata.category(c) != "Cf")
    return fold_confusables(out)


def _changed_tokens(marker, text: str, decode) -> str:
    out = []
    for m in _TOKEN.finditer(text):
        token = m.group(0)
        if not marker.search(token):
            continue
        try:
            decoded = decode(token)
        except (ValueError, UnicodeError):
            continue
        if decoded != token:
            out.append(decoded)
        if len(out) >= MAX_BASE64_TOKENS:
            break
    return "\n".join(out)


def _unescape(token: str) -> str:
    return _ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), token)


def _base64_texts(text: str) -> str:
    out = []
    for i, m in enumerate(_B64_CANDIDATE.finditer(_DATA_URL_PREFIX.sub(" ", text))):
        if i >= MAX_BASE64_TOKENS:
            break
        token = m.group(0)
        if token.isdigit():
            continue
        for raw in base64_payloads_exact(token):
            decoded = as_text(raw)
            if decoded and len(decoded.strip()) >= 4:
                out.append(decoded)
    return "\n".join(out)


def _hex_texts(text: str) -> str:
    out = []
    for m in _HEX_RUN.finditer(text):
        try:
            decoded = bytes.fromhex(m.group(0)).decode("utf-8")
        except ValueError:
            continue
        if decoded.isprintable() and decoded.strip():
            out.append(decoded)
        if len(out) >= MAX_BASE64_TOKENS:
            break
    return "\n".join(out)


def _spaced_texts(text: str) -> str:
    out = []
    for m in _SPACED.finditer(text):
        joined = re.sub(r"[ \t]", "", m.group(0))
        if any(c.isdigit() for c in joined) or "@" in joined:
            out.append(joined)
    return "\n".join(out)


def join_fragments(fragments: list[str]) -> list[str]:
    """Values a reader gets by gluing adjacent short fragments together
    ("4111", "1111", ...), only when gluing forms a token (a long number, an
    address, a key) that none of the fragments contains on its own."""
    out, run = [], []
    for frag in list(fragments)[: MAX_FRAGMENTS * 4] + [None]:
        piece = frag.strip() if isinstance(frag, str) else None
        if piece and len(piece) <= MAX_FRAGMENT_CHARS and len(run) < MAX_FRAGMENTS:
            run.append(piece)
            continue
        if len(run) >= 2:
            joined = "".join(run)
            for token in _NEW_TOKEN.findall(joined):
                interesting = any(c.isdigit() for c in token) or "@" in token or len(token) >= 12
                if interesting and not any(token in p for p in run):
                    out.append(joined)
                    break
        run = [piece] if piece and len(piece) <= MAX_FRAGMENT_CHARS else []
    return out


def string_joins(text: str) -> list[str]:
    """Concatenated string literals in code or text ("4111" + "1111" + ...,
    ['sk-', 'abc...'].join(''), 'a' || 'b'), glued back together."""
    groups, current, prev_end = [], [], None
    for m in _STRING_LITERAL.finditer(text):
        value = _unescape(m.group(1) if m.group(1) is not None else m.group(2))
        if current and _JOIN_GAP.fullmatch(text[prev_end:m.start()]):
            current.append(value)
        else:
            if len(current) >= 2:
                groups.append(current)
            current = [value]
        prev_end = m.end()
        if len(groups) >= MAX_BASE64_TOKENS:
            break
    if len(current) >= 2:
        groups.append(current)
    out = []
    for group in groups:
        out.extend(join_fragments(group))
    return out


def _decode_once(text: str):
    """(method, decoded text) for each way `text` hides something."""
    # ASCII text never contains a format (Cf) character.
    if not text.isascii():
        changed = []
        for word in text.split():
            plain = _plain_token(word)
            if plain != word:
                changed.append(plain)
        yield "unicode", "\n".join(changed)
    if "%" in text:
        yield "url", _changed_tokens(_PCT_TOKEN, text, urllib.parse.unquote)
    if "&" in text:
        yield "html", _changed_tokens(_ENTITY_TOKEN, text, html.unescape)
    if "\\" in text:
        yield "escape", _changed_tokens(_ESCAPE_TOKEN, text, _unescape)
    yield "base64", _base64_texts(text)
    yield "hex", _hex_texts(text)
    yield "spaced", _spaced_texts(text)
    if '"' in text or "'" in text:
        yield "concat", "\n".join(string_joins(text))
    if "begin " in text:
        yield "uu", _uu_texts(text)


_UU_BEGIN = re.compile(r"begin [0-7]{3,4} \S")


def _uu_texts(text: str) -> str:
    """Text of uuencoded blocks (`begin 644 name` ... `end`) pasted in a body.
    One pass over the lines, so many unterminated blocks stay linear."""
    out, data = [], None
    for line in text.splitlines():
        if data is None:
            if _UU_BEGIN.match(line):
                data = bytearray()
            continue
        stripped = line.strip()
        if stripped == "end":
            decoded = as_text(bytes(data))
            if decoded:
                out.append(decoded)
                if len(out) >= MAX_BASE64_TOKENS:
                    break
            data = None
            continue
        if not stripped or stripped == "`" or len(data) > MAX_VARIANT_CHARS:
            continue
        try:
            data += binascii.a2b_uu(line)
        except binascii.Error:
            # Some encoders pad lines; the length character says how much is data.
            try:
                data += binascii.a2b_uu(line[: ((ord(line[0]) - 32) & 63) * 4 // 3 + 5])
            except (binascii.Error, IndexError):
                continue
    return "\n".join(out)


def decoded_variants(text: str, depth: int = 3) -> list[tuple[str, str]]:
    """Text recovered from `text` by undoing encodings and splits, nested up
    to `depth` levels (base64 of percent-encoded text and so on). Each item
    is (method chain such as "base64>url", recovered text); only the parts
    that changed are returned, not a copy of the whole input."""
    if not text or len(text) > MAX_VARIANT_CHARS:
        return []
    out: list[tuple[str, str]] = []
    seen = {text}
    frontier = [("", text)]
    for _ in range(max(depth, 0)):
        following = []
        for chain, current in frontier:
            for method, decoded in _decode_once(current):
                if not decoded.strip() or decoded in seen:
                    continue
                seen.add(decoded)
                name = f"{chain}>{method}" if chain else method
                out.append((name, decoded))
                following.append((name, decoded))
                if len(out) >= MAX_DECODED_VARIANTS:
                    return out
        frontier = following
        if not frontier:
            break
    return out


# --------------------------------------------------------------- files

# ExtractionError code -> unscannable kind used by the policy.
UNSCANNABLE_KINDS = {
    "encrypted_content": "encrypted",
    "expanded_too_large": "oversized",
    "too_many_archive_members": "oversized",
    "nested_too_deep": "oversized",
    "file_too_large": "oversized",
    "too_many_images": "oversized",
    "unreadable_archive": "corrupted",
    "corrupted_file": "corrupted",
}


def unscannable_kind(code: str) -> str:
    return UNSCANNABLE_KINDS.get(code, "unsupported")


@dataclass
class Limits:
    max_depth: int = 5
    max_members: int = MAX_ARCHIVE_MEMBERS
    max_expanded: int = MAX_EXPANDED_BYTES
    ocr_enabled: bool = True
    ocr_max_bytes: int = 20 * 1024 * 1024
    ocr_max_pixels: int = 40_000_000
    ocr_timeout: float = 20.0
    max_ocr_images: int = 10
    # Images kept for the AI engine (e.g. a vision model).
    max_images: int = 4
    max_image_bytes: int = 4 * 1024 * 1024
    max_pdf_pages: int = 500


@dataclass
class FileReport:
    texts: list = field(default_factory=list)  # (label, text)
    images: list = field(default_factory=list)  # (label, mime, bytes)
    unscannable: list = field(default_factory=list)  # (kind, label, code)
    mismatches: list = field(default_factory=list)  # (label, declared, true type)
    types: list = field(default_factory=list)  # (label, true type)
    names: dict = field(default_factory=dict)  # label of a text -> name of the file it was read from


_OOXML_TEXT_PART = re.compile(
    r"^(?:word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments\w*|glossary/document)"
    r"|xl/(?:sharedStrings|workbook|worksheets/sheet\d+|comments\d*|threadedComments/[^/]+|persons/[^/]+)"
    r"|ppt/(?:slides/slide\d+|notesSlides/notesSlide\d+|comments/[^/]+|commentAuthors|authors)"
    r"|docProps/(?:core|app|custom))\.xml$"
)
_XML_TAB = re.compile(r"<(?:w|a):tab\s*/>")
_XML_BREAK = re.compile(r"</(?:w:p|a:p|si|row|w:tr|text:p|text:h)>|<(?:w|a):br\s*/>")
_XML_CELL = re.compile(r"</(?:c|w:tc)>")
_XML_TAG = re.compile(r"<[^>]*>")
_ASCII_RUN = re.compile(rb"[\x20-\x7e\t\r\n]{6,}")
# UTF-16LE text: ASCII and Hebrew letters, as legacy Office stores them.
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00|[\xb0-\xff]\x05){6,}")
_CRYPTO_PROVIDER = "Cryptographic Provider".encode("utf-16-le")
MAX_STRINGS_CHARS = 2_000_000


def xml_text(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    text = _XML_TAB.sub("\t", text)
    text = _XML_BREAK.sub("\n", text)
    text = _XML_CELL.sub("\t", text)
    return html.unescape(_XML_TAG.sub("", text))


def binary_strings(data: bytes) -> str:
    """Readable runs in binary data (8-bit ASCII and UTF-16LE), as a
    best-effort text of formats without a parser here (legacy Office).
    Runs come in file order, so the text of a longer prefix of the same
    bytes starts with the text of the shorter one."""
    runs = [(m.start(), m.group(0).decode("ascii")) for m in _ASCII_RUN.finditer(data)]
    runs += [(m.start(), m.group(0).decode("utf-16-le", "replace")) for m in _UTF16_RUN.finditer(data)]
    runs.sort(key=lambda r: r[0])
    out, total = [], 0
    for _, run in runs:
        run = run.strip()
        if run:
            out.append(run)
            total += len(run)
            if total > MAX_STRINGS_CHARS:
                break
    return "\n".join(out)


def _rtf_text(text: str) -> str:
    text = re.sub(r"\\'([0-9a-fA-F]{2})", lambda m: bytes.fromhex(m.group(1)).decode("cp1252"), text)
    text = re.sub(r"\\u(-?\d+)\??", lambda m: chr(int(m.group(1)) % 65536), text)
    text = re.sub(r"\\(?:par|line|tab)\b ?", "\n", text)
    text = re.sub(r"\\[a-zA-Z]+-?\d* ?", "", text)
    return text.replace("{", "").replace("}", "")


class FileInspector:
    """Opens files the way their recipient would and returns what can be
    read: text, OCR of images, nested archive and document members. One
    inspector per request, so the expansion budget and member count cover
    every file in it. Problems with a file (encrypted, too large, damaged,
    unsupported) are reported, not raised, so the rest is still inspected."""

    def __init__(self, limits: Limits | None = None):
        self.limits = limits or Limits()
        self.budget = Budget(self.limits.max_expanded)
        self.members = 0
        self.ocr_runs = 0

    def inspect(self, data: bytes, name: str = "", declared_mime: str = "", label: str = "file") -> FileReport:
        report = FileReport()
        self._inspect(data, name, declared_mime, label, 0, report)
        return report

    # -------------------------------------------------------------- core

    def _inspect(self, data, name, mime, label, depth, report: FileReport) -> None:
        from src.dual import filetype

        checked = filetype.check(name, mime, data)
        kind = checked.true_type
        report.types.append((label, kind))
        if checked.mismatch:
            report.mismatches.append((label, checked.declared, kind))
        try:
            if depth > self.limits.max_depth:
                raise ExtractionError(415, "nested_too_deep", "Embedded content is nested too deeply")
            self._dispatch(kind, data, name, label, depth, report)
        except ExtractionError as e:
            report.unscannable.append((unscannable_kind(e.code), label, e.code))

    def _dispatch(self, kind, data, name, label, depth, report) -> None:
        from src.dual import filetype

        if kind == "empty":
            return
        if kind in filetype.TEXT_TYPES:
            text = data.decode("utf-8-sig", "replace")
            report.texts.append((label, _rtf_text(text) if kind == "rtf" else text))
            if name:
                report.names[label] = name
        elif kind == "pdf":
            self._pdf(data, label, depth, report)
        elif kind in filetype.OOXML_TYPES:
            self._zip(data, label, depth, report, ooxml=True)
        elif kind in ("zip", "jar", "odf"):
            self._zip(data, label, depth, report)
        elif kind in ("gzip", "bzip2", "xz"):
            inner = self._decompress(kind, data)
            self._inspect(inner, re.sub(r"\.(gz|tgz|bz2|xz)$", "", name or ""), "", f"{label}/0", depth + 1, report)
        elif kind == "tar":
            self._tar(data, label, depth, report)
        elif kind == "7z":
            self._7z(data, label, depth, report)
        elif kind == "rar":
            self._rar(data, label, depth, report)
        elif kind in filetype.OLE_TYPES:
            self._ole(kind, data, label, depth, report)
        elif kind in filetype.IMAGE_TYPES:
            self._image(kind, data, label, report)
        elif kind == "sqlite":
            report.texts.append((label, binary_strings(data)))
        else:
            raise ExtractionError(415, "unsupported_content", f"Cannot inspect {kind} content")

    def _count(self, n: int) -> None:
        self.members += n
        if self.members > self.limits.max_members:
            raise ExtractionError(413, "too_many_archive_members", "Archive has too many members to inspect")

    def _names(self, names: list[str], label: str, report: FileReport) -> None:
        # File names inside an archive are content too ("salaries 2026.xlsx").
        if names:
            report.texts.append((f"{label}:names", "\n".join(names)))

    # ---------------------------------------------------------- archives

    def _zip(self, data, label, depth, report, ooxml=False) -> None:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            infos = [i for i in archive.infolist() if not i.is_dir()]
        except (zipfile.BadZipFile, ValueError, OSError, RuntimeError) as exc:
            raise ExtractionError(415, "corrupted_file", "The archive is damaged") from exc
        self._count(len(infos))
        outside = binary_strings(zip_outside(data, archive.infolist()))
        if len(outside) > MAX_STRINGS_CHARS:
            report.unscannable.append(("oversized", f"{label}:outside", "expanded_too_large"))
        if outside.strip():
            report.texts.append((f"{label}:outside", outside))
        if not ooxml:
            self._names([i.filename for i in infos], label, report)
        for n, info in enumerate(infos):
            sub = f"{label}/{n}"
            if info.flag_bits & 0x1:
                report.unscannable.append(("encrypted", sub, "encrypted_content"))
                continue
            if ooxml and info.filename.endswith((".xml", ".rels", ".vml")) and not _OOXML_TEXT_PART.match(info.filename):
                continue
            self.budget.take(info.file_size)
            try:
                with archive.open(info) as fh:
                    member = fh.read(info.file_size + 1)
            except (zipfile.BadZipFile, NotImplementedError, OSError, RuntimeError, zlib.error, EOFError):
                report.unscannable.append(("corrupted", sub, "unreadable_archive"))
                continue
            if len(member) > info.file_size:
                report.unscannable.append(("corrupted", sub, "unreadable_archive"))
                continue
            if ooxml and _OOXML_TEXT_PART.match(info.filename):
                if info.filename.startswith("docProps/"):
                    member = re.sub(rb"</[^>]+>", b"\n", member)
                report.texts.append((f"{label}:{info.filename}", xml_text(member)))
            else:
                self._inspect(member, info.filename, "", sub, depth + 1, report)

    def _decompress(self, kind: str, data: bytes) -> bytes:
        limit = max(self.budget.remaining, 0) + 1
        try:
            out, _ = decompress_members(kind, data, limit)
        except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as exc:
            raise ExtractionError(415, "corrupted_file", "The compressed file is damaged") from exc
        self.budget.take(len(out))
        return out

    def _tar(self, data, label, depth, report) -> None:
        try:
            archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
            infos = [i for i in archive.getmembers() if i.isfile()]
        except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
            raise ExtractionError(415, "corrupted_file", "The archive is damaged") from exc
        self._count(len(infos))
        self._names([i.name for i in infos], label, report)
        for n, info in enumerate(infos):
            self.budget.take(info.size)
            try:
                member = archive.extractfile(info).read()
            except (tarfile.TarError, OSError, AttributeError):
                report.unscannable.append(("corrupted", f"{label}/{n}", "unreadable_archive"))
                continue
            self._inspect(member, info.name, "", f"{label}/{n}", depth + 1, report)

    def _7z(self, data, label, depth, report) -> None:
        import py7zr
        from py7zr import exceptions as e7
        from py7zr.io import BytesIOFactory

        try:
            with py7zr.SevenZipFile(io.BytesIO(data), mode="r") as archive:
                if archive.needs_password():
                    raise ExtractionError(415, "encrypted_content", "The archive is password-protected")
                infos = [i for i in archive.list() if not i.is_directory]
                self._count(len(infos))
                self._names([i.filename for i in infos], label, report)
                sizes = [int(i.uncompressed or 0) for i in infos]
                self.budget.take(sum(sizes))
                factory = BytesIOFactory(max(sizes, default=0) + 1)
                archive.extractall(factory=factory)  # nosec B202 - py7zr into memory, size-budgeted above
        except ExtractionError:
            raise
        except e7.PasswordRequired as exc:
            raise ExtractionError(415, "encrypted_content", "The archive is password-protected") from exc
        except Exception as exc:
            raise ExtractionError(415, "corrupted_file", "The archive is damaged") from exc
        for n, info in enumerate(infos):
            product = factory.products.get(info.filename)
            if product is None:
                report.unscannable.append(("corrupted", f"{label}/{n}", "unreadable_archive"))
                continue
            product.seek(0)
            self._inspect(product.read(), info.filename, "", f"{label}/{n}", depth + 1, report)

    def _rar(self, data, label, depth, report) -> None:
        import rarfile

        try:
            archive = rarfile.RarFile(io.BytesIO(data))
            if archive.needs_password():
                raise ExtractionError(415, "encrypted_content", "The archive is password-protected")
            infos = [i for i in archive.infolist() if not i.is_dir()]
        except ExtractionError:
            raise
        except rarfile.PasswordRequired as exc:
            raise ExtractionError(415, "encrypted_content", "The archive is password-protected") from exc
        except Exception as exc:
            raise ExtractionError(415, "corrupted_file", "The archive is damaged") from exc
        self._count(len(infos))
        self._names([i.filename for i in infos], label, report)
        for n, info in enumerate(infos):
            sub = f"{label}/{n}"
            if info.needs_password():
                report.unscannable.append(("encrypted", sub, "encrypted_content"))
                continue
            self.budget.take(info.file_size)
            try:
                member = archive.read(info)
            except (rarfile.RarCannotExec, rarfile.RarExecError) as exc:
                # Unpacking RAR needs an external unrar / 7-Zip / bsdtar tool.
                raise ExtractionError(415, "rar_tool_missing", "No RAR unpacking tool is installed") from exc
            except rarfile.PasswordRequired:
                report.unscannable.append(("encrypted", sub, "encrypted_content"))
                continue
            except Exception:
                report.unscannable.append(("corrupted", sub, "unreadable_archive"))
                continue
            self._inspect(member, info.filename, "", sub, depth + 1, report)

    # --------------------------------------------------------- documents

    def _pdf(self, data, label, depth, report) -> None:
        try:
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(data))
            encrypted = reader.is_encrypted
        except Exception:
            reader, encrypted = None, b"/Encrypt" in data
        if encrypted:
            raise ExtractionError(415, "encrypted_content", "The PDF is password-protected")
        if reader is None:
            self._pdf_fallback(data, label, depth, report)
            return
        try:
            self._pdf_pages(reader, label, depth, report)
            meta = reader.metadata or {}
            values = [str(v) for v in meta.values() if v]
            if values:
                report.texts.append((f"{label}:metadata", "\n".join(values)))
            for n, (name, contents) in enumerate(reader.attachments.items()):
                for k, content in enumerate(contents):
                    self.budget.take(len(content))
                    self._inspect(content, name, "", f"{label}:attachment[{n}]/{k}", depth + 1, report)
        except ExtractionError:
            raise
        except Exception:
            self._pdf_fallback(data, label, depth, report)

    def _pdf_pages(self, reader, label, depth, report) -> None:
        pages = reader.pages
        if len(pages) > self.limits.max_pdf_pages:
            raise ExtractionError(413, "file_too_large", "The PDF has too many pages to inspect")
        for p, page in enumerate(pages):
            text = page.extract_text() or ""
            self.budget.take(len(text))
            if text.strip():
                report.texts.append((f"{label}:page[{p}]", text))
            elif self.limits.ocr_enabled:
                # A scanned page: read its pictures.
                for k, image in enumerate(page.images[:3]):
                    if _image_kind(image.data):
                        self._inspect(image.data, "", "", f"{label}:page[{p}]/{k}", depth + 1, report)

    def _pdf_fallback(self, data, label, depth, report) -> None:
        """A PDF the parser rejects: inflate its streams directly."""
        texts = _extract_pdf(data, self.budget, depth) if b"/Encrypt" not in data else []
        readable = [t for t, ml in texts if ml]
        if not readable:
            raise ExtractionError(415, "corrupted_file", "The PDF is damaged")
        for k, text in enumerate(readable):
            report.texts.append((f"{label}:stream[{k}]", text))

    def _ole(self, kind, data, label, depth, report) -> None:
        if kind == "ooxml_encrypted" or _CRYPTO_PROVIDER in data or "EncryptedSummary".encode("utf-16-le") in data:
            raise ExtractionError(415, "encrypted_content", "The document is password-protected")
        try:
            import olefile
        except ImportError:
            olefile = None
        if olefile is not None:
            try:
                ole = olefile.OleFileIO(data)
                streams = ole.listdir()
                if _ole_encrypted(ole, streams):
                    raise ExtractionError(415, "encrypted_content", "The document is password-protected")
                for n, path in enumerate(streams[:200]):
                    stream = ole.openstream(path).read()
                    self.budget.take(len(stream))
                    if stream[:4] in (b"PK\x03\x04", b"\xd0\xcf\x11\xe0") or stream[:5] == b"%PDF-":
                        self._inspect(stream, "", "", f"{label}/{n}", depth + 1, report)
            except ExtractionError:
                raise
            except Exception as exc:
                raise ExtractionError(415, "corrupted_file", "The document is damaged") from exc
        else:
            # An object embedded in a legacy document (e.g. a workbook inside a
            # Word file) keeps its own signature: open it where it starts.
            pos = data.find(b"PK\x03\x04", 512)
            if pos > 0:
                self._inspect(data[pos:], "", "", f"{label}/0", depth + 1, report)
        text = binary_strings(data)
        if not text.strip():
            raise ExtractionError(415, "unsupported_content", "No readable text in the document")
        report.texts.append((label, text))

    # ------------------------------------------------------------ images

    def _image(self, kind, data, label, report) -> None:
        from src.dual import filetype, ocr

        limits = self.limits
        if len(report.images) < limits.max_images and len(data) <= limits.max_image_bytes:
            report.images.append((label, filetype.mime_for(kind), data))
        if not limits.ocr_enabled:
            raise ExtractionError(415, "ocr_disabled", "Text in images is not inspected")
        self.ocr_runs += 1
        if self.ocr_runs > limits.max_ocr_images:
            raise ExtractionError(413, "too_many_images", "Too many images to inspect")
        try:
            text = ocr.extract_text(
                data, max_bytes=limits.ocr_max_bytes, max_pixels=limits.ocr_max_pixels, timeout=limits.ocr_timeout
            )
        except ocr.OCRError as e:
            code = {"oversized": "file_too_large", "corrupted": "corrupted_file"}.get(e.kind, "ocr_unavailable")
            raise ExtractionError(415, code, str(e)) from e
        if text.strip():
            report.texts.append((f"{label}:ocr", text))


def _image_kind(data: bytes) -> str | None:
    from src.dual import filetype

    kind = filetype.sniff(data)
    return kind if kind in filetype.IMAGE_TYPES else None


def _ole_encrypted(ole, streams) -> bool:
    names = {"/".join(s) for s in streams}
    if "EncryptedPackage" in names or "EncryptedSummary" in names:
        return True
    if "WordDocument" in names:
        fib = ole.openstream("WordDocument").read(12)
        return len(fib) >= 12 and bool(int.from_bytes(fib[10:12], "little") & 0x0100)
    for book in ("Workbook", "Book"):
        if book in names:
            head = ole.openstream(book).read(4096)
            pos = 0
            while pos + 4 <= len(head):
                rec, size = int.from_bytes(head[pos:pos + 2], "little"), int.from_bytes(head[pos + 2:pos + 4], "little")
                if rec == 0x002F:  # FILEPASS
                    return True
                if rec == 0x000A:  # EOF of the globals substream
                    break
                pos += 4 + size
    return False
