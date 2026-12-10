"""Request normalization.

Turns an HTTP request into inspectable text `Segment`s while keeping enough
structure to write masked text back to exactly where it came from: a JSON
string (or key), a form or query field, a header value, the URL path, a
multipart text part, an NDJSON line, or a plain-text body.

Anything that cannot be both inspected and, if needed, rewritten safely is
reported via `unsupported` (a reason code) and the policy blocks it.

Files (uploads, document bodies, data URLs, chunked uploads) are identified
by their bytes, not their name, and opened the way their recipient would:
archives and nested documents are expanded, images are read with OCR. Their
text segments are not maskable: a hit in them blocks or goes to review.
Files that cannot be read (encrypted, too large, damaged, unsupported) are
listed in `unscannable` for the policy; a name or declared type that does
not match the content is listed in `content_reasons`.

Text that only says something once decoded (base64, percent-encoding,
escapes, zero-width characters, strings split into fragments) gets extra
"derived" segments so the engines see what the recipient would see.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field, replace
from typing import Any

from src import deep_inspect
from src.dual import filetype
from src.dual.models import Segment

CREDENTIAL_HEADERS = frozenset(
    {"proxy-authorization", "authorization", "x-api-key", "api-key", "cookie"}
)
# Protocol plumbing and values that are never user content.
SKIP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "content-encoding",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
        "accept",
        "accept-encoding",
        "accept-language",
        "x-request-id",
        "content-range",
        "upload-offset",
        "upload-length",
        "tus-resumable",
    }
)

MAX_SEGMENTS = 5000
NUMBER_MIN_DIGITS = 6
_PATH_SAFE = "/:@!$&'()*+,;=-._~"
NDJSON_MIMES = frozenset({
    "application/x-ndjson", "application/ndjson", "application/jsonl", "application/x-jsonlines",
    "application/jsonlines", "application/json-seq",
})
GRAPHQL_MIMES = frozenset({"application/graphql"})
_GRAPHQL_OP = re.compile(r"^\s*(?:(?:query|mutation|subscription|fragment)\b|\{)")
_GRAPHQL_STRING = re.compile(r'"""(.*?)"""|"((?:[^"\\\n]|\\.)*)"', re.S)
_DATA_URL = re.compile(r"data:([^,;]*)(?:;[^,;]*)*;base64,([A-Za-z0-9+/=\s]+)$", re.I)
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/_\-\r\n]+={0,2}")
EMBEDDED_MIN_CHARS = 64
MAX_EMBEDDED_FILES = 8
_CONTENT_RANGE = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", re.I)
_FILENAME_HEADERS = ("x-goog-upload-file-name", "x-file-name", "slug", "x-filename")


@dataclass
class ContentSettings:
    limits: deep_inspect.Limits = field(default_factory=deep_inspect.Limits)
    obfuscation_depth: int = 3
    max_derived: int = 500
    cdr_enabled: bool = True
    cdr_uploads: bool = True


SETTINGS = ContentSettings()


def configure(dual_cfg=None, policy=None) -> None:
    """Apply the `dual` configuration section (and the policy, for content it
    lets through) to file inspection. Called once by the runtime."""

    def get(key, default):
        value = getattr(dual_cfg, key, None) if dual_cfg is not None else None
        return default if value is None else value

    defaults = deep_inspect.Limits()
    SETTINGS.limits = deep_inspect.Limits(
        max_depth=int(get("max_archive_depth", defaults.max_depth)),
        max_members=int(get("max_archive_members", defaults.max_members)),
        max_expanded=int(get("max_expanded_bytes", defaults.max_expanded)),
        ocr_enabled=bool(get("ocr_enabled", True)),
        ocr_max_bytes=int(get("ocr_max_image_bytes", defaults.ocr_max_bytes)),
        ocr_max_pixels=int(get("ocr_max_pixels", defaults.ocr_max_pixels)),
        ocr_timeout=float(get("ocr_timeout", defaults.ocr_timeout)),
        max_ocr_images=int(get("ocr_max_images", defaults.max_ocr_images)),
        max_image_bytes=int(get("ai_image_max_bytes", defaults.max_image_bytes)),
    )
    SETTINGS.cdr_enabled = bool(get("cdr_enabled", True))
    SETTINGS.cdr_uploads = bool(get("cdr_uploads", True))
    UPLOADS.max_bytes = int(get("upload_reassembly_bytes", UPLOADS.max_bytes))
    UPLOADS.max_total = max(UPLOADS.max_bytes, int(get("upload_reassembly_total_bytes", UPLOADS.max_total)))
    UPLOADS.ttl = float(get("upload_reassembly_ttl", UPLOADS.ttl))
    # The legacy residual check refuses encrypted or damaged archives; let it
    # skip them when the policy lets such files through.
    tolerated = set()
    if policy is not None and hasattr(policy, "unscannable_action"):
        if policy.unscannable_action("encrypted").value in ("allow", "alert"):
            tolerated.add("encrypted_content")
        if policy.unscannable_action("corrupted").value in ("allow", "alert"):
            tolerated.add("unreadable_archive")
    deep_inspect.TOLERATED_CODES.clear()
    deep_inspect.TOLERATED_CODES.update(tolerated)


class DuplicateKeyError(ValueError):
    pass


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise DuplicateKeyError(k)
        out[k] = v
    return out


def _reject_constant(name):
    raise ValueError(f"non-standard JSON constant {name}")


def parse_json_strict(text: str):
    """JSON with duplicate keys and NaN/Infinity rejected: two parsers can
    disagree about which duplicate wins, which is a classic bypass."""
    return json.loads(
        text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant
    )


def media_type(content_type: str) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


def _param(content_type: str, name: str) -> str | None:
    for part in (content_type or "").split(";")[1:]:
        key, _, value = part.partition("=")
        if key.strip().lower() == name:
            return value.strip().strip('"')
    return None


def document_texts(data: bytes) -> list[str] | None:
    """Readable text of a document body, or None when it is not a document
    we can read. Raises deep_inspect.ExtractionError when it cannot be read."""
    kind = filetype.sniff(data)
    if kind in filetype.TEXT_TYPES or kind in ("binary", "empty"):
        return None
    report = deep_inspect.FileInspector(replace(SETTINGS.limits, ocr_enabled=False)).inspect(data)
    if report.unscannable and not report.texts:
        _kind, _label, code = report.unscannable[0]
        raise deep_inspect.ExtractionError(415, code, "The document cannot be inspected")
    return [text for _label, text in report.texts]


@dataclass
class NormalizedRequest:
    segments: list[Segment] = field(default_factory=list)
    body_kind: str = "none"
    unsupported: str | None = None
    # Content inspection results.
    files: list[dict] = field(default_factory=list)  # one per uploaded file: name, types, size
    images: list[tuple[str, str, bytes]] = field(default_factory=list)  # (location, mime, bytes) for the AI engine
    unscannable: list[tuple[str, str, str]] = field(default_factory=list)  # (kind, location, code)
    content_reasons: list[str] = field(default_factory=list)  # FILE_TYPE_MISMATCH:..., UPLOAD_CHUNK_...
    derived: dict[str, tuple[str, tuple[str, ...]]] = field(default_factory=dict)  # sid -> (method, source texts)
    protocol: str = ""  # "graphql" when the body is a GraphQL operation
    upload: dict | None = None  # resumable / chunked upload this request is part of

    # Rebuild state.
    _path_raw: str = ""
    _path_segment: str | None = None
    _query: list[tuple[str, str]] = field(default_factory=list)
    _query_ids: dict[tuple[int, int], str] = field(default_factory=dict)
    _header_ids: dict[str, tuple[int, str]] = field(default_factory=dict)
    _json: Any = None
    _json_value_ids: dict[tuple, str] = field(default_factory=dict)
    _json_key_ids: dict[tuple, str] = field(default_factory=dict)
    _ndjson: list[tuple[str, bool]] = field(default_factory=list)  # (raw line, parsed)
    _form: list[tuple[str, str]] = field(default_factory=list)
    _form_ids: dict[tuple[int, int], str] = field(default_factory=dict)
    _text_id: str | None = None
    _multipart: list[tuple[bytes, bytes, str | None]] = field(default_factory=list)
    _multipart_boundary: bytes = b""
    _multipart_tail: bytes = b""
    _file_parts: dict[int, dict] = field(default_factory=dict)  # multipart index -> file details
    _raw_file: dict | None = None  # a body that is one file
    _fragments: list[tuple[tuple[str, ...], list[str]]] = field(default_factory=list)
    _limits: Any = None
    _inspector: Any = None
    _embedded: int = 0

    def segment(self, seg_id: str) -> Segment:
        return self._by_id[seg_id]

    def __post_init__(self):
        self._by_id: dict[str, Segment] = {}

    def _add(self, location: str, text: str, maskable: bool = True) -> str:
        if len(self.segments) >= MAX_SEGMENTS:
            raise deep_inspect.ExtractionError(
                413, "too_many_fields", "Request has too many fields to inspect"
            )
        seg = Segment(f"s{len(self.segments)}", location, text, maskable)
        self.segments.append(seg)
        self._by_id[seg.id] = seg
        return seg.id

    def inspector(self) -> deep_inspect.FileInspector:
        if self._inspector is None:
            self._inspector = deep_inspect.FileInspector(self._limits or SETTINGS.limits)
        return self._inspector

    def covered(self, seg_id: str, value: str) -> bool:
        """True when `value` found in the derived segment `seg_id` is also
        plainly visible in the text it was derived from (so it is not
        something only decoding revealed)."""
        derived = self.derived.get(seg_id)
        if derived is None:
            return False
        if not value:
            return True
        needle = value.casefold()
        return any(needle in source.casefold() for source in derived[1])

    def derived_method(self, seg_id: str) -> str | None:
        derived = self.derived.get(seg_id)
        return derived[0] if derived else None

    # ---------------------------------------------------------------- rebuild

    def masked_path(self, replacements: dict[str, str]) -> str | None:
        if self._path_segment and self._path_segment in replacements:
            return urllib.parse.quote(replacements[self._path_segment], safe=_PATH_SAFE)
        return None

    def masked_query(self, replacements: dict[str, str]) -> list[tuple[str, str]] | None:
        if not any(sid in replacements for sid in self._query_ids.values()):
            return None
        out = []
        for i, (k, v) in enumerate(self._query):
            k = replacements.get(self._query_ids.get((i, 0), ""), k)
            v = replacements.get(self._query_ids.get((i, 1), ""), v)
            out.append((k, v))
        return out

    def masked_headers(self, replacements: dict[str, str]) -> dict[int, str]:
        """Header field index -> new value."""
        return {
            idx: replacements[sid]
            for sid, (idx, _name) in self._header_ids.items()
            if sid in replacements
        }

    def masked_body(self, replacements: dict[str, str]) -> bytes | None:
        if self.body_kind in ("json", "ndjson"):
            touched = any(s in replacements for s in self._json_value_ids.values()) or any(
                s in replacements for s in self._json_key_ids.values()
            )
            if not touched:
                return None
            if self.body_kind == "ndjson":
                return self._rebuild_ndjson(replacements)
            rebuilt = self._rebuild_json(self._json, (), replacements)
            return json.dumps(rebuilt, ensure_ascii=False).encode("utf-8")
        if self.body_kind == "form":
            if not any(s in replacements for s in self._form_ids.values()):
                return None
            pairs = []
            for i, (k, v) in enumerate(self._form):
                k = replacements.get(self._form_ids.get((i, 0), ""), k)
                v = replacements.get(self._form_ids.get((i, 1), ""), v)
                pairs.append((k, v))
            return urllib.parse.urlencode(pairs).encode("utf-8")
        if self.body_kind == "text":
            if self._text_id in replacements:
                return replacements[self._text_id].encode("utf-8")
            return None
        if self.body_kind == "multipart":
            if not any(sid in replacements for _, _, sid in self._multipart if sid):
                return None
            return self.multipart_body(replacements)
        return None

    def multipart_body(self, replacements: dict[str, str] | None = None) -> bytes:
        """The multipart body rebuilt from its parts (with masked text parts)."""
        replacements = replacements or {}
        delim = b"--" + self._multipart_boundary
        chunks = [b""]
        for head, body, sid in self._multipart:
            if sid and sid in replacements:
                body = replacements[sid].encode("utf-8")
            chunks.append(b"\r\n" + head + b"\r\n\r\n" + body + b"\r\n")
        return delim.join(chunks) + delim + b"--" + self._multipart_tail

    def _rebuild_ndjson(self, repl: dict[str, str]) -> bytes:
        lines = []
        index = 0
        for raw, parsed in self._ndjson:
            if not parsed:
                lines.append(raw)
                continue
            node = self._json[index]
            lines.append(json.dumps(self._rebuild_json(node, (index,), repl), ensure_ascii=False))
            index += 1
        return "\n".join(lines).encode("utf-8")

    def _rebuild_json(self, node, path: tuple, repl: dict[str, str]):
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                child = path + (k,)
                new_key = repl.get(self._json_key_ids.get(child, ""), k)
                if new_key in out:
                    # Two keys masked to the same token: keep both apart.
                    new_key = f"{new_key}#{len(out)}"
                out[new_key] = self._rebuild_json(v, child, repl)
            return out
        if isinstance(node, list):
            return [self._rebuild_json(v, path + (i,), repl) for i, v in enumerate(node)]
        sid = self._json_value_ids.get(path)
        if sid and sid in repl:
            return repl[sid]
        return node


def _json_path(path: tuple) -> str:
    out = "$"
    for p in path:
        out += f"[{p}]" if isinstance(p, int) else f".{p}"
    return out


def _walk_json(norm: NormalizedRequest, node, path: tuple, prefix: str = "body:") -> None:
    if isinstance(node, dict):
        values = []
        for k, v in node.items():
            child = path + (k,)
            norm._json_key_ids[child] = norm._add(f"{prefix}{_json_path(child)}#key", k)
            _walk_json(norm, v, child, prefix)
            if isinstance(v, str):
                values.append(v)
        _note_fragments(norm, values)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk_json(norm, v, path + (i,), prefix)
        _note_fragments(norm, [v for v in node if isinstance(v, str)])
    elif isinstance(node, str):
        location = f"{prefix}{_json_path(path)}"
        norm._json_value_ids[path] = norm._add(location, node)
        _embedded_file(norm, location, node)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        text = json.dumps(node)
        if sum(c.isdigit() for c in text) >= NUMBER_MIN_DIGITS:
            norm._json_value_ids[path] = norm._add(f"{prefix}{_json_path(path)}", text)


def _note_fragments(norm: NormalizedRequest, values: list) -> None:
    if len(values) >= 2 and sum(len(v) <= deep_inspect.MAX_FRAGMENT_CHARS for v in values) >= 2:
        norm._fragments.append((tuple(values), values))


def normalize(
    path: str,
    query: list[tuple[str, str]],
    headers: list[tuple[str, str]],
    content: bytes | None,
    content_type: str,
    *,
    ocr: bool | None = None,
) -> NormalizedRequest:
    """`ocr` reads text in images; by default on for requests and off for
    responses (normalized without a path), where it would only add latency."""
    norm = NormalizedRequest()
    norm._limits = SETTINGS.limits
    if ocr is False or (ocr is None and not path):
        norm._limits = replace(SETTINGS.limits, ocr_enabled=False)
    try:
        _normalize_into(norm, path, query, headers, content or b"", content_type)
        if not norm.unsupported:
            _add_derived(norm)
    except deep_inspect.ExtractionError as e:
        norm.unsupported = e.code
    except RecursionError:
        norm.unsupported = "nested_too_deep"
    return norm


def _normalize_into(norm, path, query, headers, content: bytes, content_type: str):
    _normalize_metadata(norm, path, query, headers)
    if not content:
        return

    mime = media_type(content_type)
    charset = (_param(content_type, "charset") or "utf-8").lower()
    if charset not in ("utf-8", "utf8", "ascii", "us-ascii"):
        norm.unsupported = "unsupported_charset"
        return

    upload = _upload_info(path, query, headers)
    if upload is not None:
        _normalize_upload(norm, upload, content, content_type, _body_file_name(path, headers))
        return

    if mime.startswith("multipart/"):
        _normalize_multipart(norm, content, content_type)
        return

    kind = filetype.sniff(content)
    if kind not in filetype.TEXT_TYPES and kind not in ("binary", "empty"):
        _normalize_file_body(norm, content, mime, _body_file_name(path, headers))
        return

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        norm.body_kind = "binary"
        norm.unsupported = "unsupported_content"
        return
    _normalize_text_body(norm, mime, text, content)


def _normalize_metadata(norm, path, query, headers):
    norm._path_raw = path
    plain_path = urllib.parse.unquote(path)
    if plain_path.strip("/"):
        norm._path_segment = norm._add("path", plain_path)

    norm._query = list(query)
    for i, (k, v) in enumerate(norm._query):
        norm._query_ids[(i, 0)] = norm._add(f"query:{k}#key", k)
        if v:
            norm._query_ids[(i, 1)] = norm._add(f"query:{k}", v)
    _note_fragments(norm, [v for _k, v in norm._query if v])
    _graphql_query_params(norm)

    for idx, (name, value) in enumerate(headers):
        lname = name.lower()
        if lname in SKIP_HEADERS or lname in CREDENTIAL_HEADERS or not value:
            continue
        sid = norm._add(f"header:{lname}", value)
        norm._header_ids[sid] = (idx, lname)


def _normalize_text_body(norm, mime: str, text: str, content: bytes):
    stripped = text.lstrip("\ufeff \t\r\n")
    is_json = mime == "application/json" or mime.endswith("+json")
    if mime in NDJSON_MIMES:
        if not _normalize_ndjson(norm, text):
            norm.unsupported = norm.unsupported or "invalid_json"
        return
    if (is_json or stripped[:1] in "{[") and _normalize_json_body(norm, text, stripped, is_json):
        return

    if mime == "application/x-www-form-urlencoded":
        norm.body_kind = "form"
        norm._form = urllib.parse.parse_qsl(text, keep_blank_values=True)
        for i, (k, v) in enumerate(norm._form):
            norm._form_ids[(i, 0)] = norm._add(f"form:{k}#key", k)
            if v:
                location = f"form:{k}"
                norm._form_ids[(i, 1)] = norm._add(location, v)
                _embedded_file(norm, location, v)
        _note_fragments(norm, [v for _k, v in norm._form if v])
        return

    if deep_inspect.as_text(content) is None:
        norm.body_kind = "binary"
        norm.unsupported = "unsupported_content"
        return
    norm.body_kind = "text"
    norm._text_id = norm._add("body:text", text)
    if mime in GRAPHQL_MIMES:
        norm.protocol = "graphql"
        _graphql_literals(norm, "body:text", text)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if 2 <= len(lines) <= deep_inspect.MAX_FRAGMENTS * 4:
        norm._fragments.append(((text,), lines))


def _normalize_json_body(norm, text: str, stripped: str, is_json: bool) -> bool:
    """True when the body was handled (as JSON, NDJSON or a refusal)."""
    try:
        norm._json = parse_json_strict(stripped)
    except DuplicateKeyError:
        norm.unsupported = "duplicate_json_keys"
        return True
    except ValueError as e:
        # Several JSON documents, one per line (NDJSON / JSON Lines).
        if "Extra data" in str(e) and _normalize_ndjson(norm, text):
            return True
        if norm.unsupported:
            return True
        if is_json:
            norm.unsupported = "invalid_json"
            return True
        return False
    norm.body_kind = "json"
    _walk_json(norm, norm._json, ())
    _graphql_body(norm)
    return True


def _normalize_ndjson(norm, text: str) -> bool:
    """One JSON document per line; False when a line is not JSON."""
    raw_lines = text.split("\n")
    docs, layout = [], []
    for raw in raw_lines:
        line = raw.strip().lstrip("\x1e")
        if not line:
            layout.append((raw, False))
            continue
        try:
            docs.append(parse_json_strict(line))
        except DuplicateKeyError:
            norm.unsupported = "duplicate_json_keys"
            return False
        except ValueError:
            return False
        layout.append((raw, True))
    if not docs:
        return False
    norm.body_kind = "ndjson"
    norm._json = docs
    norm._ndjson = layout
    for i, doc in enumerate(docs):
        _walk_json(norm, doc, (i,))
    return True


# ----------------------------------------------------------------- GraphQL


def _is_graphql_op(node) -> bool:
    return isinstance(node, dict) and isinstance(node.get("query"), str) and bool(_GRAPHQL_OP.match(node["query"]))


def _graphql_body(norm) -> None:
    """GraphQL over JSON: {"query", "variables", "operationName"}, or a batch
    of them. The JSON walk already covers every string; this adds the query's
    string literals as written to the server and variables sent as a JSON
    string."""
    ops = norm._json if isinstance(norm._json, list) else [norm._json]
    if not ops or not all(_is_graphql_op(op) for op in ops):
        return
    norm.protocol = "graphql"
    for i, op in enumerate(ops):
        base = f"body:$[{i}]" if isinstance(norm._json, list) else "body:$"
        _graphql_literals(norm, f"{base}.query", op["query"])
        if isinstance(op.get("variables"), str):
            _graphql_variables(norm, f"{base}.variables", op["variables"])


def _graphql_query_params(norm) -> None:
    params = dict(norm._query)
    if not _GRAPHQL_OP.match(params.get("query", "")):
        return
    norm.protocol = "graphql"
    _graphql_literals(norm, "query:query", params["query"])
    if params.get("variables"):
        _graphql_variables(norm, "query:variables", params["variables"])


def _graphql_literals(norm, location: str, query: str) -> None:
    values = []
    for m in _GRAPHQL_STRING.finditer(query):
        raw = m.group(1) if m.group(1) is not None else m.group(2)
        value = raw
        if m.group(2) is not None and "\\" in raw:
            try:
                value = json.loads(f'"{raw}"')
            except ValueError:
                pass
        if value != raw:
            values.append(value)
    if values:
        _derive(norm, f"{location}#decoded:graphql", "\n".join(values), "graphql", (query,))


def _graphql_variables(norm, location: str, text: str) -> None:
    try:
        variables = parse_json_strict(text)
    except ValueError:
        return
    strings = []
    _collect_strings(variables, strings)
    if strings:
        _derive(norm, f"{location}#decoded:json", "\n".join(strings), "json", (text,))


def _collect_strings(node, out: list) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            out.append(str(k))
            _collect_strings(v, out)
    elif isinstance(node, list):
        for v in node:
            _collect_strings(v, out)
    elif isinstance(node, str):
        out.append(node)
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        out.append(json.dumps(node))


# --------------------------------------------------------------- multipart


def _normalize_multipart(norm: NormalizedRequest, content: bytes, content_type: str):
    boundary = _param(content_type, "boundary")
    if not boundary:
        norm.unsupported = "invalid_multipart"
        return
    norm.body_kind = "multipart"
    norm._multipart_boundary = boundary.encode("latin-1")
    delim = b"--" + norm._multipart_boundary
    if delim + b"--" not in content:
        norm.unsupported = "invalid_multipart"
        return
    norm._multipart_tail = content.split(delim + b"--", 1)[1]
    for i, chunk in enumerate(content.split(delim)[1:]):
        if chunk.startswith(b"--"):
            break
        if not _normalize_part(norm, i, chunk):
            return


_PART_BOILERPLATE = {"content-type", "content-transfer-encoding", "content-length"}


def _part_header_values(headers: dict[str, str]) -> str:
    """The user-supplied parts of a multipart part's headers (field name,
    file name, free-text headers). Header syntax such as "Content-Type" is
    left out: NER reads it as an organisation, and a finding in this
    unmaskable segment would block the whole upload."""
    values = []
    for key, value in headers.items():
        if key == "content-disposition":
            for p in ("name", "filename", "filename*"):
                v = _param(value, p)
                if v:
                    if p == "filename*":
                        v = v.split("''", 1)[-1]
                    values.append(v)
                    plain = urllib.parse.unquote(v)
                    if plain != v:
                        values.append(plain)
        elif key not in _PART_BOILERPLATE:
            values.append(value)
    return "\n".join(values)


def _part_file_name(disposition: str) -> str:
    star = _param(disposition, "filename*")
    if star:
        return urllib.parse.unquote(star.split("''", 1)[-1])
    return _param(disposition, "filename") or ""


def _normalize_part(norm: NormalizedRequest, i: int, chunk: bytes) -> bool:
    """One multipart part; False (with `norm.unsupported` set) to stop."""
    chunk = chunk[2:] if chunk.startswith(b"\r\n") else chunk
    head, sep, body = chunk.partition(b"\r\n\r\n")
    if not sep:
        norm.unsupported = "invalid_multipart"
        return False
    if body.endswith(b"\r\n"):
        body = body[:-2]
    headers = {}
    for line in head.decode("utf-8", "replace").split("\r\n"):
        name, colon, value = line.partition(":")
        if colon:
            headers[name.strip().lower()] = value.strip()
    disposition = headers.get("content-disposition", "")
    names = _part_header_values(headers)
    if names:
        norm._add(f"multipart[{i}]:headers", names, maskable=False)
    decoded = deep_inspect.decode_part(headers, body)
    sid = None
    if decoded is None and "filename" not in disposition.lower():
        try:
            sid = norm._add(f"multipart[{i}]", body.decode("utf-8"))
        except UnicodeDecodeError:
            sid = None
    if sid is None:
        _normalize_part_file(norm, i, decoded, body, headers)
    norm._multipart.append((head, body, sid))
    return True


def _normalize_part_file(norm: NormalizedRequest, i: int, decoded, body: bytes, headers: dict) -> None:
    raw = decoded if isinstance(decoded, (bytes, str)) else body
    if isinstance(raw, str):
        norm._add(f"multipart[{i}]:decoded", raw, maskable=False)
        return
    name = _part_file_name(headers.get("content-disposition", ""))
    mime = media_type(headers.get("content-type", ""))
    info = _inspect_file(norm, raw, name, mime, f"multipart[{i}]:file")
    norm._file_parts[i] = {**info, "data": raw, "identity": decoded is None or decoded == body}


# ------------------------------------------------------------------- files


def _body_file_name(path: str, headers) -> str:
    lower = {k.lower(): v for k, v in headers}
    name = _param("x; " + lower.get("content-disposition", ""), "filename")
    if name:
        return name
    for key in _FILENAME_HEADERS:
        if lower.get(key):
            return urllib.parse.unquote(lower[key])
    meta = lower.get("upload-metadata", "")
    for item in meta.split(","):
        key, _, value = item.strip().partition(" ")
        if key in ("filename", "name") and value:
            try:
                return base64.b64decode(value).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                pass
    last = urllib.parse.unquote(path.rstrip("/").rsplit("/", 1)[-1])
    return last if "." in last else ""


def _normalize_file_body(norm: NormalizedRequest, content: bytes, mime: str, name: str) -> None:
    norm.body_kind = "document"
    info = _inspect_file(norm, content, name, mime, "body:document")
    norm._raw_file = {**info, "data": content}


def _inspect_file(norm: NormalizedRequest, data: bytes, name: str, mime: str, label: str) -> dict:
    report = norm.inspector().inspect(data, name, mime, label)
    _absorb(norm, report)
    true_type = report.types[0][1] if report.types else "empty"
    info = {
        "name": name,
        "declared_type": mime,
        "size": len(data),
        "true_type": true_type,
        "type_mismatch": any(lbl == label for lbl, _d, _t in report.mismatches),
        "label": label,
    }
    problems = sorted({kind for kind, _lbl, _code in report.unscannable})
    if problems:
        info["unscannable"] = problems
    norm.files.append(info)
    # Private (never serialised): the bytes, for reading an existing label.
    norm.files[-1] = {**info, "_data": data}
    return info


def _absorb(norm: NormalizedRequest, report: deep_inspect.FileReport) -> None:
    for label, text in report.texts:
        if text and text.strip():
            norm._add(label, text, maskable=False)
    limits = norm._limits or SETTINGS.limits
    for image in report.images:
        if len(norm.images) < limits.max_images:
            norm.images.append(image)
    norm.unscannable.extend(report.unscannable)
    for label, declared, true_type in report.mismatches:
        norm.content_reasons.append(f"FILE_TYPE_MISMATCH:{label}:{declared or 'unknown'}->{true_type}")


def _embedded_file(norm: NormalizedRequest, location: str, text: str) -> None:
    """A file sent inside a text field: a data: URL or a long base64 value
    (screenshots pasted into chat, attachments in JSON APIs)."""
    if len(text) < EMBEDDED_MIN_CHARS or norm._embedded >= MAX_EMBEDDED_FILES:
        return
    limits = norm._limits or SETTINGS.limits
    if len(text) > limits.max_expanded * 4 // 3 + 16:
        return
    m = _DATA_URL.match(text.strip())
    blob = m.group(2) if m else text.strip()
    if not m and not _BASE64_BLOB.fullmatch(blob):
        return
    try:
        cleaned = re.sub(r"\s+", "", blob)
        data = base64.urlsafe_b64decode(cleaned.replace("+", "-").replace("/", "_") + "=" * (-len(cleaned) % 4))
    except (binascii.Error, ValueError):
        return
    kind = filetype.sniff(data)
    if kind in filetype.TEXT_TYPES or kind in ("binary", "empty"):
        return
    norm._embedded += 1
    _inspect_file(norm, data, "", m.group(1).lower() if m else "", f"{location}#file")


# --------------------------------------------------------- derived segments


def _derive(norm: NormalizedRequest, location: str, text: str, method: str, sources: tuple[str, ...]) -> bool:
    """Add an unmaskable segment holding text recovered by decoding; False
    once the derived-segment budget is spent."""
    derived = len(norm.derived)
    if derived >= SETTINGS.max_derived or len(norm.segments) >= MAX_SEGMENTS - 1:
        return False
    sid = norm._add(location, text, maskable=False)
    norm.derived[sid] = (method, tuple(sources))
    return True


def _add_derived(norm: NormalizedRequest) -> None:
    for seg in list(norm.segments):
        if seg.id in norm.derived:
            continue
        for method, text in deep_inspect.decoded_variants(seg.text, SETTINGS.obfuscation_depth):
            if not _derive(norm, f"{seg.location}#decoded:{method}", text, method, (seg.text,)):
                return
    for sources, fragments in norm._fragments:
        for joined in deep_inspect.join_fragments(fragments):
            if not _derive(norm, "fragments#decoded:split", joined, "split", sources):
                return


# ---------------------------------------------------------- chunked uploads


@dataclass
class _Upload:
    touched: float
    kind: str = ""  # true type of the first bytes, "" until seen
    data: bytearray = field(default_factory=bytearray)  # contiguous bytes from offset 0
    parts: dict[int, bytes] = field(default_factory=dict)  # S3 part number -> bytes
    total: int | None = None
    overflow: bool = False
    broken: bool = False  # a gap: a chunk arrived we could not place
    tail: str = ""  # end of the text seen so far

    def size(self) -> int:
        return len(self.data) + sum(len(p) for p in self.parts.values())


class UploadTracker:
    """Bounded in-memory reassembly of resumable uploads (tus, Google
    resumable, S3 multipart, Content-Range). Each chunk is inspected as it
    passes; binary files are buffered until complete and then inspected as
    one file, and text keeps a short tail so a value split across two chunks
    is still seen whole."""

    TAIL_CHARS = 256

    def __init__(self, max_bytes: int = 32 * 1024 * 1024, max_total: int = 128 * 1024 * 1024, ttl: float = 900.0):
        self.max_bytes = max_bytes
        self.max_total = max_total
        self.ttl = ttl
        self._lock = threading.Lock()
        self._uploads: dict[str, _Upload] = {}

    def clear(self) -> None:
        with self._lock:
            self._uploads.clear()

    def _get(self, key: str) -> _Upload:
        now = time.monotonic()
        for k in [k for k, u in self._uploads.items() if now - u.touched > self.ttl]:
            del self._uploads[k]
        upload = self._uploads.get(key)
        if upload is None:
            upload = self._uploads[key] = _Upload(touched=now)
        upload.touched = now
        return upload

    def _trim(self) -> None:
        total = sum(u.size() for u in self._uploads.values())
        for key, upload in sorted(self._uploads.items(), key=lambda kv: kv[1].touched):
            if total <= self.max_total:
                break
            total -= upload.size()
            upload.data, upload.parts, upload.overflow = bytearray(), {}, True

    def record(self, info: dict, chunk: bytes, text: str | None) -> dict:
        """Add a chunk. Returns what is known about the upload now: kind,
        the previous text tail, overflow/broken flags and, when the file is
        complete, its bytes (`complete`)."""
        with self._lock:
            upload = self._get(info["key"])
            if info.get("total"):
                upload.total = info["total"]
            first = info.get("offset") == 0 or info.get("part") == 1
            if first:
                upload.kind = filetype.sniff(chunk)
            state = {"kind": upload.kind, "tail": upload.tail, "complete": None}
            if text is not None and upload.kind in filetype.TEXT_TYPES | {""}:
                upload.tail = (upload.tail + text)[-self.TAIL_CHARS:]
            elif upload.kind:
                self._store(upload, info, chunk)
                if info.get("part") is None and self._complete(upload):
                    state["complete"] = bytes(upload.data)
                    del self._uploads[info["key"]]
            state.update(overflow=upload.overflow, broken=upload.broken)
            self._trim()
            return state

    def _store(self, upload: _Upload, info: dict, chunk: bytes) -> None:
        if upload.overflow:
            return
        if upload.size() + len(chunk) > self.max_bytes:
            upload.overflow, upload.data, upload.parts = True, bytearray(), {}
            return
        part, offset = info.get("part"), info.get("offset")
        if part is not None:
            upload.parts[part] = chunk
        elif offset is not None and offset <= len(upload.data):
            # A retried chunk overwrites what it covers.
            upload.data[offset:] = chunk
        else:
            upload.broken = True

    def _complete(self, upload: _Upload) -> bool:
        if upload.broken or upload.overflow:
            return False
        if upload.total is not None:
            return len(upload.data) >= upload.total
        return _looks_complete(upload.kind, bytes(upload.data[-65536:]))

    def finish(self, key: str) -> dict:
        """S3 CompleteMultipartUpload: the parts joined in order."""
        with self._lock:
            upload = self._uploads.pop(key, None)
        if upload is None:
            return {"complete": None, "overflow": False, "broken": False, "kind": ""}
        numbers = sorted(upload.parts)
        broken = upload.broken or (bool(numbers) and numbers != list(range(1, len(numbers) + 1)))
        data = b"".join(upload.parts[n] for n in numbers) if numbers and not broken else None
        return {"complete": data, "overflow": upload.overflow, "broken": broken, "kind": upload.kind}


UPLOADS = UploadTracker()


def _looks_complete(kind: str, tail: bytes) -> bool:
    """Whether a file whose total size was not announced has reached its end."""
    if kind in filetype.OOXML_TYPES or kind in ("zip", "jar", "odf"):
        return b"PK\x05\x06" in tail
    if kind == "pdf":
        return b"%%EOF" in tail[-1024:]
    if kind == "png":
        return tail.endswith(b"IEND\xaeB`\x82")
    if kind == "jpeg":
        return tail.endswith(b"\xff\xd9")
    return False


def _content_range(headers: dict) -> tuple[int, int | None] | None:
    m = _CONTENT_RANGE.search(headers.get("content-range", ""))
    if not m:
        return None
    return int(m.group(1)), (None if m.group(3) == "*" else int(m.group(3)))


def _upload_info(path: str, query, headers) -> dict | None:
    """Recognise a request that carries one chunk of a resumable upload."""
    lower = {k.lower(): v for k, v in headers}
    params = {k: v for k, v in query}
    host = lower.get("host", "")
    info = None
    if "upload-offset" in lower and lower["upload-offset"].strip().isdigit():
        total = lower.get("upload-length", "").strip()
        info = {"protocol": "tus", "key": f"tus:{host}{path}", "offset": int(lower["upload-offset"]),
                "total": int(total) if total.isdigit() else None}
    elif params.get("uploadId"):
        key = f"s3:{host}{path}:{params['uploadId']}"
        number = params.get("partNumber", "")
        if number.isdigit():
            info = {"protocol": "s3", "key": key, "part": int(number)}
        else:
            info = {"protocol": "s3", "key": key, "complete": True}
    elif _content_range(lower) is not None:
        offset, total = _content_range(lower)
        upload_id = params.get("upload_id") or params.get("upload-id") or ""
        protocol = "google" if upload_id else "content-range"
        info = {"protocol": protocol, "key": f"{protocol}:{host}{path}:{upload_id}", "offset": offset, "total": total}
    return info


def _normalize_upload(norm: NormalizedRequest, info: dict, content: bytes, content_type: str, name: str) -> None:
    norm.upload = {k: info[k] for k in ("protocol", "offset", "total", "part") if info.get(k) is not None}
    if info.get("complete"):
        # S3 completion request: its XML body names the parts; then the
        # reassembled file is inspected.
        _normalize_text_body(norm, media_type(content_type), content.decode("utf-8", "replace"), content)
        _upload_result(norm, UPLOADS.finish(info["key"]), name, final=True)
        return
    norm.body_kind = "upload_chunk"
    text = _chunk_text(content)
    state = UPLOADS.record(info, content, text)
    kind = state["kind"]
    if text is not None and kind in filetype.TEXT_TYPES | {""}:
        sid = norm._add("upload:chunk", text, maskable=False)
        if state["tail"]:
            boundary = state["tail"] + text[:UploadTracker.TAIL_CHARS]
            _derive(norm, "upload:chunk#decoded:chunk_boundary", boundary, "chunk_boundary",
                    (state["tail"], norm.segment(sid).text))
        return
    _upload_result(norm, state, name, final=False)
    if state["complete"] is None and not state["overflow"]:
        if kind and kind != "binary" and not state["broken"]:
            norm.content_reasons.append(f"UPLOAD_CHUNK_DEFERRED:{kind}")
        else:
            # A slice from the middle of a file whose start was not seen:
            # its type cannot be told from these bytes.
            norm.content_reasons.append("UPLOAD_CHUNK_UNIDENTIFIED")
            norm.unscannable.append(("unsupported", "upload:chunk", "upload_chunk_unidentified"))


def _chunk_text(content: bytes) -> str | None:
    """A chunk as text; a cut may split a multi-byte character at either end."""
    start = 0
    while start < 3 and start < len(content) and 0x80 <= content[start] < 0xC0:
        start += 1
    end = len(content)
    for back in range(1, 4):
        if end - back < start or content[end - back] < 0x80:
            break
        lead = content[end - back]
        if lead >= 0xC0:
            need = 2 if lead < 0xE0 else 3 if lead < 0xF0 else 4
            if back < need:
                end -= back
            break
    return deep_inspect.as_text(content[start:end]) if end > start else None


def _upload_result(norm: NormalizedRequest, state: dict, name: str, final: bool) -> None:
    if state["overflow"]:
        norm.unscannable.append(("oversized", "upload:file", "upload_too_large"))
    elif state["complete"] is not None:
        _inspect_file(norm, state["complete"], name, "", "upload:file")
    elif final and state["broken"]:
        norm.unscannable.append(("unsupported", "upload:file", "upload_parts_missing"))
