import asyncio
import base64
import codecs
import errno
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import urllib.parse
import zlib
from pathlib import Path

# mitmdump loads this file by path, so `from src...` below resolved only
# because cli.py sets PYTHONPATH before exec'ing it. Driving mitmdump
# directly -- which the deployment guide does -- bypasses that, and the
# import fails before the addon is ever constructed. Make the file
# self-sufficient rather than depend on a side effect from an optional
# module.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from mitmproxy import ctx, http  # noqa: E402
from mitmproxy.net.http.url import parse_authority  # noqa: E402
from src import __version__ as BMDLP_VERSION  # noqa: E402
from src import deep_inspect  # noqa: E402
from src.deep_inspect import ExtractionError  # noqa: E402
from src.dlp_engine import DLPEngine  # noqa: E402
from src.config import config  # noqa: E402
from prometheus_client import (  # noqa: E402
    start_http_server,
    Counter,
    Histogram,
    Gauge,
)
from pythonjsonlogger.json import JsonFormatter  # noqa: E402

# Configure JSON logging
logger = logging.getLogger("dlp_proxy")
logHandler = logging.StreamHandler()
formatter = JsonFormatter("%(asctime)s %(levelname)s %(message)s")
logHandler.setFormatter(formatter)
if not logger.handlers:
    logger.addHandler(logHandler)
logger.setLevel(logging.INFO)

# Silence Presidio warnings
logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)

# Prometheus Metrics
REQUESTS_TOTAL = Counter("dlp_requests_total", "Total number of DLP requests processed")
REDACTED_TOTAL = Counter("dlp_redacted_total", "Total number of requests redacted")
PII_DETECTED_TOTAL = Counter(
    "dlp_pii_detected_total", "Total number of PII entities detected", ["type"]
)
TOKEN_USAGE_TOTAL = Counter(
    "dlp_token_usage_total", "Estimated token usage", ["direction"]
)
LATENCY = Histogram(
    "dlp_latency_seconds",
    "Time spent processing DLP requests",
    buckets=[
        0.005,
        0.01,
        0.025,
        0.05,
        0.075,
        0.1,
        0.25,
        0.5,
        0.75,
        1.0,
        2.5,
        5.0,
        7.5,
        10.0,
    ],
)
FLOWS_SEEN_TOTAL = Counter(
    "dlp_flows_seen_total",
    "Every request the addon saw, whether or not it was inspected",
)
ACTIVE_CONNECTIONS = Gauge(
    "dlp_active_connections", "Number of currently active connections"
)


MAX_BODY_BYTES = 10 * 1024 * 1024

# Media types that genuinely cannot carry inspectable text.
BINARY_CONTENT_PREFIXES = ("image/", "audio/", "video/", "font/")
BINARY_CONTENT_TYPES = frozenset(
    {
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-tar",
        "application/x-7z-compressed",
    }
)


def _is_binary_content_type(content_type: str) -> bool:
    """Decide whether a body can be skipped without inspecting it.

    Deliberately a deny-list. The previous allow-list only scanned
    "application/json" and "text/*", so any client could bypass DLP
    completely by sending Content-Type: application/octet-stream -- or by
    omitting the header altogether.
    """
    ct = content_type.split(";")[0].strip().lower()
    return ct.startswith(BINARY_CONTENT_PREFIXES) or ct in BINARY_CONTENT_TYPES


# Leading bytes of the binary formats the deny-list above names. The declared
# Content-Type is chosen by the client, so a body is only skipped when its
# bytes agree that it is binary; otherwise `Content-Type: image/png` on a JSON
# prompt would walk past inspection to an upstream that ignores the header.
_BINARY_SIGNATURES = (
    (0, b"\x89PNG\r\n\x1a\n"),
    (0, b"\xff\xd8\xff"),  # JPEG
    (0, b"GIF87a"),
    (0, b"GIF89a"),
    (0, b"BM"),  # BMP
    (0, b"II*\x00"),  # TIFF
    (0, b"MM\x00*"),
    (0, b"\x00\x00\x01\x00"),  # ICO
    (0, b"RIFF"),  # WEBP, WAV, AVI
    (0, b"%PDF-"),
    (0, b"PK\x03\x04"),  # ZIP and ZIP-based formats
    (0, b"PK\x05\x06"),
    (0, b"\x1f\x8b"),  # gzip
    (0, b"7z\xbc\xaf\x27\x1c"),
    (257, b"ustar"),  # tar
    (0, b"ID3"),  # MP3
    (0, b"\xff\xfb"),
    (0, b"\xff\xf3"),
    (0, b"\xff\xf2"),
    (0, b"\xff\xf1"),  # AAC
    (0, b"\xff\xf9"),
    (0, b"OggS"),
    (0, b"fLaC"),
    (4, b"ftyp"),  # MP4, MOV, M4A, HEIC, AVIF
    (0, b"\x1a\x45\xdf\xa3"),  # Matroska / WebM
    (0, b"wOFF"),
    (0, b"wOF2"),
    (0, b"\x00\x01\x00\x00"),  # TrueType
    (0, b"OTTO"),
)


def _looks_binary(content: bytes) -> bool:
    return any(
        content[offset : offset + len(magic)] == magic
        for offset, magic in _BINARY_SIGNATURES
    )


# Content-Encodings mitmproxy decodes itself. Anything else -- `x-gzip`, a
# stacked `gzip, identity`, an invented token -- made reading the body raise
# outside the fail-closed path, and mitmproxy then forwarded it unredacted.
SUPPORTED_CONTENT_ENCODINGS = frozenset({"", "identity", "gzip", "deflate", "br", "zstd"})


def _whole_body(raw: bytes, encoding: str, limit: int) -> bytes | None:
    """The body as an upstream decodes it, for the encodings where that can
    differ from mitmproxy's reading: gzip (every member, not just the first)
    and deflate (whose trailing bytes mitmproxy silently drops). Raises
    ValueError when bytes follow the compressed data."""
    if not raw or encoding not in ("gzip", "deflate"):
        return None
    if encoding == "gzip":
        return deep_inspect.decompress_members("gzip", raw, limit + 1)[0]
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        decoder = zlib.decompressobj(wbits)
        try:
            body = decoder.decompress(raw, limit + 1)
        except zlib.error:
            continue
        if decoder.eof and decoder.unused_data.strip(b"\0"):
            raise ValueError("data after the compressed body")
        return body
    return None


# Charsets the body may be declared in. Each is ASCII-compatible, so what we
# inspect is what an upstream that ignores the charset parameter would read.
# An exotic charset (cp037, utf-16, ...) used to turn the prompt into garbage
# for detection while the original bytes went upstream untouched.
TEXT_CHARSETS = frozenset({"utf-8", "ascii", "iso8859-1"})
JSON_CHARSETS = frozenset({"utf-8", "ascii"})


class UninspectableRequest(Exception):
    """The request cannot be inspected reliably, so it must not be forwarded."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _parse_content_type(content_type: str) -> tuple[str, str | None]:
    """Return (lowercased media type, normalised charset or None)."""
    mime, *params = content_type.split(";")
    charset = None
    for param in params:
        name, _, value = param.partition("=")
        if name.strip().lower() == "charset":
            charset = value.strip().strip('"').strip("'").lower()
    if charset is not None:
        try:
            charset = codecs.lookup(charset).name
        except LookupError as exc:
            raise UninspectableRequest(
                415, "unsupported_charset", f"Unsupported charset: {charset}"
            ) from exc
    return mime.strip().lower(), charset


def _is_json_media_type(mime: str) -> bool:
    return mime == "application/json" or mime.endswith("+json")


def _multipart_boundary(content_type: str) -> bytes | None:
    for param in content_type.split(";")[1:]:
        name, _, value = param.partition("=")
        if name.strip().lower() == "boundary":
            value = value.strip().strip('"')
            if value:
                return value.encode("latin-1", "replace")
    return None


# `name`, `filename` and `filename*` parameters of a part's
# Content-Disposition. Their values can be percent-encoded (RFC 5987
# `filename*=UTF-8''...`, or the %xx that browsers and frameworks use), which
# hides them from a scan of the raw body text.
_DISPOSITION_PARAM = re.compile(
    r'(;[ \t]*)(name|filename\*?)([ \t]*=[ \t]*)("(?:[^"\\\r\n]|\\.)*"|[^;\r\n]*)',
    re.IGNORECASE,
)


def _decode_disposition_value(param: str, raw: str) -> str:
    if param.lower() == "filename*":
        charset, _, rest = raw.strip('"').partition("'")
        _lang, _, encoded = rest.partition("'")
        try:
            return urllib.parse.unquote(encoded, encoding=charset or "utf-8")
        except LookupError:
            return urllib.parse.unquote(encoded)
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        raw = re.sub(r"\\(.)", r"\1", raw[1:-1])
    return urllib.parse.unquote(raw.strip())


def _encode_disposition_value(param: str, value: str) -> str:
    if param.lower() == "filename*":
        return "UTF-8''" + urllib.parse.quote(value, safe="")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _decode_body(content: bytes, content_type: str) -> tuple[str, str]:
    """Decode a request body for inspection. Returns (text, charset used).

    Raises UninspectableRequest instead of guessing: a body decoded
    differently from how the upstream will read it is a body we did not
    really inspect.
    """
    mime, charset = _parse_content_type(content_type)

    if _is_json_media_type(mime):
        if charset is not None and charset not in JSON_CHARSETS:
            raise UninspectableRequest(
                415, "unsupported_charset", "JSON bodies must be UTF-8 encoded"
            )
        try:
            return content.decode("utf-8"), "utf-8"
        except UnicodeDecodeError as exc:
            raise UninspectableRequest(
                400, "invalid_encoding", "JSON body is not valid UTF-8"
            ) from exc

    if charset is not None:
        if charset not in TEXT_CHARSETS:
            raise UninspectableRequest(
                415, "unsupported_charset", f"Unsupported charset: {charset}"
            )
        try:
            return content.decode(charset), charset
        except UnicodeDecodeError as exc:
            raise UninspectableRequest(
                400, "invalid_encoding", f"Body is not valid {charset}"
            ) from exc

    try:
        return content.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        # Byte-for-byte, so ASCII-range secrets stay visible to detection.
        return content.decode("iso8859-1"), "iso8859-1"


def _wide_json_encoding(content: bytes) -> str | None:
    """UTF-16/32 encoding a JSON parser would auto-detect, or None.

    json.loads(bytes) -- and so many upstream frameworks -- sniffs the first
    bytes for UTF-16/32 regardless of any header. Those bodies are valid
    UTF-8 (ASCII interleaved with NULs) but unreadable to detection, so they
    are inspected in the encoding the upstream would actually use.
    """
    encoding = json.detect_encoding(content[:4])
    return None if encoding in ("utf-8", "utf-8-sig") else encoding


# Credentials for the upstream (and our own, stripped before forwarding).
# Rewriting one would break authentication, so they are checked instead
# (proxy.scan_credential_headers) and the request is refused on a hit.
CREDENTIAL_HEADERS = frozenset(
    {"proxy-authorization", "authorization", "x-api-key", "api-key"}
)


def _short_base64_candidates(req) -> list[str]:
    """Query keys/values and path segments, each a candidate for a whole
    base64 value. Capped: a request with more parts is still covered by the
    keyword and free-text base64 checks."""
    parts = [p for p in req.path.partition("?")[0].split("/") if p]
    for key, value in req.query.items(multi=True):
        parts += [key, value]
    return parts[:1000]


def _credential_texts(value: str) -> list[str]:
    """The header value, plus the user:password of a Basic credential."""
    texts = [value]
    scheme, _, param = value.strip().partition(" ")
    if scheme.lower() == "basic" and param:
        try:
            texts.append(
                base64.b64decode(param.strip(), validate=True).decode(
                    "utf-8", "surrogateescape"
                )
            )
        except ValueError:  # binascii.Error included
            pass
    return texts


# Protocol headers: rewriting them would break the request, so they are
# checked instead and the request is blocked if one carries a term.
PROTOCOL_HEADERS = frozenset(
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
    }
)

UNSCANNED_HEADERS = CREDENTIAL_HEADERS | PROTOCOL_HEADERS

# A client-supplied X-Request-ID is forwarded and written to every log line,
# so anything but a plain identifier is replaced with one of our own.
_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def _safe_request_id(value: str | None) -> str | None:
    return value if value and _REQUEST_ID.fullmatch(value) else None


# A header whose name matches a term is renamed to this, numbered when
# several are: "[REDACTED]" is not a valid header-name token.
REDACTED_HEADER_NAME = "X-BMDLP-Redacted-Header"

# Hostnames the health probe answers on. Any other host is relayed, so an
# upstream path that happens to be /_health is no longer hijacked.
HEALTH_HOSTS = frozenset({"bmdlp", "bmdlp.health"})


_SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")


def _is_internal_address(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if embedded is not None:
            if _is_internal_address(embedded):
                return True
            if ip.ipv4_mapped:
                ip = embedded
        # Deprecated site-local, not flagged by every Python version.
        if isinstance(ip, ipaddress.IPv6Address) and ip in _SITE_LOCAL_V6:
            return True
    return (
        # Shared address space (100.64.0.0/10: CGNAT, Tailscale, cloud
        # metadata such as 100.100.100.200) is neither private nor global.
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _host_matches(host: str, patterns) -> bool:
    """`host` equals a pattern, or is under a `*.domain` one."""
    host = host.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.strip().lower().rstrip(".")
        if pattern.startswith("*."):
            if host.endswith(pattern[1:]):
                return True
        elif host == pattern:
            return True
    return False


def _tls_host_listed(host: str, patterns) -> bool:
    """Exact host, `*.domain` (domain and subdomains), `.domain` suffix or
    an fnmatch glob such as `*bank*`."""
    import fnmatch

    for pattern in patterns or ():
        p = str(pattern).strip().lower().rstrip(".")
        if not p:
            continue
        if p.startswith("*.") and (host == p[2:] or host.endswith(p[1:])):
            return True
        if p.startswith(".") and (host == p[1:] or host.endswith(p)):
            return True
        if host == p or fnmatch.fnmatchcase(host, p):
            return True
    return False


SENSITIVE_RESIDUE = (
    403,
    "unredactable_sensitive_data",
    "Request carries sensitive data in an encoded, embedded or protocol "
    "field that cannot be redacted",
)

# Client-side TLS policy: anything below TLS 1.2 is refused at startup, and
# TLS 1.2 is limited to ECDHE with AES-GCM / ChaCha20 (TLS 1.3 suites are
# not affected by this list).
WEAK_TLS_VERSIONS = frozenset({"UNBOUNDED", "SSL3", "TLS1", "TLS1_1"})
CLIENT_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)


def _json_strings(obj) -> list[str]:
    """Every string key and value in a parsed JSON document."""
    out = []
    stack = [obj]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            out.extend(k for k in item if isinstance(k, str))
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str):
            out.append(item)
    return out


def _merge_stats(target: dict, source: dict) -> None:
    target["static_replacements"] += source.get("static_replacements", 0)
    target["ml_replacements"] += source.get("ml_replacements", 0)
    for pii, count in source.get("pii_types", {}).items():
        target["pii_types"][pii] = target["pii_types"].get(pii, 0) + count


def _new_stats() -> dict:
    return {"static_replacements": 0, "ml_replacements": 0, "pii_types": {}}


PROXY_AUTH_HEADER = "Proxy-Authorization"
PROXY_AUTHENTICATE_HEADER = "Proxy-Authenticate"
AUTH_REALM = 'Basic realm="bmdlp"'

LOOPBACK_NAMES = frozenset({"localhost", "ip6-localhost", "localhost.localdomain"})


def is_loopback_host(host: str) -> bool:
    """True when a listener on `host` can only be reached from this machine.

    An empty string is mitmproxy's "every interface". A name we cannot
    resolve to a literal is treated as routable: guessing in the permissive
    direction here would quietly re-open the relay this check exists to
    close.
    """
    candidate = (host or "").strip()
    if not candidate:
        return False
    if candidate.lower() in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def credential_matches(header_value: str, token: str) -> bool:
    """Constant-time comparison of a Proxy-Authorization value to the token.

    Accepts `Bearer <token>` and `Basic base64(user:<token>)`. Ordinary
    proxy clients -- curl --proxy-user, requests, browsers -- send the
    latter, so supporting only Bearer would make the proxy unusable by the
    tools people actually put in front of it.
    """
    if not token:
        return False

    def same(supplied: str) -> bool:
        # Bytes, not str: compare_digest raises TypeError on non-ASCII str,
        # and an exception escaping the CONNECT hook let the tunnel open.
        return hmac.compare_digest(
            supplied.encode("utf-8", "surrogateescape"),
            token.encode("utf-8", "surrogateescape"),
        )

    scheme, _, payload = (header_value or "").partition(" ")
    scheme = scheme.strip().lower()
    payload = payload.strip()
    if not payload:
        return False

    if scheme == "bearer":
        return same(payload)

    if scheme == "basic":
        try:
            decoded = base64.b64decode(payload, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return False
        _, separator, password = decoded.partition(":")
        if not separator:
            return False
        return same(password)

    return False


def start_metrics_server() -> None:
    """Start the Prometheus listener.

    Lives outside DLPAddon so constructing the addon has no side effects on
    the network -- wiring and request handling are separate concerns.
    """
    metrics_port = config.proxy.metrics_port
    metrics_host = config.proxy.metrics_host
    try:
        start_http_server(metrics_port, addr=metrics_host)
        logger.info(
            f"Prometheus metrics server started on {metrics_host}:{metrics_port}"
        )
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            logger.error(
                f"Failed to start Prometheus server on port {metrics_port}: "
                "Address already in use. Metrics won't be available."
            )
        else:
            logger.error(f"Failed to start Prometheus server: {e}")
    except Exception as e:
        logger.error(f"Failed to start Prometheus server: {e}")


def _error_body(code: str, message: str) -> bytes:
    return json.dumps({"error": {"message": message, "code": code}}).encode()


def _cors_headers(flow: http.HTTPFlow) -> dict:
    """Mirror the caller's Origin so a fetch/XHR from a web app can read the
    block response and show an error instead of failing with a CORS error."""
    headers = {"Cache-Control": "no-store"}
    origin = flow.request.headers.get("Origin", "") if flow.request else ""
    if origin and origin != "null":
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Vary"] = "Origin"
    return headers


def _block(flow: http.HTTPFlow, status: int, code: str, message: str) -> None:
    flow.response = http.Response.make(
        status, _error_body(code, message), {"Content-Type": "application/json", **_cors_headers(flow)}
    )


def _kill(flow) -> None:
    if flow.killable:
        flow.kill()


def _loggable_url(request: http.Request) -> str:
    """Scheme, host and path only: query keys and values never reach logs."""
    return f"{request.scheme}://{request.host}{request.path.split('?')[0]}"


def _host_header_mismatch(flow) -> bool:
    """The Host header (or HTTP/2 :authority) names a host other than the
    one the request is actually sent to. Policy and records use the real
    target, so a decoy Host header only serves to mislead."""
    mode = getattr(getattr(flow.client_conn, "proxy_mode", None), "type_name", "regular")
    if mode not in ("regular", "upstream"):
        return False
    req = flow.request
    claimed = req.host_header
    if not claimed:
        return False
    try:
        name, _port = parse_authority(claimed, check=True)
    except ValueError:
        return True
    return name.lower().rstrip(".") != (req.host or "").lower().rstrip(".")


class DLPAddon:
    def __init__(self, dlp_engine=None):
        self.dlp_engine = dlp_engine if dlp_engine is not None else DLPEngine()

        # Provisional: running() re-resolves this from the address mitmproxy
        # actually bound to, which the CLI can override.
        self.auth_token = config.proxy.auth_token
        self.trusted_networks = [
            ipaddress.ip_network(n) for n in (getattr(config.proxy, "trusted_networks", None) or [])
        ]
        self.allowed_upstreams = config.proxy.allowed_upstreams
        self.allow_internal_upstreams = config.proxy.allow_internal_upstreams
        self.scan_credential_headers = config.proxy.scan_credential_headers
        self.websocket_mode = getattr(config.proxy, "websocket_mode", "inspect")
        self.tls_decrypt = getattr(config.proxy, "tls_decrypt", None)
        self.tls_bypassed = 0
        # Server connections pinned to a vetted IP, by id -> requested address.
        self._pinned: dict[str, tuple] = {}
        # Client connections that presented a valid credential, typically on
        # CONNECT. Requests inside the tunnel carry no Proxy-Authorization,
        # so without this every HTTPS request was answered 407.
        self._authenticated_clients: set = set()
        self.unsafe_options: list[str] = []
        self.apply_bind_policy(config.proxy.host)
        logger.info("DLP Engine initialized")

    @staticmethod
    def warn_if_upstream_unverified(options) -> bool:
        """Log a warning when upstream certificate verification is off.

        The CLI warns too, but mitmdump can be driven directly -- the
        deployment guide does exactly that -- so check the option we are
        actually running with rather than trusting the launcher.
        """
        if options is None or not getattr(options, "ssl_insecure", False):
            return False

        logger.warning(
            "Upstream TLS certificate verification is DISABLED "
            "(mitmproxy option ssl_insecure). The proxy will accept any "
            "certificate the upstream presents, so redacted prompts can still "
            "be intercepted and altered in transit. To restore verification: "
            "drop --ssl-insecure if you launch mitmdump directly, or unset "
            "proxy.upstream_insecure if you start via the bmdlp CLI."
        )
        return True

    def apply_tls_policy(self, options) -> None:
        """Restrict client-side TLS 1.2 to forward-secret AEAD suites.

        OpenSSL's default list still offers static-RSA and CBC-SHA1 suites
        to clients. An operator-supplied ciphers_client is left alone.
        """
        if options is not None and not getattr(options, "ciphers_client", None):
            options.update(ciphers_client=CLIENT_CIPHERS)

    def check_unsafe_options(self, options) -> list[str]:
        """Refuse to relay when mitmproxy is told to forward uninspected data.

        Streamed bodies are forwarded before the request hook sees them, and
        ignored / TCP / UDP hosts are relayed as raw bytes that never reach
        this addon. Either silently turns the DLP proxy into a plain relay.
        """
        reasons = []
        if options is not None:
            if getattr(options, "stream_large_bodies", None):
                reasons.append("stream_large_bodies")
            for name in ("ignore_hosts", "allow_hosts", "tcp_hosts", "udp_hosts"):
                if getattr(options, name, None):
                    reasons.append(name)
            for name in ("tls_version_client_min", "tls_version_server_min"):
                if getattr(options, name, "TLS1_2") in WEAK_TLS_VERSIONS:
                    reasons.append(name)

        self.unsafe_options = reasons
        if reasons:
            logger.critical(
                "Refusing to relay: mitmproxy option(s) "
                f"{', '.join(reasons)} would forward traffic without DLP "
                "inspection. Unset them to start the proxy."
            )
        return reasons

    def apply_bind_policy(self, listen_host: str) -> None:
        """Decide whether to demand credentials, or refuse to relay at all.

        The proxy performs no authorisation of its own, so an
        unauthenticated listener on a routable interface is an open relay:
        anything that can reach the port can make the proxy fetch arbitrary
        upstreams on its behalf. Rather than assume the operator intended
        that, refuse the traffic and say why.

        The refusal is logged at CRITICAL, which mitmproxy treats as fatal
        when it happens during startup -- so in practice the process exits
        rather than listening at all. `deny_all` is the belt to that
        braces: if the addon is driven some other way, every request is
        answered 403 instead of relayed.
        """
        self.listen_host = listen_host
        self.auth_required = bool(self.auth_token)
        self.deny_all = False

        if self.auth_token:
            return

        if is_loopback_host(listen_host):
            logger.warning(
                "No proxy.auth_token is set, so callers are not "
                f"authenticated. Tolerated only because the proxy is bound to "
                f"{listen_host!r}, reachable from this machine alone. Set "
                "proxy.auth_token (BMDLP_PROXY__AUTH_TOKEN) before binding "
                "anywhere else."
            )
            return

        if self.trusted_networks:
            # Clients outside these networks are refused (there is no token
            # they could present).
            self.auth_required = True
            logger.info(
                "No proxy.auth_token is set; only clients in "
                f"{', '.join(map(str, self.trusted_networks))} may use the proxy."
            )
            return

        self.deny_all = True
        logger.critical(
            f"Refusing to relay: bound to {listen_host or 'every interface'!r} "
            "with no proxy.auth_token set, which would be an open proxy for "
            "anything that can reach this port. Set proxy.auth_token "
            "(BMDLP_PROXY__AUTH_TOKEN), or bind proxy.host to loopback."
        )

    def is_trusted_client(self, flow) -> bool:
        """True if the caller's address is in proxy.trusted_networks."""
        if not self.trusted_networks:
            return False
        try:
            ip = ipaddress.ip_address(flow.client_conn.peername[0].split("%", 1)[0])
        except (AttributeError, TypeError, IndexError, ValueError):
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        # The proxy machine itself is always included.
        return ip.is_loopback or any(ip in net for net in self.trusted_networks)

    @staticmethod
    def _client_id(flow):
        return getattr(getattr(flow, "client_conn", None), "id", None)

    def is_authenticated(self, flow: http.HTTPFlow) -> bool:
        """True if the caller may use the proxy. Has no side effects."""
        if self.deny_all or self.unsafe_options:
            return False
        if not self.auth_required or self.is_trusted_client(flow):
            return True
        supplied = flow.request.headers.get(PROXY_AUTH_HEADER, "")
        if credential_matches(supplied, self.auth_token):
            return True
        client_id = self._client_id(flow)
        return client_id is not None and client_id in self._authenticated_clients

    def reject_unauthenticated(self, flow: http.HTTPFlow) -> bool:
        """Answer the flow ourselves if the caller may not use the proxy.

        Returns True when the flow has been answered and must not be
        forwarded.
        """
        if self.unsafe_options:
            _block(
                flow,
                403,
                "proxy_misconfigured",
                "Proxy refuses to relay: mitmproxy options "
                f"{', '.join(self.unsafe_options)} bypass DLP inspection",
            )
            return True

        if self.deny_all:
            flow.response = http.Response.make(
                403,
                b'{"error": {"message": "Proxy refuses to relay: no '
                b'auth_token configured for a non-loopback listener", '
                b'"code": "proxy_misconfigured"}}',
                {"Content-Type": "application/json"},
            )
            return True

        if not self.auth_required:
            return False

        if self.is_trusted_client(flow):
            return False

        if not self.auth_token:
            _block(flow, 403, "proxy_client_not_allowed",
                   "This computer isn't allowed to use the DLP proxy (not in proxy.trusted_networks)")
            return True

        supplied = flow.request.headers.get(PROXY_AUTH_HEADER, "")
        if credential_matches(supplied, self.auth_token):
            client_id = self._client_id(flow)
            if client_id is not None:
                self._authenticated_clients.add(client_id)
            # Never forward our own credential to the upstream.
            if PROXY_AUTH_HEADER in flow.request.headers:
                del flow.request.headers[PROXY_AUTH_HEADER]
            return False

        client_id = self._client_id(flow)
        if client_id is not None and client_id in self._authenticated_clients:
            return False

        flow.response = http.Response.make(
            407,
            b'{"error": {"message": "Proxy authentication required", '
            b'"code": "proxy_auth_required"}}',
            {
                "Content-Type": "application/json",
                PROXY_AUTHENTICATE_HEADER: AUTH_REALM,
            },
        )
        return True

    def client_disconnected(self, client):
        self._authenticated_clients.discard(getattr(client, "id", None))

    async def http_connect(self, flow: http.HTTPFlow):
        """Authorise the CONNECT before the tunnel exists.

        Checking only in request() would let an unauthenticated caller open
        the tunnel first and be refused per-request afterwards. An exception
        escaping this hook makes mitmproxy open the tunnel anyway, so any
        failure refuses it.
        """
        try:
            if self.reject_unauthenticated(flow):
                return
            refusal = await self._destination_refusal(flow.request.host, "connect")
            if refusal is not None:
                _block(flow, *refusal)
        except Exception as e:
            logger.error("Error authorising CONNECT; refusing it", extra={"error": str(e)})
            _block(flow, 403, "dlp_blocked", "DLP Policy Violation")

    async def _destination_refusal(self, host: str, request_id: str):
        """(status, code, message) if requests may not go to `host`."""
        host = (host or "").lower().rstrip(".")
        if self.allowed_upstreams is not None and not _host_matches(
            host, self.allowed_upstreams
        ):
            return (
                403,
                "upstream_not_allowed",
                "Upstream host is not in proxy.allowed_upstreams",
            )
        # The host name is itself sent out (DNS, SNI, Host), so it is a
        # channel for data like any other field.
        names = {host}
        try:
            names.add(host.encode("ascii").decode("idna"))
        except (UnicodeError, ValueError):
            pass
        for name in names:
            for text in (name, deep_inspect.deobfuscate(name)):
                red, _ = await self.dlp_engine.redact(text, request_id, use_ml=False)
                if red != text:
                    return (
                        403,
                        "sensitive_hostname",
                        "Upstream host name contains sensitive data",
                    )
        return None

    async def server_connect(self, data):
        """Refuse upstream connections to internal addresses (SSRF).

        Without this, anyone holding the proxy token can reach the metrics
        port, Vault, cloud metadata (169.254.169.254) or the Docker host
        through the proxy. Host names explicitly listed in
        proxy.allowed_upstreams are trusted as configured.
        """
        if self.allow_internal_upstreams:
            return
        server = data.server
        if not server.address:
            return
        host, port = server.address[0], server.address[1]
        if self.allowed_upstreams is not None and _host_matches(
            str(host), self.allowed_upstreams
        ):
            return
        try:
            addresses = [ipaddress.ip_address(str(host).strip("[]"))]
            literal = True
        except ValueError:
            literal = False
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(
                    host, port, type=socket.SOCK_STREAM
                )
            except OSError:
                return  # Unresolvable: the connection attempt fails anyway.
            addresses = [
                ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos
            ]
        if not addresses or any(_is_internal_address(ip) for ip in addresses):
            logger.warning(
                "Blocked upstream connection to an internal address",
                extra={"host": str(host), "port": port},
            )
            server.error = (
                "Upstream resolves to an internal address; set "
                "proxy.allow_internal_upstreams or list it in "
                "proxy.allowed_upstreams to permit it"
            )
            return
        if not literal:
            # Connect to the address just vetted. Resolving again at connect
            # time would let a short-TTL record switch to an internal address
            # (DNS rebinding). The name is restored once connected, so SNI,
            # certificate checks and connection reuse still use it.
            self._pinned[server.id] = server.address
            server.address = (str(addresses[0]), port)

    def _unpin(self, data) -> None:
        original = self._pinned.pop(data.server.id, None)
        if original is not None:
            # Server.__setattr__ refuses address changes once the socket is
            # open. The socket already targets the vetted IP (kept in
            # peername); only the logical name used for SNI, certificate
            # checks, the inner request host and connection reuse is restored.
            object.__setattr__(data.server, "address", original)

    def server_connected(self, data):
        self._unpin(data)

    def server_connect_error(self, data):
        self._unpin(data)

    def running(self):
        try:
            options = ctx.options
        except Exception:
            # Not running under a mitmproxy master (unit tests, imports).
            options = None
        self.warn_if_upstream_unverified(options)
        if options is not None:
            # listen_host is the address actually bound; the CLI can override
            # config.proxy.host, so the runtime value is the authority.
            self.apply_bind_policy(getattr(options, "listen_host", "") or "")
            self.check_unsafe_options(options)
            self.apply_tls_policy(options)
        self.dlp_engine.start_workers()

    def requestheaders(self, flow: http.HTTPFlow):
        # A streamed body is forwarded before request() runs, uninspected.
        # Runs after mitmproxy's own stream_large_bodies decision, so this
        # wins even if the option is switched on at runtime.
        if flow.request.stream:
            flow.request.stream = False

    # WebSocket frames and raw TCP/UDP are relayed without ever reaching
    # request(), so they are cut rather than forwarded uninspected. The base
    # addon cannot inspect frames, so websocket_mode "inspect" is treated as
    # "block" here; the dual addon overrides these hooks to inspect messages.
    def _websocket_upgrade_allowed(self) -> bool:
        return self.websocket_mode == "allow"

    def websocket_start(self, flow):
        if self._websocket_upgrade_allowed():
            return
        logger.warning("Killed WebSocket connection: not inspectable by DLP")
        _kill(flow)

    def websocket_message(self, flow):
        if self._websocket_upgrade_allowed():
            return
        _kill(flow)

    # ------------------------------------------------------ selective TLS

    def tls_bypass_reason(self, host: str) -> str | None:
        """Why a TLS connection to `host` should not be decrypted, or None.

        Bypassed connections are relayed as opaque TCP: nothing in them is
        inspected, so only list hosts that must not be intercepted (banking,
        health, certificate-pinned apps)."""
        tls = self.tls_decrypt
        host = (host or "").lower().rstrip(".")
        if tls is None or not host:
            return None
        if _tls_host_listed(host, tls.bypass_hosts):
            return "bypass_host"
        if tls.mode == "selective":
            from src.dual.apps import classify as classify_app

            category = classify_app(host)[1]
            category = "unknown" if category == "other" else category
            if category not in {c.lower() for c in tls.decrypt_categories}:
                return f"category:{category}"
        return None

    def tls_clienthello(self, data):
        # Decided by the authorised CONNECT target, which is where the raw
        # bytes of a bypassed connection go. The SNI is client-chosen: one
        # that names a different host is never trusted to skip inspection.
        try:
            sni = (data.client_hello.sni or "").lower().rstrip(".")
            address = data.context.server.address
            host = str(address[0]).lower().rstrip(".") if address else ""
        except AttributeError:
            return
        if sni and sni != host:
            return
        reason = self.tls_bypass_reason(host)
        if reason is None:
            return
        data.ignore_connection = True
        self.tls_bypassed += 1
        self.on_tls_bypass(host, reason)

    def on_tls_bypass(self, host: str, reason: str) -> None:
        logger.info("TLS not decrypted (bypass)", extra={"host": host, "reason": reason})

    def tcp_start(self, flow):
        logger.warning("Killed raw TCP connection: not inspectable by DLP")
        _kill(flow)

    def udp_start(self, flow):
        logger.warning("Killed UDP connection: not inspectable by DLP")
        _kill(flow)

    @staticmethod
    def _is_health_probe(flow: http.HTTPFlow) -> bool:
        req = flow.request
        if req.method != "GET" or req.path.split("?")[0] != "/_health":
            return False
        host = (req.host or "").lower()
        return host in HEALTH_HOSTS or is_loopback_host(host)

    def _answer_health(self, flow: http.HTTPFlow) -> None:
        """Health probe. Reports the subsystems that fail quietly -- term
        staleness, circuit breaker, worker liveness -- but only to callers
        that could use the proxy anyway; others get the bare status."""
        healthy, details = self.dlp_engine.health_report()
        payload = {"status": "ok" if healthy else "unhealthy"}
        if self.is_authenticated(flow):
            payload["version"] = BMDLP_VERSION
            payload["details"] = details
        flow.response = http.Response.make(
            200 if healthy else 503,
            json.dumps(payload).encode(),
            {"Content-Type": "application/json"},
        )

    async def request(self, flow: http.HTTPFlow):
        # mitmproxy logs an exception escaping an addon hook and then
        # forwards the flow as-is, so anything unexpected here must block.
        try:
            await self._handle_request(flow)
        except Exception as e:
            logger.error(
                "Unhandled error inspecting request; blocking it",
                extra={
                    "error": str(e),
                    "request_id": _safe_request_id(
                        flow.request.headers.get("X-Request-ID")
                    )
                    or "unknown",
                },
            )
            _block(flow, 500, "dlp_blocked", "DLP Policy Violation")

    async def _handle_request(self, flow: http.HTTPFlow):
        # Redact the outgoing request: client -> proxy -> LLM endpoint.
        request_id = self._correlation_id(flow)

        # Exempt from authentication so container health checks work, but
        # only on the proxy's own host names, and it says little to
        # unauthenticated callers.
        if self._is_health_probe(flow):
            self._answer_health(flow)
            return

        # Authorise the caller before doing anything on its behalf.
        if self.reject_unauthenticated(flow):
            return

        red_id, _ = await self.dlp_engine.redact(request_id, request_id, use_ml=False)
        if red_id != request_id:
            request_id = os.urandom(16).hex()
            flow.request.headers["X-Request-ID"] = request_id

        refusal = await self._destination_refusal(flow.request.host, request_id)
        if refusal is not None:
            _block(flow, *refusal)
            return

        if _host_header_mismatch(flow):
            _block(flow, 400, "host_mismatch", "Host header does not match the request target")
            return

        # Counted before the inspection gate below: a request with neither a
        # body nor a query string used to pass through completely
        # untelemetered, so traffic dashboards silently undercounted.
        FLOWS_SEEN_TOTAL.inc()

        refusal = self._transport_refusal(flow)
        if refusal is not None:
            _block(flow, *refusal)
            return

        content, ok = self._load_request_body(flow, request_id)
        if not ok:
            return

        content_type = flow.request.headers.get("Content-Type", "")
        inspect_body = bool(content) and not (
            _is_binary_content_type(content_type) and _looks_binary(content)
        )
        # The query string is scanned on every method: a plain
        # GET /v1/completions?prompt=<secret> used to sail straight through.
        inspect_query = bool(flow.request.query)

        # Await the redaction so it happens BEFORE forwarding. This makes
        # the proxy blocking for the duration of the analysis.
        await self.process_request(
            flow,
            inspect_body=inspect_body,
            inspect_query=inspect_query,
            inspect_metadata=True,
        )

    @staticmethod
    def _correlation_id(flow: http.HTTPFlow) -> str:
        """Correlation ID: forwarded and logged, so only a plain identifier
        is kept; anything else is replaced with one of our own."""
        request_id = _safe_request_id(flow.request.headers.get("X-Request-ID"))
        if request_id is None:
            request_id = os.urandom(16).hex()
            flow.request.headers["X-Request-ID"] = request_id
        return request_id

    def _transport_refusal(self, flow: http.HTTPFlow) -> tuple | None:
        """(status, code, message) for request framing the DLP can't inspect."""
        if "websocket" in flow.request.headers.get("Upgrade", "").lower() and not self._websocket_upgrade_allowed():
            return 403, "websocket_blocked", "WebSocket traffic cannot be inspected by the DLP proxy"
        if flow.request.stream:
            return 413, "request_streamed", "Streamed request bodies are not allowed"
        encoding = flow.request.headers.get("Content-Encoding", "").strip().lower()
        if encoding not in SUPPORTED_CONTENT_ENCODINGS:
            return 415, "unsupported_content_encoding", f"Unsupported Content-Encoding: {encoding}"
        return None

    @staticmethod
    def _load_request_body(flow: http.HTTPFlow, request_id: str) -> tuple[bytes | None, bool]:
        """(whole decoded body, ok); not ok means flow.response refuses it.
        Raises on a corrupt body for a supported encoding; request() turns
        that into a block."""
        encoding = flow.request.headers.get("Content-Encoding", "").strip().lower()
        content = flow.request.content
        try:
            whole = _whole_body(flow.request.raw_content or b"", encoding, MAX_BODY_BYTES)
        except (ValueError, zlib.error):
            _block(flow, 415, "corrupt_content_encoding", "The compressed body has data after its end")
            return None, False
        if whole is not None and whole != content:
            # mitmproxy decodes only the first gzip member; an upstream reads
            # them all. Forwarded as one member, so it reads what was inspected.
            content = whole
            if len(whole) <= MAX_BODY_BYTES:
                flow.request.content = whole

        # Request Buffering Limit
        if content and len(content) > MAX_BODY_BYTES:
            logger.warning(
                "Request too large",
                extra={"request_id": request_id, "size": len(content)},
            )
            flow.response = http.Response.make(
                413,
                b'{"error": {"message": "Request Entity Too Large", '
                b'"code": "request_too_large"}}',
                {"Content-Type": "application/json"},
            )
            return None, False
        return content, True

    async def _redact_scalar(self, value, stats: dict, request_id: str):
        """Redact a JSON string or number; other scalars pass through."""
        if isinstance(value, str):
            red, s = await self.dlp_engine.redact(value, request_id)
            _merge_stats(stats, s)
            return red
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            # A card or phone number sent as a JSON number is still the same
            # data; replace it with the redaction string if it matches.
            text = json.dumps(value)
            red, s = await self.dlp_engine.redact(text, request_id)
            _merge_stats(stats, s)
            return value if red == text else red
        return value

    async def _redact_json_tree(self, obj, stats: dict, request_id: str):
        if isinstance(obj, dict):
            # Keys are data too: tool-call arguments and custom payloads put
            # free text in them. Rebuilt rather than mutated in place.
            out = {}
            for k, v in obj.items():
                new_key = await self._redact_scalar(k, stats, request_id)
                if new_key in out:
                    n = 2
                    while f"{new_key}_{n}" in out:
                        n += 1
                    new_key = f"{new_key}_{n}"
                out[new_key] = await self._redact_json_tree(v, stats, request_id)
            return out
        if isinstance(obj, list):
            for i, v in enumerate(obj):
                obj[i] = await self._redact_json_tree(v, stats, request_id)
            return obj
        return await self._redact_scalar(obj, stats, request_id)

    async def _redact_body(
        self, flow: http.HTTPFlow, stats: dict, request_id: str
    ) -> bool:
        """Redact the request body in place. Returns True if it changed."""
        content = flow.request.content
        if not content:
            return False

        content_type = flow.request.headers.get("Content-Type", "")

        wide = _wide_json_encoding(content)
        if wide is not None and await self._check_wide(
            content, wide, stats, request_id
        ):
            return False

        mime, _ = _parse_content_type(content_type)
        boundary = (
            _multipart_boundary(content_type) if mime.startswith("multipart/") else None
        )
        if boundary:
            return await self._redact_multipart(flow, boundary, stats, request_id)

        content_str, charset = _decode_body(content, content_type)
        original_str = content_str

        if _is_json_media_type(mime):
            # A raw-text scan of JSON misses \uXXXX escapes, and lenient
            # upstream parsers accept a BOM or trailing data, so anything
            # that does not parse cleanly is refused rather than guessed at.
            try:
                data = json.loads(content_str.removeprefix("\ufeff"))
            except json.JSONDecodeError as exc:
                raise UninspectableRequest(
                    400, "invalid_json", "Body is declared as JSON but is not valid JSON"
                ) from exc
            ensure_ascii = charset == "ascii"
            original_json = json.dumps(data, ensure_ascii=ensure_ascii)
            redacted_content = json.dumps(
                await self._redact_json_tree(data, stats, request_id),
                ensure_ascii=ensure_ascii,
            )
            if redacted_content == original_json:
                # Nothing found: forward the original bytes untouched.
                redacted_content = content_str
        else:
            if mime == "application/x-www-form-urlencoded":
                # Percent-encoding hides terms from the raw scan.
                content_str = await self._redact_form(content_str, stats, request_id)
            content_str = await self._redact_embedded_json(
                content_str, stats, request_id
            )
            redacted_content, s = await self.dlp_engine.redact(content_str, request_id)
            _merge_stats(stats, s)

        TOKEN_USAGE_TOTAL.labels(direction="input").inc(len(original_str) / 4)

        if redacted_content == original_str:
            TOKEN_USAGE_TOTAL.labels(direction="output").inc(len(original_str) / 4)
            return False

        # Encoded in the charset it was read in, so the bytes forwarded are
        # exactly what was inspected (re-compressed per Content-Encoding).
        flow.request.content = redacted_content.encode(charset)
        TOKEN_USAGE_TOTAL.labels(direction="output").inc(len(redacted_content) / 4)
        return True

    async def _redact_multipart(
        self, flow: http.HTTPFlow, boundary: bytes, stats: dict, request_id: str
    ) -> bool:
        """Redact a multipart body part by part. Returns True if it changed.

        A whole-body scan let ML rewrite the part headers themselves
        (`Content-Disposition` was taken for an entity), corrupting the
        upload, and read every part as one charset. Part headers get the
        keyword stage; UTF-8 part bodies the full engine; anything else is
        left to the residual check, which decodes each part as its
        recipient would.
        """
        content = flow.request.content
        new_content = await self._redact_multipart_params(
            content, boundary, stats, request_id
        )
        delimiter = b"--" + boundary
        pieces = new_content.split(delimiter)
        for i, piece in enumerate(pieces):
            if i == 0 or piece.startswith(b"--"):
                # Preamble, or the close delimiter and epilogue: free text.
                head, body = b"", piece
            else:
                end = piece.find(b"\r\n\r\n")
                if end == -1:
                    continue
                head, body = piece[: end + 4], piece[end + 4 :]
            head_text = head.decode("utf-8", "surrogateescape")
            red_head, s = await self.dlp_engine.redact(
                head_text, request_id, use_ml=False
            )
            _merge_stats(stats, s)
            try:
                body_text = body.decode("utf-8")
            except UnicodeDecodeError:
                red_body = None
            else:
                red_body, s = await self.dlp_engine.redact(body_text, request_id)
                _merge_stats(stats, s)
                TOKEN_USAGE_TOTAL.labels(direction="input").inc(len(body_text) / 4)
                TOKEN_USAGE_TOTAL.labels(direction="output").inc(len(red_body) / 4)
            if red_head != head_text or (red_body is not None and red_body != body_text):
                pieces[i] = red_head.encode("utf-8", "surrogateescape") + (
                    body if red_body is None else red_body.encode("utf-8")
                )
        new_content = delimiter.join(pieces)
        if new_content == content:
            return False
        flow.request.content = new_content
        return True

    async def _check_wide(
        self, content: bytes, wide: str, stats: dict, request_id: str
    ) -> bool:
        """Inspect a body that sniffs as UTF-16/32 JSON the way the upstream
        would read it; it cannot be rewritten in place, so a hit refuses it.

        Returns True when it really is wide JSON and inspection is complete.
        Decoded strictly: a NUL-prefixed UTF-8 body only looks wide, and is
        then redacted as the UTF-8 it really is by the caller.
        """
        try:
            text = content.decode(wide)
        except UnicodeDecodeError:
            return False
        redacted, s = await self.dlp_engine.redact(text, request_id)
        _merge_stats(stats, s)
        if redacted != text:
            raise UninspectableRequest(
                415,
                "unsupported_charset",
                "Body is UTF-16/32 encoded and contains sensitive data; "
                "send it as UTF-8",
            )
        try:
            json.loads(text)
        except ValueError:
            return False
        return True

    async def _redact_form(self, text: str, stats: dict, request_id: str) -> str:
        """Redact decoded form keys and values; re-encode only on a change."""
        pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
        changed = False
        out = []
        for key, value in pairs:
            red_key, s = await self.dlp_engine.redact(key, request_id)
            _merge_stats(stats, s)
            red_value, s = await self.dlp_engine.redact(value, request_id)
            _merge_stats(stats, s)
            changed = changed or red_key != key or red_value != value
            out.append((red_key, red_value))
        return urllib.parse.urlencode(out) if changed else text

    async def _redact_embedded_json(
        self, text: str, stats: dict, request_id: str
    ) -> str:
        """JSON sent under another media type is still parsed by many
        upstreams, \\uXXXX escapes and all. Redact it as JSON when it is
        JSON; refuse it when it is JSON followed by other data, which cannot
        be rewritten faithfully."""
        stripped = text.lstrip("\ufeff \t\r\n")
        if stripped[:1] not in ("{", "["):
            return text
        try:
            data, end = json.JSONDecoder().raw_decode(stripped)
        except ValueError:
            return text
        original_json = json.dumps(data, ensure_ascii=False)
        tree_stats = _new_stats()
        redacted = json.dumps(
            await self._redact_json_tree(data, tree_stats, request_id),
            ensure_ascii=False,
        )
        if redacted == original_json:
            return text
        if stripped[end:].strip():
            raise UninspectableRequest(*SENSITIVE_RESIDUE)
        _merge_stats(stats, tree_stats)
        return redacted

    async def _redact_query(
        self, flow: http.HTTPFlow, stats: dict, request_id: str
    ) -> bool:
        """Redact query-string keys and values in place. Returns True if any
        changed."""
        items = list(flow.request.query.items(multi=True))
        if not items:
            return False

        changed = False
        redacted_items = []
        for key, value in items:
            red_key, s = await self.dlp_engine.redact(key, request_id)
            _merge_stats(stats, s)
            red_value, s = await self.dlp_engine.redact(value, request_id)
            _merge_stats(stats, s)
            changed = changed or red_key != key or red_value != value
            redacted_items.append((red_key, red_value))

        # Query values are sent upstream just like the body, so they count
        # towards the token estimate too -- otherwise a prompt passed as a
        # query parameter is redacted but never measured.
        TOKEN_USAGE_TOTAL.labels(direction="input").inc(
            sum(len(k) + len(v) for k, v in items) / 4
        )
        TOKEN_USAGE_TOTAL.labels(direction="output").inc(
            sum(len(k) + len(v) for k, v in redacted_items) / 4
        )

        if changed:
            flow.request.query = redacted_items
        return changed

    async def _redact_path(
        self, flow: http.HTTPFlow, stats: dict, request_id: str
    ) -> bool:
        """Redact URL path segments with the keyword stage. Returns True if
        any changed. ML is skipped: model names and IDs in paths (dates,
        version suffixes) are routinely mistaken for PII."""
        path, sep, query = flow.request.path.partition("?")
        if not path.startswith("/"):
            return False

        changed = False
        segments = []
        for segment in path.split("/"):
            if not segment:
                segments.append(segment)
                continue
            plain = urllib.parse.unquote(segment)
            red, s = await self.dlp_engine.redact(plain, request_id, use_ml=False)
            _merge_stats(stats, s)
            if red != plain:
                changed = True
                segments.append(urllib.parse.quote(red, safe=""))
            else:
                segments.append(segment)

        if changed:
            flow.request.path = "/".join(segments) + sep + query
        return changed

    async def _redact_headers(
        self, flow: http.HTTPFlow, stats: dict, request_id: str
    ) -> bool:
        """Redact request header names and values with the keyword stage.
        Returns True if any changed. ML is skipped: version and date headers
        such as `anthropic-version: 2023-06-01` would otherwise be rewritten."""
        headers = flow.request.headers
        changed = False
        renamed: dict[str, str] = {}
        fields = []
        for raw_name, raw_value in headers.fields:
            name = raw_name.decode("utf-8", "surrogateescape")
            lname = name.lower()
            if lname in CREDENTIAL_HEADERS:
                if self.scan_credential_headers and lname != "proxy-authorization":
                    texts = _credential_texts(
                        raw_value.decode("utf-8", "surrogateescape")
                    )
                    if await self._any_hit(texts, request_id):
                        raise UninspectableRequest(*SENSITIVE_RESIDUE)
                fields.append((raw_name, raw_value))
                continue
            value = raw_value.decode("utf-8", "surrogateescape")
            if lname in PROTOCOL_HEADERS:
                red_value, s = await self.dlp_engine.redact(
                    value, request_id, use_ml=False
                )
                if red_value != value:
                    _merge_stats(stats, s)
                    raise UninspectableRequest(*SENSITIVE_RESIDUE)
                fields.append((raw_name, raw_value))
                continue

            red_name, s = await self.dlp_engine.redact(name, request_id, use_ml=False)
            _merge_stats(stats, s)
            red_value, s = await self.dlp_engine.redact(
                value, request_id, use_ml=False
            )
            _merge_stats(stats, s)

            if red_name != name:
                key = name.lower()
                if key not in renamed:
                    n = len(renamed) + 1
                    renamed[key] = REDACTED_HEADER_NAME + (f"-{n}" if n > 1 else "")
                red_name = renamed[key]
            if red_name == name and red_value == value:
                fields.append((raw_name, raw_value))
                continue
            changed = True
            fields.append(
                (
                    red_name.encode("utf-8", "surrogateescape"),
                    red_value.encode("utf-8", "surrogateescape"),
                )
            )
        if changed:
            headers.fields = tuple(fields)
        return changed

    async def _redact_multipart_params(
        self, content: bytes, boundary: bytes, stats: dict, request_id: str
    ) -> bytes:
        """Redact the decoded `name` / `filename` / `filename*` parameters of
        each part's Content-Disposition. Returns the (possibly) new body.

        Part bodies are left to the whole-body scan that follows; this only
        closes the gap where an encoded parameter hides from that scan.
        """
        delimiter = b"--" + boundary
        parts = content.split(delimiter)
        changed = False
        for i in range(1, len(parts)):
            part = parts[i]
            end = part.find(b"\r\n\r\n")
            if end == -1:
                continue
            head = part[:end].decode("utf-8", "surrogateescape")
            pieces = []
            last = 0
            for m in _DISPOSITION_PARAM.finditer(head):
                line_start = head.rfind("\n", 0, m.start()) + 1
                if not head[line_start:].lower().startswith("content-disposition:"):
                    continue
                prefix, param, eq, raw = m.groups()
                plain = _decode_disposition_value(param, raw)
                red, s = await self.dlp_engine.redact(plain, request_id)
                _merge_stats(stats, s)
                if red == plain:
                    continue
                pieces.append(head[last : m.start()])
                pieces.append(prefix + param + eq + _encode_disposition_value(param, red))
                last = m.end()
            if pieces:
                pieces.append(head[last:])
                parts[i] = "".join(pieces).encode("utf-8", "surrogateescape") + part[end:]
                changed = True
        return delimiter.join(parts) if changed else content

    async def _hit(self, text: str, request_id: str, use_ml: bool = False) -> bool:
        """True if detection would change `text`."""
        if not text:
            return False
        red, _ = await self.dlp_engine.redact(text, request_id, use_ml=use_ml)
        return red != text

    async def _any_hit(self, texts, request_id: str) -> bool:
        """Keyword stage over each text as sent and as a reader decodes it."""
        for text in texts:
            if await self._hit(text, request_id) or await self._evasion_hit(
                deep_inspect.deobfuscate(text), request_id
            ):
                return True
        return False

    async def _evasion_hit(self, plain: str, request_id: str) -> bool:
        """Keyword stage over decoded text and its trivially reversible
        disguises (spaced letters, hex, reversed, ROT13)."""
        if await self._hit(plain, request_id):
            return True
        for variant in deep_inspect.evasion_variants(plain):
            if await self._hit(variant, request_id):
                return True
        return False

    async def _extracted_hit(self, data: bytes, budget, request_id: str) -> bool:
        for text, ml in deep_inspect.extract(data, budget):
            if await self._hit(text, request_id, use_ml=ml):
                return True
        return False

    def _residual_metadata(self, req) -> list[str]:
        """Path, query, headers and trailers as text, credentials excluded
        unless `scan_credential_headers` is on."""
        metadata = [req.path.partition("?")[0]]
        for key, value in req.query.items(multi=True):
            metadata += [key, value]
        for raw_name, raw_value in req.headers.fields:
            lname = raw_name.decode("latin-1").lower()
            if lname not in CREDENTIAL_HEADERS:
                metadata += [raw_name, raw_value]
            elif self.scan_credential_headers and lname != "proxy-authorization":
                metadata += _credential_texts(
                    raw_value.decode("utf-8", "surrogateescape")
                )
        # HTTP/2 trailers are forwarded after the body and never rewritten.
        if req.trailers:
            for raw_name, raw_value in req.trailers.fields:
                metadata += [raw_name, raw_value]
        return [
            m.decode("utf-8", "surrogateescape") if isinstance(m, bytes) else m
            for m in metadata
        ]

    async def _residual_check(
        self, flow: http.HTTPFlow, request_id: str, body_skipped: bool
    ) -> None:
        """Raise if what will be forwarded still carries a term in a form the
        redaction above could not see or rewrite: escaped, encoded,
        compressed, in a multipart part's own charset, in trailers, or in a
        body skipped as binary."""
        req = flow.request
        metadata = self._residual_metadata(req)
        if await self._any_hit(metadata, request_id):
            raise UninspectableRequest(*SENSITIVE_RESIDUE)
        for value in req.query.values(multi=True):
            if await self._ml_hidden_hit(value, request_id):
                raise UninspectableRequest(*SENSITIVE_RESIDUE)
        # base64 / base64url in the path, query or headers, as in the body.
        # Whole query values and path segments are also tried below the
        # 20-character floor used for free text, so short terms are covered.
        budget = deep_inspect.Budget()
        payloads = deep_inspect.base64_payloads("\n".join(metadata))
        for value in _short_base64_candidates(req):
            payloads += deep_inspect.base64_payloads_exact(value)
        for payload in payloads:
            for inner, _ml in deep_inspect.extract(payload, budget):
                if await self._hit(inner, request_id, use_ml=False):
                    raise UninspectableRequest(*SENSITIVE_RESIDUE)

        content = req.content
        if not content:
            return
        if body_skipped:
            found = await self._extracted_hit(content, budget, request_id)
        else:
            found = await self._residual_body(
                content, budget, request_id
            ) or await self._residual_multipart(
                content, req.headers.get("Content-Type", ""), budget, request_id
            )
        if found:
            raise UninspectableRequest(*SENSITIVE_RESIDUE)

    async def _residual_body(self, content: bytes, budget, request_id: str) -> bool:
        """Escaped, entity-encoded, invisible-character-split or base64
        terms anywhere in the body, JSON string escapes included."""
        text = content.decode("utf-8", "replace")
        surfaces = [text]
        stripped = text.lstrip("\ufeff \t\r\n")
        if stripped[:1] in ("{", "["):
            try:
                data, _ = json.JSONDecoder().raw_decode(stripped)
            except ValueError:
                pass
            else:
                surfaces.append("\n".join(_json_strings(data)))
        for surface in surfaces:
            if await self._evasion_hit(
                deep_inspect.deobfuscate(surface), request_id
            ) or await self._ml_hidden_hit(surface, request_id):
                return True
            decoded_texts = []
            for payload in deep_inspect.base64_payloads(surface):
                for inner, ml in deep_inspect.extract(payload, budget):
                    if await self._hit(inner, request_id):
                        return True
                    if ml:
                        decoded_texts.append(inner)
            # One ML pass over all decoded text rather than one per token.
            if decoded_texts and await self._hit(
                "\n".join(decoded_texts), request_id, use_ml=True
            ):
                return True
        return False

    async def _ml_hidden_hit(self, text: str, request_id: str) -> bool:
        """ML over `text` as a reader decodes it (percent / entity escapes,
        full-width forms, zero-width splits). Only entities that the ML pass
        over the text as sent did not also find count, so obfuscation, not
        model noise from the different input, is what gets refused."""
        plain = deep_inspect.deobfuscate(text)
        if plain == text:
            return False
        red_plain, _ = await self.dlp_engine.redact(plain, request_id)
        if red_plain == plain:
            return False
        red_text, _ = await self.dlp_engine.redact(text, request_id)
        return red_plain != deep_inspect.deobfuscate(red_text)

    async def _residual_multipart(
        self, content: bytes, content_type: str, budget, request_id: str
    ) -> bool:
        """Parts in their own transfer encoding, charset or container."""
        mime, _ = _parse_content_type(content_type)
        if not mime.startswith("multipart/"):
            return False
        boundary = _multipart_boundary(content_type)
        if not boundary:
            return False
        try:
            content.decode("utf-8")
            latin1_fallback = False
        except UnicodeDecodeError:
            latin1_fallback = True
        for headers, body in deep_inspect.multipart_parts(content, boundary):
            decoded = deep_inspect.decode_part(headers, body)
            if decoded is None:
                # UTF-8 text: covered by the body scan unless a binary part
                # elsewhere forced that scan to Latin-1.
                if latin1_fallback and await self._hit(
                    body.decode("utf-8"), request_id, use_ml=True
                ):
                    return True
            elif isinstance(decoded, str):
                if await self._hit(
                    decoded, request_id, use_ml=True
                ) or await self._any_hit(
                    [decoded], request_id
                ) or await self._ml_hidden_hit(decoded, request_id):
                    return True
            elif await self._extracted_hit(decoded, budget, request_id):
                return True
        return False

    async def process_request(
        self,
        flow: http.HTTPFlow,
        inspect_body: bool = True,
        inspect_query: bool = False,
        inspect_metadata: bool = False,
    ):
        request_id = flow.request.headers.get("X-Request-ID", "unknown")

        ACTIVE_CONNECTIONS.inc()
        REQUESTS_TOTAL.inc()
        try:
            stats = _new_stats()
            changed = False

            with LATENCY.time():
                if inspect_metadata:
                    changed |= await self._redact_path(flow, stats, request_id)
                if inspect_query:
                    changed |= await self._redact_query(flow, stats, request_id)
                if inspect_metadata:
                    changed |= await self._redact_headers(flow, stats, request_id)
                if inspect_body:
                    changed |= await self._redact_body(flow, stats, request_id)
                if inspect_metadata:
                    # What redaction could not rewrite is verified instead.
                    await self._residual_check(
                        flow, request_id, body_skipped=not inspect_body
                    )

            if changed:
                REDACTED_TOTAL.inc()
                for pii_type, count in stats["pii_types"].items():
                    PII_DETECTED_TOTAL.labels(type=pii_type).inc(count)
                logger.info(
                    "Redacted request",
                    extra={
                        "url": _loggable_url(flow.request),
                        "stats": stats,
                        "request_id": request_id,
                    },
                )
        except (UninspectableRequest, ExtractionError) as e:
            logger.warning(
                "Blocked request that cannot be inspected",
                extra={"reason": e.code, "request_id": request_id},
            )
            _block(flow, e.status, e.code, e.message)
        except Exception as e:
            logger.error(
                "Error redacting request",
                extra={"error": str(e), "request_id": request_id},
            )

            # Fail Closed: Block the request if DLP fails
            flow.response = http.Response.make(
                500,
                b'{"error": {"message": "DLP Policy Violation", "code": "dlp_blocked"}}',
                {"Content-Type": "application/json"},
            )
        finally:

            ACTIVE_CONNECTIONS.dec()

    def response(self, flow: http.HTTPFlow):
        pass

    def done(self):
        """Stop the engine's background tasks.

        Cannot be async: mitmproxy triggers DoneHook through
        invoke_addon_sync() when an addon is removed or the chain is
        cleared, and that path raises on a coroutine hook. shutdown()
        cancels and resets synchronously; a worker already inside
        asyncio.to_thread cannot be interrupted either way.
        """
        logger.info("Shutting down DLP Proxy...")
        self.dlp_engine.shutdown()


def build_addon() -> DLPAddon:
    """Composition root: build the engine, start metrics, return the addon."""
    start_metrics_server()
    return DLPAddon(DLPEngine())


# Only when mitmproxy loads this file as a script (`-s src/proxy_core.py`).
# Importing it as a library (the dual addon, tests) must not build a second
# engine or bind the metrics port as a side effect.
if __name__.startswith("__mitmproxy_script__") or __name__ == "__main__":
    addons = [build_addon()]
