import base64
import codecs
import gzip
import io
import json
import logging
import urllib.parse
import zipfile
import pytest
from unittest.mock import AsyncMock
from mitmproxy.http import Headers
from mitmproxy.test import tflow
from src.proxy_core import DLPAddon


class _Options:
    def __init__(self, ssl_insecure):
        self.ssl_insecure = ssl_insecure


def test_warns_when_upstream_verification_is_disabled(caplog):
    """Running without upstream verification must never be silent.

    mitmdump can be driven directly, bypassing the CLI's own warning, so
    the addon checks the option it actually runs with.
    """
    with caplog.at_level(logging.WARNING, logger="dlp_proxy"):
        assert DLPAddon.warn_if_upstream_unverified(_Options(True)) is True
    assert "verification is DISABLED" in caplog.text


def test_no_warning_when_upstream_verification_is_enabled():
    assert DLPAddon.warn_if_upstream_unverified(_Options(False)) is False
    assert DLPAddon.warn_if_upstream_unverified(None) is False


def _flow(content=b"test", content_type="text/plain", path=None):
    f = tflow.tflow()
    f.request.method = "POST"
    f.request.headers["Content-Type"] = content_type
    f.request.content = content
    if path is not None:
        f.request.path = path
    return f


def _stub_redact(returns="[REDACTED]"):
    """Rewrites every ML-stage scan (bodies, query values) to `returns`;
    keyword-only scans of headers, host and the residual check see nothing."""
    stats = {"static_replacements": 1, "ml_replacements": 0, "pii_types": {}}

    async def redact(text, request_id="unknown", use_ml=True):
        return (returns if use_ml else text), stats

    return AsyncMock(side_effect=redact)


def _redact_only(secret, token="[REDACTED]"):
    """Stub that redacts `secret` wherever it occurs and nothing else."""

    async def redact(text, request_id="unknown", use_ml=True):
        hits = text.count(secret)
        return text.replace(secret, token), {
            "static_replacements": hits,
            "ml_replacements": 0,
            "pii_types": {},
        }

    return AsyncMock(side_effect=redact)


@pytest.mark.asyncio
async def test_dlp_addon_redaction_fail_closed():
    addon = DLPAddon()
    # Mock DLP Engine to fail
    addon.dlp_engine.redact = AsyncMock(side_effect=Exception("DLP Crash"))

    f = _flow()
    await addon.request(f)

    # Verify 500 response (Fail Closed)
    assert f.response is not None
    assert f.response.status_code == 500
    assert b"DLP Policy Violation" in f.response.content
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_dlp_addon_redaction_success():
    addon = DLPAddon()
    # Mock DLP Engine to return redacted content
    addon.dlp_engine.redact = _stub_redact("redacted")

    f = _flow(content=b"sensitive")
    await addon.request(f)

    assert f.request.text == "redacted"
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content_type",
    ["application/octet-stream", "application/x-www-form-urlencoded", ""],
)
async def test_unrecognised_content_type_is_still_inspected(content_type):
    """Regression: the old allow-list skipped anything that was not JSON or
    text/*, so setting Content-Type: application/octet-stream bypassed DLP
    entirely.
    """
    addon = DLPAddon()
    addon.dlp_engine.redact = _stub_redact()

    f = _flow(content=b"my api_key is hunter2", content_type=content_type)
    await addon.request(f)

    addon.dlp_engine.redact.assert_awaited()
    assert f.request.text == "[REDACTED]"
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_binary_content_type_is_skipped():
    addon = DLPAddon()
    addon.dlp_engine.redact = _stub_redact()

    f = _flow(content=b"\x89PNG\r\n\x1a\n", content_type="image/png")
    await addon.request(f)

    ml_scanned = [
        c.args[0]
        for c in addon.dlp_engine.redact.await_args_list
        if c.kwargs.get("use_ml", True)
    ]
    assert "\x89PNG\r\n\x1a\n" not in ml_scanned
    assert f.request.content == b"\x89PNG\r\n\x1a\n"
    assert f.response is None
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_query_string_is_redacted():
    """Regression: only bodies were scanned, so a secret in the query string
    was forwarded untouched.
    """
    addon = DLPAddon()
    addon.dlp_engine.redact = _redact_only("my-api_key")

    f = tflow.tflow()
    f.request.method = "GET"
    f.request.content = b""
    f.request.path = "/v1/completions?prompt=my-api_key"

    await addon.request(f)

    assert f.request.query["prompt"] == "[REDACTED]"
    addon.dlp_engine.shutdown()

# --- inspection cannot be bypassed by how the request is encoded ------------

SECRET = "hunter2-secret"


def _secret_addon():
    addon = DLPAddon()
    addon.dlp_engine.redact = _redact_only(SECRET)
    return addon


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["x-gzip", "gzip, identity", "bogus"])
async def test_unsupported_content_encoding_is_blocked(encoding):
    """Reading such a body raised outside the fail-closed path, and
    mitmproxy then forwarded it unredacted."""
    addon = _secret_addon()
    f = _flow(content=SECRET.encode(), content_type="application/json")
    f.request.headers["Content-Encoding"] = encoding

    await addon.request(f)

    assert f.response.status_code == 415
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_corrupt_compressed_body_fails_closed():
    addon = _secret_addon()
    f = _flow(content=b"x", content_type="application/json")
    f.request.headers["Content-Encoding"] = "gzip"
    f.request.raw_content = b"not gzip at all"

    await addon.request(f)

    assert f.response.status_code == 500
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_gzip_body_is_redacted_and_recompressed():
    addon = _secret_addon()
    f = _flow(content=b"", content_type="text/plain")
    f.request.headers["Content-Encoding"] = "gzip"
    f.request.content = f"key {SECRET}".encode()

    await addon.request(f)

    assert f.response is None
    assert f.request.raw_content[:2] == b"\x1f\x8b"
    assert f.request.content == b"key [REDACTED]"
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_every_gzip_member_is_inspected_and_forwarded_as_read():
    """mitmproxy decodes only the first gzip member; an upstream decodes them
    all, so the secret in a second member used to go out unread."""
    import gzip

    addon = _secret_addon()
    f = _flow(content=b"", content_type="text/plain")
    f.request.headers["Content-Encoding"] = "gzip"
    f.request.raw_content = gzip.compress(b"hello ") + gzip.compress(f"key {SECRET}".encode())

    await addon.request(f)

    assert f.response is None
    assert gzip.decompress(f.request.raw_content) == b"hello key [REDACTED]"
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding,pack", [
    ("gzip", lambda d: __import__("gzip").compress(d)),
    ("deflate", lambda d: __import__("zlib").compress(d)),
])
async def test_bytes_after_compressed_body_are_blocked(encoding, pack):
    addon = _secret_addon()
    f = _flow(content=b"", content_type="text/plain")
    f.request.headers["Content-Encoding"] = encoding
    f.request.raw_content = pack(b"hello") + f" key {SECRET}".encode()

    await addon.request(f)

    assert f.response.status_code == 415
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content_type",
    ["application/json; charset=cp037", "text/plain; charset=utf-16", "text/plain; charset=nope"],
)
async def test_exotic_charset_is_blocked(content_type):
    """Decoding with the declared charset turned the prompt into garbage for
    detection while the original UTF-8 bytes went upstream untouched."""
    addon = _secret_addon()
    f = _flow(content=f'{{"p": "{SECRET}"}}'.encode(), content_type=content_type)

    await addon.request(f)

    assert f.response.status_code == 415
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-32-le"])
async def test_wide_json_with_a_secret_is_blocked(codec):
    """json.loads(bytes) auto-detects UTF-16/32, which read as UTF-8 is
    ASCII interleaved with NULs that detection cannot match."""
    addon = _secret_addon()
    f = _flow(content=f'{{"p": "{SECRET}"}}'.encode(codec), content_type="application/json")

    await addon.request(f)

    assert f.response.status_code == 415
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_latin1_body_is_written_back_in_its_charset():
    addon = _secret_addon()
    body = f"caf\u00e9 {SECRET}".encode("iso-8859-1")
    f = _flow(content=body, content_type="text/plain; charset=ISO-8859-1")

    await addon.request(f)

    assert f.request.content == "caf\u00e9 [REDACTED]".encode("iso-8859-1")
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_json_keys_and_numbers_are_redacted():
    addon = DLPAddon()
    addon.dlp_engine.redact = _redact_only("4111111111111111")
    body = b'{"4111111111111111": "x", "card": 4111111111111111, "n": 3, "ok": true}'
    f = _flow(content=body, content_type="application/json")

    await addon.request(f)

    assert json.loads(f.request.content) == {
        "[REDACTED]": "x",
        "card": "[REDACTED]",
        "n": 3,
        "ok": True,
    }
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_query_keys_path_and_headers_are_redacted(caplog):
    addon = _secret_addon()
    f = _flow(content=b"", content_type="text/plain")
    f.request.method = "GET"
    f.request.path = f"/v1/{SECRET}/x?{SECRET}=1&q=ok"
    f.request.headers["X-Note"] = f"about {SECRET}"
    f.request.headers["Authorization"] = "Bearer sk-upstream-key"

    with caplog.at_level(logging.INFO, logger="dlp_proxy"):
        await addon.request(f)

    assert f.request.path == "/v1/%5BREDACTED%5D/x?%5BREDACTED%5D=1&q=ok"
    assert f.request.headers["X-Note"] == "about [REDACTED]"
    # Upstream credentials are not ours to rewrite.
    assert f.request.headers["Authorization"] == "Bearer sk-upstream-key"
    # Protocol fields use the keyword stage only.
    keyword_only = [
        c.args[0] for c in addon.dlp_engine.redact.await_args_list
        if c.kwargs.get("use_ml") is False
    ]
    assert f"about {SECRET}" in keyword_only  # header value
    assert SECRET in keyword_only  # path segment
    logged = [r for r in caplog.records if r.getMessage() == "Redacted request"]
    assert logged and "?" not in logged[0].url
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_binary_content_type_without_binary_bytes_is_inspected():
    """Content-Type is the client's word; a JSON prompt labelled image/png
    used to skip inspection entirely."""
    addon = _secret_addon()
    f = _flow(content=f'{{"p": "{SECRET}"}}'.encode(), content_type="image/png")

    await addon.request(f)

    assert SECRET.encode() not in f.request.content
    addon.dlp_engine.shutdown()


# --- traffic the request hook never sees -------------------------------------


@pytest.mark.asyncio
async def test_websocket_upgrade_is_refused():
    addon = _secret_addon()
    f = _flow(content=b"")
    f.request.method = "GET"
    f.request.headers["Upgrade"] = "websocket"

    await addon.request(f)

    assert f.response.status_code == 403
    addon.dlp_engine.shutdown()


def test_websocket_and_tcp_flows_are_killed():
    addon = DLPAddon()
    ws = tflow.twebsocketflow()
    tcp = tflow.ttcpflow()
    ws.live = tcp.live = True

    addon.websocket_start(ws)
    addon.tcp_start(tcp)

    assert ws.killable is False and tcp.killable is False
    addon.dlp_engine.shutdown()


def test_streaming_is_disabled_and_unsafe_options_refuse_to_relay():
    addon = DLPAddon()
    f = _flow()
    f.request.stream = True
    addon.requestheaders(f)
    assert not f.request.stream

    class _Opts:
        stream_large_bodies = "1m"
        ignore_hosts = ["example.com"]

    assert addon.check_unsafe_options(_Opts()) == ["stream_large_bodies", "ignore_hosts"]
    blocked = _flow()
    assert addon.reject_unauthenticated(blocked)
    assert blocked.response.status_code == 403
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_health_path_on_an_upstream_host_is_relayed():
    """/_health on any host was answered by the proxy instead of relayed."""
    addon = _secret_addon()
    f = _flow(content=b"")
    f.request.method = "GET"
    f.request.host = "api.example.com"
    f.request.path = "/_health"

    await addon.request(f)

    assert f.response is None
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_encoded_multipart_filenames_are_redacted():
    """filename*=UTF-8''%68... and %xx-encoded filenames are decoded by
    upstream frameworks but were invisible to the raw-text scan."""
    addon = _secret_addon()
    body = (
        b"--BND\r\n"
        b"Content-Disposition: form-data; name=\"a\"; filename*=UTF-8''%68unter2-secret.txt\r\n"
        b"Content-Type: application/octet-stream\r\n\r\n"
        b"\x00\x01binary\r\n"
        b"--BND\r\n"
        b'Content-Disposition: form-data; name="b"; filename="%68unter2%2Dsecret.pdf"\r\n\r\n'
        b"hello\r\n"
        b"--BND--\r\n"
    )
    f = _flow(content=body, content_type="multipart/form-data; boundary=BND")

    await addon.request(f)

    out = f.request.content
    assert b"%68unter2" not in out and SECRET.encode() not in out
    assert b"filename*=UTF-8''%5BREDACTED%5D.txt" in out
    assert b'filename="[REDACTED].pdf"' in out
    # Structure and part bodies are untouched.
    assert b"\x00\x01binary\r\n--BND\r\n" in out and out.endswith(b"--BND--\r\n")
    addon.dlp_engine.shutdown()


@pytest.mark.asyncio
async def test_header_names_matching_a_term_are_renamed():
    addon = _secret_addon()
    f = _flow(content=b"", content_type="text/plain")
    f.request.headers[f"X-{SECRET}"] = "one"
    f.request.headers[f"{SECRET}-Two"] = "two"
    f.request.headers["X-Plain"] = "keep"

    await addon.request(f)

    names = [n.decode() for n, _ in f.request.headers.fields]
    assert not any(SECRET in n for n in names)
    assert f.request.headers["X-BMDLP-Redacted-Header"] == "one"
    assert f.request.headers["X-BMDLP-Redacted-Header-2"] == "two"
    assert f.request.headers["X-Plain"] == "keep"
    addon.dlp_engine.shutdown()


# --- encodings, escapes and containers redaction cannot rewrite --------------


async def _send(body, content_type="text/plain", headers=None):
    addon = _secret_addon()
    f = _flow(content=body, content_type=content_type)
    for name, value in (headers or {}).items():
        f.request.headers[name] = value
    await addon.request(f)
    addon.dlp_engine.shutdown()
    return f


def _escaped(text):
    return "".join(f"\\u{ord(c):04x}" for c in text)


@pytest.mark.asyncio
async def test_json_with_trailing_data_is_refused():
    """The raw-text fallback missed \\uXXXX escapes that lenient upstream
    parsers (trailing-data tolerant) still decode."""
    body = f'{{"p": "{_escaped(SECRET)}"}} junk'.encode()
    f = await _send(body, "application/json")
    assert f.response.status_code == 400


@pytest.mark.asyncio
async def test_json_with_bom_is_parsed_and_redacted():
    body = b"\xef\xbb\xbf" + f'{{"p": "{_escaped(SECRET)}"}}'.encode()
    f = await _send(body, "application/json")
    assert f.response is None
    assert json.loads(f.request.content) == {"p": "[REDACTED]"}


@pytest.mark.asyncio
async def test_escaped_json_under_another_media_type_is_redacted():
    f = await _send(f'{{"p": "{_escaped(SECRET)}"}}'.encode())
    assert f.response is None
    assert json.loads(f.request.content) == {"p": "[REDACTED]"}


@pytest.mark.asyncio
async def test_nul_prefixed_body_is_redacted_as_utf8():
    """A leading NUL made the body look UTF-16 and skip the UTF-8 scan."""
    f = await _send(b"\x00" + f"note {SECRET}".encode())
    assert f.response is None
    assert SECRET.encode() not in f.request.content


@pytest.mark.asyncio
async def test_form_values_are_redacted_after_percent_decoding():
    body = "q=" + "".join(f"%{b:02X}" for b in SECRET.encode())
    f = await _send(body.encode(), "application/x-www-form-urlencoded")
    assert f.response is None
    assert "hunter2" not in urllib.parse.unquote(f.request.text)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        base64.b64encode(f"note {SECRET}".encode()),
        "hunter2\u200b-secret".encode(),
        "hunter2&#45;secret".encode(),
        "\uff48unter2-secret".encode(),
        "hunter2-\u0455e\u0441ret".encode(),  # Cyrillic ѕ and с
        b"h u n t e r 2 - s e c r e t",
        SECRET.encode().hex().encode(),
        SECRET[::-1].encode(),
        codecs.encode(SECRET, "rot13").encode(),
    ],
    ids=["base64", "zero-width", "html-entity", "full-width", "homoglyph", "spaced", "hex", "reversed", "rot13"],
)
async def test_obfuscated_terms_are_refused(body):
    f = await _send(body)
    assert f.response.status_code == 403
    assert b"unredactable_sensitive_data" in f.response.content


@pytest.mark.asyncio
async def test_ordinary_text_is_not_refused_as_evasion():
    f = await _send("Привет, это обычный текст. a b c d. 0x1f2e3d4c5b6a7980".encode())
    assert f.response is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "/v1?q=" + base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("="),
        "/v1/" + base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("=") + "/x",
        "/v1?q=" + base64.b64encode(f"x {SECRET} y {'z' * 30}".encode()).decode(),
    ],
    ids=["short-query-value", "path-segment", "long-query-value"],
)
async def test_base64_terms_in_the_url_are_refused(path):
    addon = _secret_addon()
    f = _flow(content=b"hi", path=path)
    await addon.request(f)
    addon.dlp_engine.shutdown()
    assert f.response is not None and f.response.status_code == 403


@pytest.mark.asyncio
async def test_binary_looking_body_with_text_is_refused():
    f = await _send(b"\x89PNG\r\n\x1a\n" + SECRET.encode(), "image/png")
    assert f.response.status_code == 403


def _multipart(part_headers, part_body):
    return (
        b"--b\r\n"
        b'Content-Disposition: form-data; name="f"\r\n'
        + part_headers
        + b"\r\n\r\n"
        + part_body
        + b"\r\n--b--\r\n"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "part_headers,part_body",
    [
        (b"Content-Type: text/plain; charset=utf-16", SECRET.encode("utf-16")),
        (b"Content-Transfer-Encoding: base64", base64.b64encode(SECRET.encode())),
        (b"Content-Type: application/gzip", gzip.compress(SECRET.encode())),
        (b"Content-Type: text/plain; charset=utf-16", SECRET.encode("utf-16-le")),
    ],
    ids=["utf-16-part", "base64-part", "gzip-part", "utf-16-no-bom-part"],
)
async def test_encoded_multipart_parts_are_refused(part_headers, part_body):
    f = await _send(_multipart(part_headers, part_body), "multipart/form-data; boundary=b")
    assert f.response.status_code == 403


@pytest.mark.asyncio
async def test_zip_member_is_inspected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("doc.txt", f"plan {SECRET}")
    f = await _send(buf.getvalue(), "application/zip")
    assert f.response.status_code == 403


@pytest.mark.asyncio
async def test_headers_are_scanned_and_request_id_sanitised():
    f = await _send(
        b"hi",
        headers={
            "Accept-Language": f"en, {SECRET}",
            "X-Request-ID": f"{SECRET} \r\nforged",
        },
    )
    assert f.response is None
    assert f.request.headers["Accept-Language"] == "en, [REDACTED]"
    assert SECRET not in f.request.headers["X-Request-ID"]


@pytest.mark.asyncio
async def test_term_in_protocol_header_is_refused():
    f = await _send(b"hi", f"text/plain; x={SECRET}")
    assert f.response.status_code == 403


@pytest.mark.asyncio
async def test_trailers_are_inspected():
    addon = _secret_addon()
    f = _flow(content=b"hi")
    f.request.trailers = Headers(x_note=SECRET)
    await addon.request(f)
    addon.dlp_engine.shutdown()
    assert f.response.status_code == 403


@pytest.mark.asyncio
async def test_multipart_part_headers_are_not_rewritten_by_ml():
    """ML took Content-Disposition for an entity and corrupted the upload."""

    async def redact(text, request_id="unknown", use_ml=True):
        text = text.replace(SECRET, "[REDACTED]")
        if use_ml:
            text = text.replace("Content-Disposition", "[REDACTED]")
        return text, {}

    addon = DLPAddon()
    addon.dlp_engine.redact = redact
    body = _multipart(b"Content-Type: text/plain", f"note {SECRET}".encode())
    f = _flow(content=body, content_type="multipart/form-data; boundary=b")
    await addon.request(f)
    addon.dlp_engine.shutdown()

    assert f.response is None
    assert f.request.content == body.replace(SECRET.encode(), b"[REDACTED]")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name, value",
    [
        ("Authorization", f"Bearer {SECRET}"),
        ("Authorization", "Basic " + base64.b64encode(f"u:{SECRET}".encode()).decode()),
        ("X-API-Key", urllib.parse.quote(SECRET)),
    ],
    ids=["bearer", "basic", "x-api-key-encoded"],
)
async def test_term_in_credential_header_is_refused(name, value):
    """A credential header could carry data to an attacker's upstream."""
    addon = _secret_addon()
    f = _flow(content=b"hi")
    f.request.headers[name] = value

    await addon.request(f)
    addon.dlp_engine.shutdown()

    assert f.response.status_code == 403
    assert f.request.headers[name] == value  # never rewritten


@pytest.mark.asyncio
async def test_credential_header_scan_can_be_disabled():
    addon = _secret_addon()
    addon.scan_credential_headers = False
    f = _flow(content=b"hi")
    f.request.headers["Authorization"] = f"Bearer {SECRET}"

    await addon.request(f)
    addon.dlp_engine.shutdown()

    assert f.response is None
    assert f.request.headers["Authorization"] == f"Bearer {SECRET}"


@pytest.mark.asyncio
async def test_ml_entity_hidden_by_encoding_is_refused():
    """Percent-encoding hides an ML-only entity from the first ML pass."""

    async def redact(text, request_id="unknown", use_ml=True):
        if use_ml:
            text = text.replace("John Smith", "<PERSON>")
        return text, {}

    addon = DLPAddon()
    addon.dlp_engine.redact = redact
    f = _flow(content=b"call John%20Smith today", content_type="text/plain")
    await addon.request(f)
    addon.dlp_engine.shutdown()

    assert f.response.status_code == 403


@pytest.mark.asyncio
async def test_plus_sign_does_not_trigger_ml_differential():
    """Decoding '+' as a space must not refuse text ML already passed."""

    async def redact(text, request_id="unknown", use_ml=True):
        if use_ml:
            text = text.replace("John Smith", "<PERSON>")
        return text, {}

    addon = DLPAddon()
    addon.dlp_engine.redact = redact
    f = _flow(content=b"C++ by John Smith", content_type="text/plain")
    await addon.request(f)
    addon.dlp_engine.shutdown()

    assert f.response is None
    assert f.request.content == b"C++ by <PERSON>"


def test_tls_policy_refuses_weak_versions_and_sets_client_ciphers():
    from types import SimpleNamespace
    from src.proxy_core import CLIENT_CIPHERS

    class Options(SimpleNamespace):
        def update(self, **kwargs):
            self.__dict__.update(kwargs)

    addon = DLPAddon()
    opts = Options(
        tls_version_client_min="TLS1_2", tls_version_server_min="TLS1_2", ciphers_client=None
    )
    assert addon.check_unsafe_options(opts) == []
    addon.apply_tls_policy(opts)
    assert opts.ciphers_client == CLIENT_CIPHERS

    opts.update(tls_version_client_min="TLS1", ciphers_client="AES128-SHA")
    assert addon.check_unsafe_options(opts) == ["tls_version_client_min"]
    addon.apply_tls_policy(opts)
    assert opts.ciphers_client == "AES128-SHA"  # operator choice kept
    addon.dlp_engine.shutdown()
