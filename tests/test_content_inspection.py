import base64
import io
import json
import urllib.parse
import zipfile

import pytest

from src import deep_inspect
from src.dual import cdr, filetype, ocr
from src.dual.correlation import correlate
from src.dual.models import Action, Category, EngineResult, EngineStatus, Finding, Severity
from src.dual.normalize import UPLOADS, normalize
from src.dual.policy import Policy, decide

CARD = "4111111111111111"


def _multipart(name: str, data: bytes, mime: str = "application/octet-stream") -> tuple[bytes, str]:
    body = (b"--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name.encode()
            + b"\"\r\nContent-Type: " + mime.encode() + b"\r\n\r\n" + data + b"\r\n--b1--\r\n")
    return body, "multipart/form-data; boundary=b1"


def _upload(name: str, data: bytes, mime: str = "application/octet-stream"):
    body, ctype = _multipart(name, data, mime)
    return normalize("/upload", [], [], body, ctype)


def _texts(norm) -> str:
    return "\n".join(s.text for s in norm.segments)


def _zip(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return out.getvalue()


def _docx(text: str, author: str = "") -> bytes:
    import docx

    doc = docx.Document()
    doc.core_properties.author = author
    doc.add_paragraph(text)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def _xlsx_bytes() -> bytes:
    return _zip({
        "[Content_Types].xml": b'<?xml version="1.0"?><Types xmlns="x"></Types>',
        "xl/workbook.xml": b"<workbook/>",
        "xl/sharedStrings.xml": b"<sst><si><t>employee ssn 078-05-1120</t></si></sst>",
    })


def _decision(norm, findings, policy=None):
    dlp = EngineResult("dlp", EngineStatus.OK, findings)
    gemma = EngineResult("gemma", EngineStatus.DISABLED)
    return decide(policy or Policy(), dlp, gemma, correlate(findings, []), norm.unsupported,
                  {s.id: s.maskable for s in norm.segments}, gemma_required=False, content=norm)


def _card_finding(norm, location_part: str) -> Finding:
    seg = next(s for s in norm.segments if location_part in s.location and CARD in s.text)
    start = seg.text.index(CARD)
    return Finding("dlp", seg.id, start, start + len(CARD), "CREDIT_CARD", Category.FINANCIAL,
                   Severity.HIGH, 0.99, "regex", value=CARD, validated=True)


# ------------------------------------------------------------- file types


def test_sniff_magic_bytes():
    assert filetype.sniff(b"%PDF-1.7\n") == "pdf"
    assert filetype.sniff(b"\x89PNG\r\n\x1a\n" + b"\0" * 20) == "png"
    assert filetype.sniff(b"MZ" + b"\0" * 100) in ("exe", "binary")
    assert filetype.sniff(b"7z\xbc\xaf\x27\x1c" + b"\0" * 20) == "7z"
    assert filetype.sniff(_docx("hi")) == "docx"
    assert filetype.sniff(_xlsx_bytes()) == "xlsx"
    assert filetype.sniff(b'{"a": 1}') == "json"


def test_renamed_xlsx_is_a_mismatch_and_inspected_as_xlsx():
    check = filetype.check("report.txt", "text/plain", _xlsx_bytes())
    assert check.true_type == "xlsx" and check.mismatch
    norm = _upload("report.txt", _xlsx_bytes(), "text/plain")
    assert "078-05-1120" in _texts(norm)
    assert any(r.startswith("FILE_TYPE_MISMATCH:") and "xlsx" in r for r in norm.content_reasons)
    assert norm.files[0]["true_type"] == "xlsx" and norm.files[0]["type_mismatch"]
    decision = _decision(norm, [])
    assert decision.action == Action.ALERT
    assert any(r.startswith("FILE_TYPE_MISMATCH:") for r in decision.reason_codes)


# ---------------------------------------------------------------- archives


def test_nested_zip_docx_is_extracted():
    inner = _zip({"notes/card.txt": f"card {CARD}".encode(), "letter.docx": _docx("salary 98000 for Jane")})
    norm = _upload("bundle.zip", _zip({"inner.zip": inner}))
    text = _texts(norm)
    assert CARD in text and "salary 98000 for Jane" in text
    assert not norm.unscannable


def test_7z_archive_is_extracted():
    py7zr = pytest.importorskip("py7zr")
    out = io.BytesIO()
    with py7zr.SevenZipFile(out, "w") as z:
        z.writestr(f"card {CARD}".encode(), "card.txt")
    norm = _upload("a.7z", out.getvalue())
    assert CARD in _texts(norm)


def test_encrypted_zip_is_unscannable_and_blocked():
    pyzipper = pytest.importorskip("pyzipper")
    out = io.BytesIO()
    with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"secret")
        zf.writestr("card.txt", CARD)
    norm = _upload("locked.zip", out.getvalue())
    assert any(kind == "encrypted" for kind, _l, _c in norm.unscannable)
    decision = _decision(norm, [])
    assert decision.action == Action.BLOCK
    assert any(r.startswith("UNSCANNABLE_ENCRYPTED:") for r in decision.reason_codes)
    allow = Policy.from_config({"unscannable": {"encrypted": "allow"}})
    assert _decision(norm, [], allow).action == Action.ALLOW


def test_archive_depth_limit_is_oversized():
    data = f"card {CARD}".encode()
    for i in range(8):
        data = _zip({f"level{i}.zip" if i else "card.txt": data})
    norm = _upload("deep.zip", data)
    assert any(kind == "oversized" for kind, _l, _c in norm.unscannable)
    assert any(r.startswith("UNSCANNABLE_OVERSIZED:") for r in _decision(norm, []).reason_codes)


def test_unscannable_kind_mapping_and_policy_defaults():
    assert deep_inspect.unscannable_kind("encrypted_content") == "encrypted"
    assert deep_inspect.unscannable_kind("expanded_too_large") == "oversized"
    assert deep_inspect.unscannable_kind("unreadable_archive") == "corrupted"
    assert deep_inspect.unscannable_kind("duplicate_json_keys") == "unsupported"
    policy = Policy.from_config({"on_unsupported_content": "review", "unscannable": {"corrupted": "alert"}})
    assert policy.unscannable_action("encrypted") == Action.BLOCK
    assert policy.unscannable_action("corrupted") == Action.ALERT
    assert policy.unscannable_action("unsupported") == Action.REVIEW


def test_corrupted_zip_follows_corrupted_policy():
    data = _zip({"a.txt": b"hello world " * 50})
    norm = _upload("broken.zip", data[:40] + b"\0" * 60 + data[100:])
    assert any(kind == "corrupted" for kind, _l, _c in norm.unscannable)
    alert = Policy.from_config({"unscannable": {"corrupted": "alert"}})
    assert _decision(norm, [], alert).action == Action.ALERT


# --------------------------------------------------------------------- OCR


def _text_png(text: str) -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    img = Image.new("RGB", (1400, 160), "white")
    try:
        font = ImageFont.truetype("arial.ttf", 64)
    except OSError:
        pytest.skip("arial.ttf is not available")
    ImageDraw.Draw(img).text((20, 40), text, fill="black", font=font)
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue()


@pytest.mark.skipif(not ocr.available(), reason="OCR engine not installed")
def test_ocr_reads_card_number_from_screenshot():
    png = _text_png("Card 4111 1111 1111 1111")
    norm = _upload("screenshot.png", png, "image/png")
    seg = next(s for s in norm.segments if "ocr" in s.location)
    assert "4111" in seg.text.replace(" ", "") and not seg.maskable
    assert norm.images and norm.images[0][1] == "image/png"


def test_image_with_ocr_disabled_is_unscannable():
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (10, 10)).save(out, format="PNG")
    body, ctype = _multipart("x.png", out.getvalue(), "image/png")
    norm = normalize("/upload", [], [], body, ctype, ocr=False)
    assert any(code == "ocr_disabled" for _k, _l, code in norm.unscannable)
    assert norm.images


# -------------------------------------------------------- request parsing


def test_graphql_batch_variables_and_literals():
    body = json.dumps([
        {"query": 'mutation { addNote(text: "card ' + CARD + '") { id } }', "variables": {}},
        {"query": "mutation Save($v: String) { save(v: $v) }", "variables": json.dumps({"v": "ssn 078-05-1120"})},
    ]).encode()
    norm = normalize("/graphql", [], [], body, "application/json")
    assert norm.protocol == "graphql"
    text = _texts(norm)
    assert CARD in text and "078-05-1120" in text


def test_application_graphql_content_type():
    norm = normalize("/graphql", [], [], ('{ user(email: "jane@corp.example") { id } }').encode(), "application/graphql")
    assert "jane@corp.example" in _texts(norm)


def test_ndjson_is_split_and_masked_per_line():
    body = b'{"msg": "hello"}\n{"msg": "card ' + CARD.encode() + b'"}\n'
    norm = normalize("/logs", [], [], body, "application/x-ndjson")
    assert norm.body_kind == "ndjson"
    seg = next(s for s in norm.segments if CARD in s.text)
    masked = norm.masked_body({seg.id: "card [REDACTED]"})
    lines = masked.decode().strip().split("\n")
    assert json.loads(lines[1])["msg"] == "card [REDACTED]" and json.loads(lines[0])["msg"] == "hello"


def test_form_urlencoded_body():
    body = urllib.parse.urlencode({"comment": f"card {CARD}"}).encode()
    norm = normalize("/post", [], [], body, "application/x-www-form-urlencoded")
    assert CARD in _texts(norm)


def test_tus_upload_binary_is_reassembled():
    UPLOADS.clear()
    data = _zip({"card.txt": f"card {CARD}".encode()})
    half = len(data) // 2
    headers = [("Host", "files.example"), ("Tus-Resumable", "1.0.0"), ("Upload-Length", str(len(data)))]
    first = normalize("/files/abc", [], headers + [("Upload-Offset", "0")], data[:half], "application/offset+octet-stream")
    assert any(r.startswith("UPLOAD_CHUNK_DEFERRED:zip") for r in first.content_reasons)
    second = normalize("/files/abc", [], headers + [("Upload-Offset", str(half))], data[half:],
                       "application/offset+octet-stream")
    assert CARD in _texts(second)
    UPLOADS.clear()


def test_text_chunks_scan_the_boundary():
    UPLOADS.clear()
    text = f"customer card {CARD} on file"
    cut = text.index(CARD) + 6
    headers = [("Host", "u.example"), ("Content-Range", f"bytes 0-{cut - 1}/{len(text)}")]
    normalize("/up", [("upload_id", "x1")], headers, text[:cut].encode(), "application/octet-stream")
    headers = [("Host", "u.example"), ("Content-Range", f"bytes {cut}-{len(text) - 1}/{len(text)}")]
    second = normalize("/up", [("upload_id", "x1")], headers, text[cut:].encode(), "application/octet-stream")
    boundary = next(s for s in second.segments if "chunk_boundary" in s.location)
    assert CARD in boundary.text
    UPLOADS.clear()


def test_mid_file_chunk_is_unidentified():
    UPLOADS.clear()
    headers = [("Host", "u.example"), ("Content-Range", "bytes 5000-5099/90000")]
    norm = normalize("/up", [("upload_id", "y2")], headers, bytes(range(156, 256)), "application/octet-stream")
    assert "UPLOAD_CHUNK_UNIDENTIFIED" in norm.content_reasons
    UPLOADS.clear()


def _secret_text() -> bytes:
    return f"customer card {CARD}\n".encode() + bytes(range(256)).hex().encode() * 40


def _gzip(data: bytes) -> bytes:
    import gzip

    return gzip.compress(data)


def _tar(data: bytes) -> bytes:
    import tarfile

    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tf:
        info = tarfile.TarInfo("notes.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


def _deflated_zip(data: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("notes.txt", data)
    return out.getvalue()


def _pdf(data: bytes) -> bytes:
    import zlib

    return (b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode>>stream\n" + zlib.compress(b"BT (" + data[:40] + b") Tj ET")
            + b"\nendstream\nendobj\n" + data[40:] + b"\n%%EOF\n")


@pytest.mark.parametrize("pack", [
    _gzip,
    lambda d: __import__("lzma").compress(d),
    _tar,
    _deflated_zip,
    _pdf,
])
@pytest.mark.parametrize("headers", [
    lambda n: [("Content-Range", f"bytes 0-{n - 1}/*")],
    lambda n: [("Content-Range", f"bytes 0-{n - 1}/999999999")],
    lambda n: [("Upload-Offset", "0")],
])
def test_chunk_of_unfinished_upload_is_inspected_now(pack, headers):
    """A sender that never sends the rest of a file must not get its first
    chunk past uninspected."""
    UPLOADS.clear()
    data = pack(_secret_text())
    chunk = data[:max(len(data) * 2 // 3, 200)]
    norm = normalize("/up", [], [("Host", "u.example")] + headers(len(chunk)), chunk, "application/octet-stream")
    assert CARD in _texts(norm)
    assert not any(code == "upload_chunk_uninspectable" for _k, _l, code in norm.unscannable)
    UPLOADS.clear()


def test_later_chunks_inspect_only_new_text():
    UPLOADS.clear()
    data = _tar(_secret_text() + b"\nsecond half ssn 078-05-1120\n")
    cut = 1024
    headers = [("Host", "u.example"), ("Upload-Length", str(len(data) * 10))]
    first = normalize("/f", [], headers + [("Upload-Offset", "0")], data[:cut], "application/offset+octet-stream")
    second = normalize("/f", [], headers + [("Upload-Offset", str(cut))], data[cut:], "application/offset+octet-stream")
    assert CARD in _texts(first) and "078-05-1120" in _texts(second)
    assert CARD not in _texts(second)
    UPLOADS.clear()


@pytest.mark.parametrize("chunk", [
    b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(range(256)) * 4,
    __import__("bz2").compress(_secret_text())[:200],
])
def test_chunk_of_opaque_archive_fails_closed(chunk):
    UPLOADS.clear()
    norm = normalize("/up", [], [("Host", "u.example"), ("Content-Range", f"bytes 0-{len(chunk) - 1}/*")],
                     chunk, "application/octet-stream")
    assert ("unsupported", "upload:chunk", "upload_chunk_uninspectable") in norm.unscannable
    UPLOADS.clear()


@pytest.mark.parametrize("body", [
    b"card " + CARD.encode() + b"\r\n--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b1--\r\n",
    b"--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b1--\r\ncard " + CARD.encode() + b"\r\n",
    b"--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b1--\r\n--b1\r\n"
    b"Content-Disposition: form-data; name=\"b\"\r\n\r\ncard " + CARD.encode() + b"\r\n--b1--\r\n",
])
def test_multipart_content_outside_the_parts_is_inspected(body):
    norm = normalize("/upload", [], [], body, "multipart/form-data; boundary=b1")
    seg = next(s for s in norm.segments if CARD in s.text)
    assert seg.location.startswith("multipart:") and not seg.maskable


def test_derived_budget_exhaustion_fails_closed():
    padding = [base64.b64encode(f"harmless note number {i:04d} here".encode()).decode() for i in range(600)]
    norm = normalize("/chat", [], [], json.dumps({"items": padding}).encode(), "application/json")
    assert ("oversized", "decoded", "derived_budget_exhausted") in norm.unscannable
    assert _decision(norm, []).action == Action.BLOCK


def _file_part(data: bytes, name: str = "notes.bin") -> bytes:
    return (b"--b1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"" + name.encode()
            + b"\"\r\nContent-Type: application/octet-stream\r\n\r\n" + data + b"\r\n--b1--\r\n")


def test_resent_first_chunk_is_read_from_the_start():
    """Rewriting an upload from offset 0 must not inherit how far the old
    bytes had been read."""
    UPLOADS.clear()
    headers = [("Host", "u.example"), ("Upload-Offset", "0")]
    benign = b"lorem ipsum dolor " * 400
    normalize("/files/r", [], headers, _gzip(benign), "application/offset+octet-stream")
    second = normalize("/files/r", [], headers, _gzip(f"card {CARD}\n".encode() + benign),
                       "application/offset+octet-stream")
    assert CARD in _texts(second)
    UPLOADS.clear()


@pytest.mark.parametrize("pack", [_gzip, lambda d: __import__("bz2").compress(d), lambda d: __import__("lzma").compress(d)])
def test_every_member_of_a_compressed_file_is_read(pack):
    data = pack(b"hello\n") + pack(_secret_text())
    whole = normalize("/upload", [], [], _file_part(data, "notes.txt.gz"), "multipart/form-data; boundary=b1")
    assert CARD in _texts(whole)
    UPLOADS.clear()
    chunk = normalize("/up", [], [("Host", "u.example"), ("Content-Range", f"bytes 0-{len(data) - 1}/*")],
                      data, "application/octet-stream")
    assert CARD in _texts(chunk)
    UPLOADS.clear()


def test_bytes_after_a_compressed_file_fail_closed():
    norm = normalize("/upload", [], [], _file_part(_gzip(b"hello") + b"card " + CARD.encode()),
                     "multipart/form-data; boundary=b1")
    assert any(code == "corrupted_file" for _k, _l, code in norm.unscannable)


def _zip_with_comment(comment: bytes, extra: bytes = b"") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("a.txt")
        info.extra = (b"\x42\x42" + len(extra).to_bytes(2, "little") + extra) if extra else b""
        zf.writestr(info, "hello")
        zf.comment = comment
    return out.getvalue()


@pytest.mark.parametrize("data", [
    _zip_with_comment(f"card {CARD}".encode()),
    _deflated_zip(b"hello") + f"card {CARD}".encode(),
    _zip_with_comment(b"", extra=f"card {CARD}".encode()),
])
def test_zip_bytes_outside_its_entries_are_read(data):
    norm = normalize("/upload", [], [], _file_part(data, "a.zip"), "multipart/form-data; boundary=b1")
    assert CARD in _texts(norm)


def test_zip_chunk_bytes_after_its_entries_are_read():
    UPLOADS.clear()
    data = _deflated_zip(b"hello")
    data = data[:data.index(b"PK\x01\x02")] + f"card {CARD}\n".encode() * 3
    norm = normalize("/up", [], [("Host", "u.example"), ("Content-Range", f"bytes 0-{len(data) - 1}/*")],
                     data, "application/octet-stream")
    assert CARD in _texts(norm)
    UPLOADS.clear()


def test_multipart_with_two_boundaries_is_refused():
    body = b"--A\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--A--\r\n"
    norm = normalize("/upload", [], [], body, "multipart/form-data; boundary=A; boundary=B")
    assert norm.unsupported == "invalid_multipart"


def test_file_in_multipart_epilogue_is_extracted():
    body = (b"--b1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b1--\r\n"
            + _gzip(f"card {CARD}\n".encode()))
    norm = normalize("/upload", [], [], body, "multipart/form-data; boundary=b1")
    assert CARD in _texts(norm)


# ------------------------------------------------------------ obfuscation


def test_split_string_concatenation_is_joined():
    body = json.dumps({"code": 'var c = "4111" + "1111" + "1111" + "1111";'}).encode()
    norm = normalize("/chat", [], [], body, "application/json")
    assert any(CARD in s.text and "#decoded:" in s.location for s in norm.segments)


def test_json_fragment_array_is_joined_and_flagged():
    body = json.dumps({"parts": ["4111", "1111", "1111", "1111"]}).encode()
    norm = normalize("/chat", [], [], body, "application/json")
    decision = _decision(norm, [_card_finding(norm, "#decoded:")])
    assert decision.action.rank >= Action.REVIEW.rank
    assert any(r.startswith("OBFUSCATION_DETECTED:") for r in decision.reason_codes)


def test_zero_width_characters_are_removed():
    hidden = "\u200b".join(CARD)
    norm = normalize("/chat", [], [], json.dumps({"m": hidden}).encode(), "application/json")
    assert any(CARD in s.text for s in norm.segments)


def test_nested_base64_of_url_encoding():
    inner = urllib.parse.quote(f"card={CARD}&name=Jane Doe", safe="")
    encoded = base64.b64encode(inner.encode()).decode()
    norm = normalize("/chat", [], [], json.dumps({"blob": encoded}).encode(), "application/json")
    seg = next(s for s in norm.segments if CARD in s.text)
    assert "base64" in norm.derived_method(seg.id)


def test_plain_value_in_decoded_segment_is_not_double_reported():
    body = json.dumps({"a": f"card {CARD}", "b": "\u200b".join("abc")}).encode()
    norm = normalize("/chat", [], [], body, "application/json")
    plain = _card_finding(norm, "body:")
    decision = _decision(norm, [plain])
    assert not any(r.startswith("OBFUSCATION_DETECTED") for r in decision.reason_codes)


# --------------------------------------------------------------------- CDR


def test_cdr_strips_docx_author_and_rewrites_multipart():
    data = _docx("quarterly plan", author="Alice Example")
    norm = _upload("plan.docx", data)
    body, removed = cdr.sanitize_request(norm)
    assert body is not None and any("author" in r for r in removed)
    assert b"Alice Example" not in body
    clean = body.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--b1--", 1)[0]
    import docx

    doc = docx.Document(io.BytesIO(clean))
    assert doc.core_properties.author == "" and doc.paragraphs[0].text == "quarterly plan"


def test_cdr_strips_image_gps():
    from PIL import Image

    exif = Image.Exif()
    exif[0x013B] = "Photographer"
    exif.get_ifd(0x8825)[1] = "N"
    out = io.BytesIO()
    Image.new("RGB", (8, 8)).save(out, format="JPEG", exif=exif)
    clean, removed = cdr.sanitize("photo.jpg", out.getvalue())
    assert "GPS location" in removed and b"Photographer" not in clean
    assert Image.open(io.BytesIO(clean)).size == (8, 8)


def test_cdr_strips_pdf_metadata_and_attachments():
    from pypdf import PdfReader, PdfWriter

    writer = PdfWriter()
    writer.add_blank_page(100, 100)
    writer.add_metadata({"/Author": "Alice Example"})
    writer.add_attachment("hidden.txt", b"hidden payload")
    out = io.BytesIO()
    writer.write(out)
    clean, removed = cdr.sanitize("a.pdf", out.getvalue())
    assert "document properties" in removed and "embedded files" in removed
    assert b"Alice Example" not in clean and len(PdfReader(io.BytesIO(clean)).pages) == 1


def test_cdr_leaves_unknown_or_clean_files_alone():
    assert cdr.sanitize("a.txt", b"hello") == (b"hello", [])
    assert cdr.sanitize("a.png", b"\x89PNG broken") == (b"\x89PNG broken", [])
