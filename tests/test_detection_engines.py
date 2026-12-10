"""EDM, document fingerprinting, IP detection, sensitivity labels, Gemma
vision and the DLP <-> AI sync layer."""

import io
import json
import re
import zipfile

from src.dual.correlation import correlate, reconcile
from src.dual.dlp_detector import DLPDetector
from src.dual.edm import EdmIndex
from src.dual.fingerprint import FingerprintIndex
from src.dual.gemma import GemmaAnalyzer, GemmaSettings
from src.dual.labels import Labeler
from src.dual.learning import LearningStore, SyncLearner
from src.dual.models import Category, Finding, Segment, Severity

CSV = (b"customer_id,full_name,email,phone\n"
       b"204518733,Dana Levinson,dana.levinson@example.com,+972-54-555-0101\n"
       b"318842207,Yossi Abramov,yossi.a@example.com,+972-52-555-0199\n")


def _edm():
    idx = EdmIndex(min_fields=2, window=300)
    idx.load_csv(CSV, "customers", {"customer_id": "number", "full_name": "name", "email": "email",
                                    "phone": "number"})
    return idx


def test_edm_stores_hashes_only_and_matches_records():
    idx = _edm()
    assert idx.datasets()[0]["records"] == 2
    assert b"Levinson" not in json.dumps(idx._datasets).encode()
    hits = idx.scan("Please call dana levinson on +972 54 555 0101 today")
    assert hits and {f.entity_type for f in hits} == {"EDM_MATCH"} and hits[0].detector == "edm"
    assert hits[0].category == Category.PII


def test_edm_min_fields_and_unique_columns():
    idx = _edm()
    assert idx.scan("Dana Levinson joined the meeting") == []  # one non-unique field
    assert idx.scan("Lunch with Dana Levinson. Unrelated: 052 555 0199") == []  # fields of different records
    assert idx.scan("id 204518733 please")  # a unique id column is enough on its own
    assert idx.remove("customers") and not idx.scan("id 204518733 please")


DOC = (
    "The Orion pricing model computes the regional discount from the trailing twelve month volume, "
    "the competitor index and the customer tier. Tier one customers receive a base reduction of eleven "
    "percent which is capped by the quarterly margin floor agreed with finance. The model is reviewed "
    "every quarter by the commercial board and must never be shared with distributors or resellers. "
    "Exceptions require written approval from the chief revenue officer and are logged in the deal desk."
)


def test_fingerprint_detects_an_excerpt_not_unrelated_text():
    idx = FingerprintIndex(threshold=0.3)
    idx.register("Orion pricing", DOC.encode(), "orion.txt")
    excerpt = "Hi, summarise this: " + DOC[95:330]
    found = idx.scan(excerpt, "s1")
    assert found and found[0].entity_type == "DOC_FINGERPRINT" and found[0].detector == "fingerprint"
    assert "Orion pricing" in found[0].reason
    unrelated = ("Our team offsite is on Thursday. Please bring a laptop, the quarterly slides and ideas for the "
                 "volunteering day. Lunch will be served at noon in the main hall next to the reception desk.")
    assert idx.scan(unrelated, "s2") == []
    assert any(m.get("exact") for m in idx.scan_file(DOC.encode(), "copy.txt"))


async def test_ip_markers_and_code_names_in_dlp_engine():
    det = DLPDetector(use_presidio=False)
    det.set_code_names(["Project Nightjar"])
    segs = [Segment("a", "body", "PROPRIETARY AND CONFIDENTIAL. Status of project nightjar launch."),
            Segment("b", "body", "This is confidential between us, but the launch is proprietary tech.")]
    result = await det.analyze(segs)
    by_seg = {}
    for f in result.findings:
        by_seg.setdefault(f.segment_id, set()).add((f.detector, f.entity_type))
    assert ("ip", "CONFIDENTIALITY_MARKING") in by_seg["a"]
    assert ("ip", "PROJECT_CODENAME") in by_seg["a"]
    assert not any(d == "ip" for d, _ in by_seg.get("b", set()))


async def test_edm_is_wired_into_the_dlp_engine():
    det = DLPDetector(use_presidio=False)
    det.edm = _edm()
    result = await det.analyze([Segment("s", "body", "yossi.a@example.com")])
    assert any(f.detector == "edm" for f in result.findings)


def _docx(custom_xml: str | None = None) -> bytes:
    import docx

    buf = io.BytesIO()
    d = docx.Document()
    d.add_paragraph("Quarterly plan")
    d.save(buf)
    if custom_xml is None:
        return buf.getvalue()
    src = zipfile.ZipFile(io.BytesIO(buf.getvalue()))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "[Content_Types].xml":
                data = data.replace(b"</Types>", b'<Override PartName="/docProps/custom.xml" ContentType='
                                    b'"application/vnd.openxmlformats-officedocument.custom-properties+xml"/></Types>')
            z.writestr(item, data)
        z.writestr("docProps/custom.xml", custom_xml)
    return out.getvalue()


GUID = "1a2b3c4d-0000-4000-8000-1234567890ab"
CUSTOM = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
    'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
    f'<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="2" name="MSIP_Label_{GUID}_Enabled">'
    '<vt:lpwstr>true</vt:lpwstr></property>'
    f'<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="3" name="MSIP_Label_{GUID}_Name">'
    '<vt:lpwstr>Highly Confidential</vt:lpwstr></property></Properties>'
)


def test_reads_purview_label_from_docx():
    got = Labeler().read_label(_docx(CUSTOM), "plan.docx")
    assert got["label"] == "Highly Confidential" and got["source"] == "mip"
    assert got["label_id"].lower() == GUID


def _f(etype, cat, detector="regex"):
    return Finding("dlp", "s", 0, 4, etype, cat, Severity.HIGH, 0.9, detector)


def test_auto_label_rules():
    lab = Labeler()
    assert lab.auto_label([_f("CREDIT_CARD", Category.FINANCIAL)]) == "Highly Confidential"
    assert lab.auto_label([_f("EDM_MATCH", Category.PII, "edm")]) == "Highly Confidential"
    assert lab.auto_label([_f("EMAIL_ADDRESS", Category.PII)]) == "Confidential"
    assert lab.auto_label([_f("DOC_FINGERPRINT", Category.INTELLECTUAL_PROPERTY, "fingerprint")]) == "Confidential"
    assert lab.auto_label([]) == "Internal"
    custom = Labeler(rules=[{"label": "Public", "types": ["URL"]}], default_label="Public")
    assert custom.auto_label([_f("URL", Category.CUSTOM)]) == "Public"


def test_label_apply_round_trip_and_policy():
    lab = Labeler()
    label, source, new = lab.label_file("plan.docx", _docx(), [_f("CREDIT_CARD", Category.FINANCIAL)])
    assert (label, source) == ("Highly Confidential", "auto") and new
    assert lab.read_label(new, "plan.docx")["label"] == "Highly Confidential"
    again = lab.label_file("plan.docx", new, [])
    assert (again.label, again.source, again.new_bytes) == ("Highly Confidential", "manual", None)

    import pypdf

    w = pypdf.PdfWriter()
    w.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    w.write(buf)
    pdf = lab.apply_label(buf.getvalue(), "Confidential", "a.pdf")
    assert lab.read_label(pdf, "a.pdf")["label"] == "Confidential"

    assert lab.label_decision("Highly Confidential", "genai") == "block"
    assert lab.label_decision("Highly Confidential", "internal") is None
    assert lab.label_decision("Confidential", "email") == "block"
    assert lab.label_decision("Public", "genai") is None
    assert lab.reason("Confidential", "genai", "block").startswith("LABEL_CONFIDENTIAL")
    status = lab.status()
    assert status["auto"] >= 1 and status["manual"] >= 1


def _png() -> bytes:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (3000, 1000), "white").save(buf, "PNG")
    return buf.getvalue()


async def test_gemma_vision_sends_image_parts_and_reports_unlocated():
    seen = []

    async def transport(body):
        seen.append(body)
        return json.dumps({"findings": [{"segment_id": "image:1", "evidence": "4111 1111 1111 1111",
                                         "entity_type": "CREDIT_CARD", "category": "FINANCIAL",
                                         "severity": "HIGH", "confidence": 0.9}]})

    g = GemmaAnalyzer(GemmaSettings(enabled=True, vision_max_px=800), transport)
    result = await g.analyze([], images=[("shot.png", "image/png", _png())])
    content = seen[0]["messages"][1]["content"]
    assert isinstance(content, list) and content[0]["type"] == "text"
    url = content[1]["image_url"]["url"]
    assert url.startswith("data:image/png;base64,")
    import base64

    from PIL import Image

    assert max(Image.open(io.BytesIO(base64.b64decode(url.split(",", 1)[1]))).size) <= 800
    f = result.findings[0]
    assert result.images == 1 and f.detector == "gemma_vision" and f.start is None and f.segment_id == "image:1"

    off = GemmaAnalyzer(GemmaSettings(enabled=True, vision=False), transport)
    seen.clear()
    await off.analyze([Segment("s", "body", "hello there")], images=[("shot.png", "image/png", _png())])
    assert isinstance(seen[0]["messages"][1]["content"], str)


async def test_reconcile_sends_dlp_hints_and_confirms():
    payloads = []

    async def transport(body):
        data = json.loads(re.search(r"\n(\{.*\})\n", body["messages"][1]["content"], re.S).group(1))
        payloads.append(data)
        return json.dumps({"findings": [], "verdicts": [
            {"hint_id": h["hint_id"], "confirmed": True, "confidence": 0.9, "reason": "real"}
            for h in data["dlp_hints"]]})

    seg = Segment("s", "body", "mail me at dana@example.com please")
    dlp = [Finding("dlp", "s", 11, 27, "EMAIL_ADDRESS", Category.PII, Severity.MEDIUM, 0.9, "regex",
                   value="dana@example.com")]
    correlated = correlate(dlp, [])
    assert correlated[0].status == "dlp_only"
    g = GemmaAnalyzer(GemmaSettings(enabled=True), transport)
    gemma, correlated, stats = await reconcile(g, [seg], dlp, [], correlated)
    hint = payloads[0]["dlp_hints"][0]
    assert hint["types"] == ["EMAIL_ADDRESS"] and (hint["start"], hint["end"]) == (11, 27)
    assert stats["status"] == "ok" and stats["confirmed"] == 1
    assert correlated[0].status == "agreed"
    assert any(f.detector == "gemma_reconcile" for f in gemma)


def _gemma_only(value_text: str, value: str, conf=0.95):
    seg = Segment("s", "body", value_text)
    a = value_text.index(value)
    g = Finding("gemma", "s", a, a + len(value), "PROJECT", Category.CONFIDENTIAL, Severity.HIGH, conf,
                "gemma", value=value)
    return correlate([], [g]), {"s": seg}


async def test_sync_auto_learn_requires_approval_then_dlp_detects():
    store = LearningStore(secret="test-secret")
    sync = SyncLearner(store, min_occurrences=3, min_confidence=0.8, requires_analyst_confirmation=True)
    for _ in range(2):
        sync.observe(*_gemma_only("status of Blue Heron rollout", "Blue Heron"))
    sync.observe(*_gemma_only("Blue Heron update", "Blue Heron", conf=0.5))  # below min_confidence
    assert sync.list_items()[0]["status"] == "observing"
    sync.observe(*_gemma_only("the Blue Heron numbers", "Blue Heron"))
    item = sync.list_items()[0]
    assert item["status"] == "pending" and "Blue Heron" not in json.dumps(sync.items)

    det = DLPDetector(use_presidio=False)
    det.learned = sync
    seg = Segment("x", "body", "any news on blue heron?")
    assert not any(f.detector == "learned" for f in (await det.analyze([seg])).findings)
    sync.approve(item["id"], by="admin")
    learned = [f for f in (await det.analyze([seg])).findings if f.detector == "learned"]
    assert learned and seg.text[learned[0].start:learned[0].end] == "blue heron"
    assert [a["action"] for a in sync.audit_trail()][:2] == ["approved", "pending"]
    assert sync.status()["learned_items"] == 1 and sync.status()["pending_approvals"] == 0


def test_sync_analyst_confirmation_and_false_positive_feedback():
    store = LearningStore(secret="test-secret")
    sync = SyncLearner(store, min_occurrences=5, requires_analyst_confirmation=True)
    correlated, by_id = _gemma_only("ship Red Kite soon", "Red Kite")
    sync.observe(correlated, by_id)
    fp = sync.list_items()[0]["fp"]
    case = {"id": "c1", "label": "true_positive", "analyst": "amy",
            "findings": [{"fp": fp, "types": ["PROJECT"], "sources": ["gemma"]}]}
    store.record_feedback(case, {"excerpt": "ship [PROJECT] soon"})
    assert sync.list_items()[0]["status"] == "active"

    store.record_feedback({**case, "id": "c2", "label": "false_positive"}, {"excerpt": "ship [PROJECT] soon"})
    assert sync.list_items()[0]["status"] == "rejected"
    assert "KNOWN FALSE POSITIVES" in store.false_positive_context(5)
