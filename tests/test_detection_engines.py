"""EDM, document fingerprinting, IP detection, sensitivity labels, Gemma
vision and the DLP <-> AI sync layer."""

import io
import json
import re
import zipfile

from src.dual.correlation import correlate, reconcile
from src.dual.dlp_detector import DLPDetector, detect_source_code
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


def test_source_code_score_tiers():
    prose = "We had a class on Monday.\nThe function of the team is delivery.\nPlease select one from the list."
    assert detect_source_code(prose) is None
    # One definition alone is below the monitor tier.
    assert detect_source_code("def main():\n    pass") is None
    snippet = detect_source_code("import os\n\ndef main():\n    x = os.getcwd()\n    return x\n")
    assert snippet.tier == "alert" and snippet.severity == Severity.MEDIUM and snippet.language == "python"
    assert {"function", "import", "code_lines"} <= set(snippet.signals)
    with_secret = detect_source_code(
        "const axios = require('axios');\nconst apiKey = 'abcdef123456';\nfunction go(a) {\n  return axios.get(a);\n}\n"
    )
    assert with_secret.tier == "review" and with_secret.severity == Severity.HIGH and "secret" in with_secret.signals
    key = detect_source_code("import os\ndef sign():\n    k = '''\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n'''\n")
    assert key.severity == Severity.CRITICAL
    # A secret in prose is not source code; the credential patterns report it.
    assert detect_source_code("my config: password = 'hunter2hunter2'") is None
    # A long block keeps its pre-scoring guarantee of at least the alert tier.
    assert detect_source_code("\n".join(["SELECT id FROM users WHERE id = 1;"] * 10)).tier == "alert"


def test_source_code_languages_iac_and_file_extension():
    cases = {
        "kubernetes": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
        "dockerfile": "FROM python:3.12\nWORKDIR /app\nCOPY . .\nRUN pip install -r req.txt\n",
        "terraform": 'provider "aws" {\n  region = "us-east-1"\n}\nresource "aws_s3_bucket" "b" {\n}\n',
        "ansible": "- hosts: web\n  become: true\n  tasks:\n    - name: install\n      apt:\n        name: nginx\n",
        "powershell": "$svc = Get-Service -Name x\n$out = $svc | Select-Object Status\nSet-Content out.txt $out\n",
        "html": "<!DOCTYPE html>\n<html>\n<script src='a.js'></script>\n</html>\n",
    }
    for language, text in cases.items():
        found = detect_source_code(text)
        assert found and found.language == language, (language, found)
    # A code file name adds to content evidence but is not enough on its own.
    config_map = "apiVersion: v1\nkind: ConfigMap\n"
    assert detect_source_code(config_map) is None
    assert "code_extension" in detect_source_code(config_map, file_name="deploy/cm.yaml").signals
    assert detect_source_code("hello\nworld", file_name="notes.py") is None


def test_source_code_signatures_ast_and_org_sensitivity():
    import re

    from src.dual.dlp_detector import OrgContext

    py = detect_source_code("import os\n\n@app.route('/x')\ndef main():\n    try:\n        return os.getcwd()\n"
                            "    except OSError:\n        raise\n")
    assert py.ast_verified and py.code_confidence == 100 and py.sensitivity == 0
    assert {"language_marker", "exception_handling"} <= set(py.signals)
    # Python-looking prose neither parses nor reaches the monitor tier.
    assert detect_source_code("Here is what happened:\nWe need to fix it:\nimport this right away\nOk:") is None
    cs = detect_source_code("[Authorize]\npublic class HomeController : Controller {\n  [HttpGet]\n"
                            "  public IActionResult Index() {\n    return View();\n  }\n}\n")
    assert cs.language == "java/c#" and {"language_marker", "call_block"} <= set(cs.signals)

    java = ("package com.acme.billing;\nimport java.util.List;\n@Service\npublic class Billing {\n"
            "  public void run() {\n    String url = \"https://db01.acme.com/billing\";\n  }\n}\n")
    generic = detect_source_code(java)
    assert generic.sensitivity == 0 and generic.tier == "alert"
    org = OrgContext.build(["acme.com"], ["com.acme"], ["acme/payments-api"], re.compile(r"(?i)\bnightjar\b"))
    owned = detect_source_code(java, org=org)
    assert owned.code_confidence == generic.code_confidence
    assert {"internal_namespace", "internal_host"} <= set(owned.signals) and owned.sensitivity == 45

    js = ("// Nightjar sync, see acme/payments-api\nconst db = require('pg');\nconst host = 'pg01.corp';\n"
          "const token = 'Zx9kQ2mP8vL4nR7tW1yB3cD6';\nfunction go() {\n  return db.connect(host);\n}\n")
    risky = detect_source_code(js, org=org)
    assert {"high_entropy_string", "internal_repository", "internal_host", "project_name"} <= set(risky.signals)
    assert risky.sensitivity == 100 and risky.tier == "review" and risky.severity == Severity.HIGH


async def test_source_code_inside_json_and_base64_is_detected():
    import base64

    from src.dual.normalize import normalize

    code = "import os\n\ndef main():\n    x = os.getcwd()\n    return x\n"
    body = json.dumps({"prompt": code, "file": base64.b64encode(code.encode() * 20).decode()}).encode()
    norm = normalize("/v1/chat", [], [], body, "application/json")
    result = await DLPDetector(use_presidio=False).analyze(norm.segments)
    where = {norm.segment(f.segment_id).location for f in result.findings if f.entity_type == "SOURCE_CODE"}
    assert where == {"body:$.prompt", "body:$.file#decoded:base64"}


async def test_source_code_finding_uses_upload_file_name():
    from src.dual.normalize import normalize

    body = (b"--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"cm.yaml\"\r\n"
            b"Content-Type: text/plain\r\n\r\napiVersion: v1\nkind: ConfigMap\n\r\n--b1--\r\n")
    norm = normalize("/upload", [], [], body, "multipart/form-data; boundary=b1")
    assert any(s.file_name == "cm.yaml" for s in norm.segments)
    result = await DLPDetector(use_presidio=False).analyze(norm.segments)
    code = [f for f in result.findings if f.entity_type == "SOURCE_CODE"]
    assert code and code[0].severity == Severity.LOW and "monitor" in code[0].reason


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
