"""Overview analytics, /events filters and drill-down links."""

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from src.dlp_engine import DLPEngine
from src.dual import analytics
from src.dual.dashboard import create_app, ensure_admin
from tests.test_dual_addon import AWS, flow, make_addon

NOW = 1_800_000_000.0
CARD = {"types": ["CREDIT_CARD"], "category": "FINANCIAL", "severity": "CRITICAL", "sources": ["dlp"], "status": "dlp_only"}
KEY = {"types": ["AWS_ACCESS_KEY"], "category": "SECRET", "severity": "HIGH", "sources": ["dlp", "gemma"], "status": "both"}
NAME = {"types": ["PERSON"], "category": "PII", "severity": "MEDIUM", "sources": ["gemma"], "status": "gemma_only"}


def ev(**kw):
    base = {"ts": NOW - 60, "direction": "request", "action": "allow", "client": "10.0.0.7", "destination": "x.example",
            "findings": [], "reasons": [], "bytes_out": 0, "bytes_in": 0}
    return {**base, **kw}


EVENTS = [
    ev(action="block", user="dana", app="ChatGPT", app_category="genai", activity="prompt", destination="chatgpt.com",
       findings=[CARD], bytes_out=500),
    ev(action="alert", user="dana", app="Dropbox", app_category="cloud_storage", activity="upload",
       destination="www.dropbox.com", findings=[KEY], bytes_out=4000, label="Highly Confidential",
       files=[{"name": "a.txt", "sensitivity": "Highly Confidential", "label_source": "manual"}]),
    ev(action="allow", client="10.0.0.8", app="Gemini", app_category="genai", activity="prompt",
       destination="gemini.google.com", bytes_out=100, bytes_in=900),
    ev(action="mask", client="127.0.0.1", findings=[NAME], bytes_out=50),
    ev(action="block", ts=NOW - 7200, findings=[CARD]),
]


def test_classification_buckets():
    b = analytics.bucket_of
    assert b(CARD) == "pci" and b(KEY) == "secrets" and b(NAME) == "pii"
    assert b({"types": ["PASSWORD"], "category": "CREDENTIAL"}) == "credentials"
    assert b({"types": ["CONFIDENTIALITY_MARKING"], "category": "CONFIDENTIAL"}) == "confidential"
    assert b({"types": ["DOC_FINGERPRINT"]}) == "ip" and b({"types": ["IBAN"], "category": "FINANCIAL"}) == "financial"


def test_overview_sections_aggregate_real_events():
    ov = analytics.overview(EVENTS, "1h", now=NOW, hide=lambda ip: ip.startswith("127."))
    assert ov["total"] == 4 and [k["value"] for k in ov["kpis"]] == [4, 1, 1, 0, 1]
    assert {r["key"] for r in ov["classification"]["rows"]} == {"pci", "secrets", "pii"}
    g = ov["genai"]
    assert (g["requests"], g["prompts"], g["blocked"], g["sensitive"]) == (2, 2, 1, 1)
    assert "CREDIT_CARD" in g["types"] and "app=ChatGPT" in str(g["usage"])
    x = ov["exfil"]
    assert (x["up"], x["down"], x["blocked"], x["sensitive"]) == (4650, 900, 500, 3)
    dest = {r["name"]: r for r in ov["destinations"]["rows"]}
    assert dest["ChatGPT"]["blocked"] == 1 and dest["Dropbox"]["bytes_out"] == 4000
    risky = ov["risky"]
    assert [r["key"] for r in risky["users"]] == ["dana"] and risky["users"][0]["genai"] == 1
    assert "127.0.0.1" not in [r["key"] for r in risky["all_endpoints"]]  # the server itself is never a user
    assert risky["uploads"] == 1
    eng = {r["name"]: r["value"] for r in ov["engines"]["rows"]}
    assert eng["DLP engine detections"] == 2 and eng["AI engine detections"] == 2
    assert eng["Combined (both agreed)"] == 1 and eng["Unique to AI"] == 1 and eng["Unique to DLP"] == 1
    assert ov["labels"]["total"] == 1 and "label=Highly+Confidential" in str(ov["labels"]["chart"])
    assert "/events?" in str(ov["donut"]) and "/events?" in str(ov["timeline"])


def test_false_positives_and_describe():
    cases = [{"status": "closed", "label": "false_positive", "findings": [NAME]},
             {"status": "open", "label": "false_positive", "findings": [CARD]}]
    assert analytics.false_positives(cases) == {"ai": 1}
    assert analytics.describe(EVENTS[0]) == "Sensitive information detected in external AI prompt"
    assert analytics.describe(EVENTS[1]) == "Highly Confidential document upload detected"


def test_filters_and_chips():
    f = analytics.clean_filters({"user": "dana", "action": "nope", "engine": "gemma", "range": "1h", "x": "y"})
    assert f == {"user": "dana", "engine": "ai", "range": "1h"}
    got = analytics.filter_events(EVENTS, f, now=NOW)
    assert [e["app"] for e in got] == ["Dropbox"]
    pick = lambda **q: analytics.filter_events(EVENTS, analytics.clean_filters(q), now=NOW)  # noqa: E731
    assert len(pick(type="credit_card")) == 2 and len(pick(type="CREDIT_CARD", range="1h")) == 1
    assert len(pick(category="secrets")) == 1 and len(pick(ip="10.0.0.8")) == 1
    assert len(pick(action="block", app_category="genai")) == 1 and len(pick(sensitive="no")) == 1
    assert len(pick(label="highly confidential")) == 1 and len(pick(engine="dlp_only")) == 2
    chips = analytics.chips({"user": "dana", "action": "block"})
    assert chips[0]["href"] == "/events?action=block" and chips[1]["href"] == "/events?user=dana"


def test_rollup_survives_restart(tmp_path):
    path = tmp_path / "rollup.json"
    r = analytics.Rollup(path)
    for e in EVENTS:
        r.add({**e, "ts": e["ts"] - NOW + __import__("time").time()})
    r.save()
    again = analytics.Rollup(path)
    ov = analytics.overview([], "30d", rollup=again)
    assert ov["from_rollup"] and ov["total"] == 5 and ov["exfil"]["up"] == 4650


def test_24h_and_today_use_rollup_when_memory_is_short(tmp_path):
    r = analytics.Rollup(tmp_path / "rollup.json")
    for e in EVENTS:
        r.add(e)
    for rng in ("24h", "today"):
        ov = analytics.overview([], rng, now=NOW, rollup=r)  # e.g. right after a restart
        assert ov["from_rollup"] and ov["total"] == 5
    held = analytics.overview(EVENTS, "1h", now=NOW, rollup=r)
    assert not held["from_rollup"] and held["total"] == 4


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def login(addon, monkeypatch):
    monkeypatch.setenv("BMDLP_ADMIN_PASSWORD", "pw-123456")
    ensure_admin(addon.runtime)
    client = TestClient(create_app(addon.runtime))
    client.post("/login", data={"username": "admin", "password": "pw-123456"})
    return client


def test_pages_render_with_drill_down(engine, tmp_path, monkeypatch):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    asyncio.run(addon.request(flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())))
    asyncio.run(addon.request(flow(json.dumps({"prompt": "hello there"}).encode())))
    client = login(addon, monkeypatch)
    page = client.get("/?range=24h").text
    for heading in ("Live monitoring", "Traffic analysis", "Data exfiltration", "Decisions", "Sensitive data found",
                    "Data labeling", "GenAI security", "Top destinations", "Risky users", "Inspection latency",
                    "AI vs DLP", "Latest events"):
        assert heading in page, heading
    assert "/events?action=block&amp;range=24h" in page and "\u2014" not in page
    for path in ("/events", "/users", "/cases", "/rules", "/alerts", "/siem", "/intelligence", "/settings"):
        r = client.get(path)
        assert r.status_code == 200 and "\u2014" not in r.text, path

    blocked = client.get("/events?type=AWS_ACCESS_KEY&action=block").text
    assert "Data type" in blocked and "AWS_ACCESS_KEY" in blocked and "/events?action=block" in blocked  # chip removes type
    api = client.get("/api/events?action=block").json()
    rows = api if isinstance(api, list) else api.get("events", [])
    assert rows and all(e["action"] == "block" for e in rows)
    api = client.get("/api/events?action=allow&type=AWS_ACCESS_KEY").json()
    assert not (api if isinstance(api, list) else api.get("events", []))


def test_edm_upload_and_remove(engine, tmp_path, monkeypatch):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    client = login(addon, monkeypatch)
    page = client.get("/rules").text
    csrf = page.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    csv = b"name,email,account\nDana Levi,dana@corp.example,4401-22-778\nOmer Bar,omer@corp.example,5512-90-113\n"
    r = client.post("/rules/edm/upload", data={"csrf": csrf, "name": "customers", "category": "PII", "severity": "HIGH"},
                    files={"file": ("c.csv", csv, "text/csv")}, follow_redirects=False)
    assert r.status_code == 303
    assert "customers" in [d["name"] for d in addon.runtime.detection.edm_datasets()]
    assert "customers" in client.get("/rules").text
    r = client.post("/rules/edm/remove", data={"csrf": "bad", "name": "customers"}, follow_redirects=False)
    assert r.status_code in (400, 403)
    client.post("/rules/edm/remove", data={"csrf": csrf, "name": "customers"}, follow_redirects=False)
    assert not addon.runtime.detection.edm_datasets()


def test_today_range_starts_at_local_midnight():
    from src.dual import charts
    midnight = charts.day_start(NOW)
    fr = charts.frame("today", NOW)
    assert (fr["start"], fr["end"], fr["n"]) == (midnight, midnight + 86400, 24)
    events = [ev(ts=midnight - 1), ev(ts=midnight + 1)]
    assert analytics.filter_events(events, analytics.clean_filters({"range": "today"}), NOW) == events[1:]


def test_live_fingerprint_changes_with_traffic(engine, tmp_path, monkeypatch):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    client = login(addon, monkeypatch)
    page = client.get("/").text
    assert '<main data-live>' in page and 'src="/live.js"' in page and 'http-equiv="refresh"' not in page
    assert client.get("/live.js").status_code == 200
    before = client.get("/api/live").json()["v"]
    asyncio.run(addon.request(flow(json.dumps({"prompt": "hello there"}).encode())))
    assert client.get("/api/live").json()["v"] != before
    assert TestClient(create_app(addon.runtime)).get("/api/live", follow_redirects=False).status_code == 303
