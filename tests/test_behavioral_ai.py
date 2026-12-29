"""Behavioral AI: tenant-aware CASB, context ingestion, peer groups, risk-adaptive
protection, justification NLP, Security Copilot, tuning, discovery, model
governance and their runtime / dashboard / portal integration."""

import asyncio
import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from src.config import BehavioralAIConfig
from src.dlp_engine import DLPEngine
from src.dual import copilot, discovery, justification, tenants
from src.dual.behavioral_ai import BehavioralAI
from src.dual.context import ContextHub
from src.dual.dashboard import create_app, ensure_admin
from src.dual.modelgov import ModelRegistry
from src.dual.normalize import normalize
from src.dual.peers import PeerAnalytics
from src.dual.risk_adaptive import RiskModel
from src.dual.tuning import Tuning
from tests.test_dual_addon import EMAIL, _event, flow, make_addon
from tests.test_dual_intelligence import portal

NOW = 1_800_000_000.0


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


class Events:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.capacity = 1000

    def recent(self, n):
        return list(reversed(self.rows))[:n]


def bcfg(**kw) -> BehavioralAIConfig:
    return BehavioralAIConfig(**kw)


# ------------------------------------------------------------ tenants (CASB)

def test_tenant_detection_and_policy():
    gist = tenants.detect("gist.github.com", "/bob/abc")
    assert gist["provider"] == "github" and gist["personal"]
    assert tenants.detect("github.com", "/acme-corp/app")["tenant"] == "acme-corp"
    assert tenants.detect("github.com", "/settings/profile") is None
    assert tenants.detect("onedrive.live.com", "/")["personal"]
    assert tenants.detect("acme-my.sharepoint.com", "/personal/x")["tenant"] == "acme"
    assert tenants.detect("drive.google.com", "/drive", query="authuser=jo@gmail.com")["personal"]
    assert tenants.detect("drive.google.com", "/a/acme.com/drive")["tenant"] == "acme.com"
    assert tenants.detect("files.example", "/x", {"X-Tenant": "t1"}, tenant_headers={"files.example": "X-Tenant"}
                          )["tenant"] == "t1"

    cfg = bcfg(casb={"corporate_tenants": {"github": ["acme-*"], "google": ["acme.com"]}}).casb
    pol = tenants.TenantPolicy(cfg)
    assert pol.classify(tenants.detect("github.com", "/acme-corp/app")) == "corporate"
    assert pol.classify(tenants.detect("github.com", "/rival/app")) == "external"
    personal = pol.decide(gist, "upload")
    assert personal["action"] == "block" and personal["reason"].startswith("CASB_TENANT:personal:github:bob:upload")
    assert pol.decide(tenants.detect("drive.google.com", "/a/acme.com/x"), "upload")["action"] == "allow"
    assert pol.decide(gist, "download")["action"] == "allow"  # downloading from anywhere is not restricted

    r = bcfg(casb={"restrictions": {"enabled": True, "microsoft_tenants": ["acme.onmicrosoft.com"],
                                    "google_domains": ["acme.com"]}}).casb
    pol = tenants.TenantPolicy(r)
    assert pol.restriction_headers("login.microsoftonline.com")["Restrict-Access-To-Tenants"] == "acme.onmicrosoft.com"
    assert pol.restriction_headers("mail.google.com") == {"X-GoogApps-Allowed-Domains": "acme.com"}
    assert pol.restriction_headers("example.com") == {}


# ------------------------------------------------------------ justification NLP

@pytest.mark.parametrize("text,verdict", [
    ("testing", "insufficient"),
    ("asdfasdf asdfasdf", "insufficient"),
    ("customer asked", "needs_verification"),
    ("Sending the Q3 vendor invoice to our auditors at KPMG for the annual audit, approved in ticket INC-1234 "
     "by my manager.", "sufficient"),
])
def test_justification_verdicts(text, verdict):
    event = {"destination": "share.kpmg.example", "findings": [{"category": "FINANCIAL", "types": ["IBAN"]}],
             "identity": {"department": "Finance", "title": "Accountant"}}
    a = justification.analyze(text, event)
    assert a["verdict"] == verdict, a
    assert -10 <= a["risk_delta"] <= 15 and a["note"].startswith("one contextual signal")


def test_reused_justification_is_flagged():
    event = {"destination": "x.example", "findings": []}
    text = "Uploading the weekly status report for the client project review"
    first = justification.analyze(text, event)
    history = [{"hash": first["signals"]["hash"], "destination": "y.example", "classes": []}] * 3
    again = justification.analyze(text, event, history)
    assert again["quality"] < first["quality"]


# ------------------------------------------------------------ risk-adaptive model

def comps(**kw):
    return {**{k: 0 for k in ("user", "sensitivity", "destination", "activity", "deviation", "context")}, **kw}


def test_risk_ladder_gating_and_phase_caps():
    cfg = bcfg().risk
    m = RiskModel(cfg)
    content_only = m.evaluate(comps(sensitivity=100, destination=55, activity=60), {}, True, "enforce")
    assert content_only["level"] == "none" and content_only["target"] is None  # left to the DLP policy
    hot = comps(sensitivity=100, destination=85, activity=70, deviation=90, context=80, user=80)
    enforce = m.evaluate(hot, {}, True, "enforce")
    assert enforce["level"] == "block" and enforce["target"] == "block" and enforce["high_confidence"]
    assert any("deviation" in x for x in enforce["explanation"])
    monitor = m.evaluate(hot, {}, True, "monitor")
    assert monitor["level"] == "silent_alert" and monitor["would_level"] == "block" and monitor["target"] == "alert"
    coach_unvalidated = m.evaluate(hot, {}, False, "coach")
    assert coach_unvalidated["level"] == "justify" and coach_unvalidated["target"] == "warn"
    one_indicator = m.evaluate(comps(deviation=100, context=100), {}, False, "enforce")
    assert one_indicator["level"] != "block"  # a deviation alone never blocks


# ------------------------------------------------------------ context ingestion

def test_context_auth_ingest_adjustments_and_edr_sequence():
    clock = Clock()
    audits = []
    cfg = bcfg(context={"api_tokens": ["tok-1"], "hmac_secret": "s3cret"}).context
    hub = ContextHub(cfg, audit=lambda a, **k: audits.append(a), clock=clock)
    assert hub.authenticate({"authorization": "Bearer tok-1"}, b"")
    assert not hub.authenticate({"authorization": "Bearer nope"}, b"")
    body = b'[{"x":1}]'
    sig = "sha256=" + hmac.new(b"s3cret", f"{NOW}".encode() + b"." + body, hashlib.sha256).hexdigest()
    headers = {"x-bmdlp-signature": sig, "x-bmdlp-timestamp": f"{NOW}"}
    assert hub.authenticate(headers, body)
    assert not hub.authenticate(headers, body)  # replay
    assert not hub.authenticate(headers, b"tampered")
    sig2 = "sha256=" + hmac.new(b"s3cret", f"{NOW + 1}".encode() + b"." + body, hashlib.sha256).hexdigest()
    legacy = {"x-aidlp-signature": sig2, "x-aidlp-timestamp": f"{NOW + 1}"}
    assert hub.authenticate(legacy, body)  # senders using the pre-rename header names

    res = hub.ingest("hr", "generic", [
        {"type": "hr", "kind": "offboarding", "user": "Bob@Acme.com", "ts": NOW - 3600,
         "attrs": {"department": "Engineering", "job_title": "Developer"}, "source_id": "w1"},
        {"type": "hr", "kind": "offboarding", "user": "bob@acme.com", "ts": NOW - 3600, "source_id": "w1"},
        {"type": "hr", "kind": "promotion??", "user": "bob@acme.com", "ts": NOW},
        {"type": "hr", "kind": "hire", "user": "", "ts": NOW},
        {"type": "hr", "kind": "hire", "user": "x@acme.com", "ts": NOW + 86400},
    ])
    assert res["accepted"] == 1 and len(res["rejected"]) == 4
    assert {r["reason"] for r in res["rejected"]} >= {"duplicate", "no identity to associate", "timestamp in the future"}
    key = hub.resolve("u:bob@acme.com")
    ctx = hub.risk_context(key)
    assert ctx["points"] == 20 and ctx["profile"]["department"] == "Engineering"
    assert "not a finding" in ctx["adjustments"][0]["explanation"]
    assert "context_risk_adjustment" in audits

    hub.ingest("edr", "generic", [{"type": "edr", "kind": "archive_created", "user": "bob@acme.com",
                                   "ts": NOW - 600, "device": "LT-1", "source_id": "e1"}])
    assert hub.edr_sequence(key, external_transfer=False)["points"] == 0
    seq = hub.edr_sequence(key, external_transfer=True)
    assert seq["points"] == 30 and "archive created" in seq["explanation"]
    clock.t += 4 * 3600
    assert hub.edr_sequence(key, True)["points"] == 0  # outside the correlation window

    adj = hub.risk_context(key)["adjustments"][0]["id"]
    assert hub.revoke_adjustment(adj, "admin", "HR record was wrong")
    assert hub.risk_context(key)["points"] == 0
    with pytest.raises(ValueError):
        hub.ingest("hr", "nosuchvendor", [])


def test_edr_attribution_by_ip_of_a_verified_user():
    hub = ContextHub(bcfg().context, clock=Clock())
    hub.note_ip("10.0.0.5", "u:carol", NOW - 60)
    res = hub.ingest("edr", "generic", [{"type": "edr", "kind": "removable_media", "ip": "10.0.0.5", "ts": NOW - 30}])
    assert res["accepted"] == 1 and hub.edr["carol"][0]["attrs"]["attributed_by"] == "ip"


# ------------------------------------------------------------ peer groups

def test_peer_rarity_flags_what_the_team_does_not_do():
    p = PeerAnalytics(bcfg().peers, clock=Clock())
    for i in range(6):
        p.set_attrs(f"u:dev{i}", "Engineering", "Senior Software Engineer")
        p.observe(f"u:dev{i}", ["site:github.com", "app:GitHub|upload"])
    usual = p.assess("u:dev0", ["site:github.com"])
    assert usual["group"] == "engineering / software engineer" and usual["points"] == 0
    rare = p.assess("u:dev0", ["tenant:personal|github", "flow:SOURCE_CODE>external>ChatGPT"])
    assert rare["points"] == 40 and len(rare["rare"]) == 2 and "fewer than" in rare["detail"]
    assert p.assess("u:loner", ["site:x"])["group"] == ""  # no group, no peer signal


# ------------------------------------------------------------ hub

def gist_upload(**kw):
    return {"user_key": "u:bob@acme.com", "destination": "gist.github.com", "app": "GitHub",
            "app_category": "code_hosting", "activity": "upload", "channel": "web", "bytes_out": 2000,
            "tenant": {"provider": "github", "tenant": "bob", "personal": True, "evidence": "gist"},
            "identity": {"username": "bob@acme.com", "department": "Engineering"},
            "findings": [{"category": "SOURCE_CODE", "types": ["SOURCE_CODE"], "severity": "HIGH"}], **kw}


def test_hub_assess_caps_casb_by_phase_and_explains():
    clock = Clock()
    hub = BehavioralAI(bcfg(context={"api_tokens": ["t"]}), clock=clock)
    plan = hub.assess(gist_upload())
    casb = [a for a in plan["actions"] if a["reason"].startswith("CASB_TENANT")]
    assert plan["phase"] == "monitor" and casb[0]["target"] == "alert" and casb[0]["would"] == "block"
    assert plan["tenant"]["kind"] == "personal" and plan["components"]["destination"] == 85
    hub.set_phase("enforce", "admin", "baseline complete")
    assert [a["target"] for a in hub.assess(gist_upload())["actions"] if a["reason"].startswith("CASB")] == ["block"]
    with pytest.raises(ValueError):
        hub.set_phase("yolo", "admin")

    hub.context.ingest("hr", "generic", [{"type": "hr", "kind": "terminated", "user": "bob@acme.com", "ts": NOW - 60}])
    hub.context.ingest("edr", "generic", [{"type": "edr", "kind": "archive_created", "user": "bob@acme.com",
                                           "ts": NOW - 60}])
    plan = hub.assess(gist_upload())
    assert plan["components"]["context"] == 60 and plan["edr"]["kinds"] == ["archive_created"]
    assert any("terminated" in x for x in plan["explanation"])
    assert hub.assess({"broken": object()}) is None or True  # never raises


def test_hub_justification_review_holds_insufficient_and_feeds_risk():
    hub = BehavioralAI(bcfg(), clock=Clock())
    ev = {"id": "e1", "user_key": "u:bob", "destination": "x.example", "findings": []}
    r = hub.justification_review(ev, "testing")
    assert r["verdict"] == "insufficient" and r["hold"]
    assert hub._justification_points("u:bob") > 0
    stats = hub.overview()["justifications"]
    assert stats["insufficient"] == 1 and stats["recent"][0]["event_id"] == "e1"


# ------------------------------------------------------------ copilot

def test_copilot_separates_facts_conclusions_and_hypotheses():
    k = "u:dana"
    events = [
        {"id": "a1", "ts": NOW - 3000, "user_key": k, "user": "dana", "direction": "request", "action": "allow",
         "activity": "download", "app": "Salesforce", "app_category": "crm", "destination": "acme.my.salesforce.com",
         "tenant": {"kind": "corporate", "provider": "salesforce"}, "bytes_in": 9_000_000, "findings": []},
        {"id": "a2", "ts": NOW - 1200, "user_key": k, "user": "dana", "direction": "request", "action": "alert",
         "activity": "prompt", "app": "ChatGPT", "app_category": "genai", "destination": "chatgpt.com",
         "bytes_out": 40_000, "findings": [{"category": "PII", "types": ["CUSTOMER_RECORD"]}],
         "behavioral": {"score": 72, "level": "justify", "explanation": ["deviation 80"]}},
    ]
    ctx = [{"id": "ctx-1", "ts": NOW - 2000, "type": "edr", "kind": "archive_created", "device": "LT-9", "source": "edr"}]
    inc = copilot.build(k, "dana", events, ctx, NOW, 86400, baseline={"daily_bytes_out": 5000})
    refs = {r["ref"] for r in inc["timeline"]}
    assert refs == {"evt:a1", "evt:a2", "ctx:ctx-1"}
    assert all(set(f["refs"]) <= refs for f in inc["facts"])
    texts = " ".join(c["text"] for c in inc["conclusions"])
    assert "external AI service" in texts and "typical daily volume" in texts
    assert any("legitimate business workflow" in h["text"] for h in inc["hypotheses"])
    assert inc["narrative"].startswith("VERIFIED FACTS.") and "HYPOTHESES (unverified)" in inc["narrative"]

    async def liar(system, user):
        return json.dumps({"narrative": "Dana stole data [evt:zzz]."})

    async def good(system, user):
        return json.dumps({"narrative": "Dana sent customer records to ChatGPT [evt:a2]."})

    assert "rejected" in asyncio.run(copilot.llm_narrative(inc, liar))["llm_error"]
    assert asyncio.run(copilot.llm_narrative(inc, good))["narrative_source"].startswith("llm")


# ------------------------------------------------------------ tuning

def canva_event(i):
    return {"id": f"c{i}", "ts": NOW - i, "direction": "request", "action": "warn", "user_key": f"u:m{i % 4}",
            "app": "Canva", "activity": "upload", "reasons": ["DLP_ONLY:PII:PERSON->warn"],
            "identity": {"department": "Marketing"}, "findings": [{"severity": "MEDIUM"}]}


def test_tuning_proposes_scoped_exception_only_after_approval():
    clock = Clock()
    t = Tuning(bcfg(tuning={"require_distinct_approver": True}).tuning, clock=clock)
    events = [canva_event(i) for i in range(14)]
    for e in events[:12]:
        t.record_outcome(e, "false_positive", "soc")
    [p] = t.analyze(events)
    assert p["kind"] == "exception" and p["scope"] == {"rule": "PII:PERSON", "app": "Canva",
                                                       "department": "marketing", "activity": "upload"}
    assert p["stats"]["benign"] == 12 and 0.6 <= p["confidence"] < 1 and p["security_implications"]
    feats = {**canva_event(99), "app": "Canva"}
    assert t.match("exception", feats, feats["reasons"]) is None  # not approved yet
    assert t.approve(p["id"], "alice")["status"] == "pending_second_approval"
    with pytest.raises(ValueError):
        t.approve(p["id"], "alice")
    assert t.approve(p["id"], "bob")["status"] == "approved"
    assert t.match("exception", feats, feats["reasons"])["id"] == p["id"]
    assert t.match("exception", {**feats, "identity": {"department": "Engineering"}}, feats["reasons"]) is None
    t.revoke(p["id"], "alice", "campaign over")
    assert t.match("exception", feats, feats["reasons"]) is None


# ------------------------------------------------------------ discovery

def test_shadow_discovery_needs_recurrence_and_human_approval():
    text = ("CONFIDENTIAL - internal only. Project Bluefin pricing model for the 2027 launch. "
            "Do not distribute outside the steering group. " * 3)
    found = discovery.extract([text])
    assert any(t["term"] == "Bluefin" and t["kind"] == "project" for t in found["terms"]) and found["marked"]
    d = discovery.Discovery(bcfg().discovery, clock=Clock())
    for i in range(6):
        d.observe(found, {"user_key": f"u:{i % 3}", "app": "WeTransfer", "action": "allow", "event_id": f"e{i}",
                          "external": True})
    term = next(i for i in d.insights() if i["term"] == "Bluefin")
    assert term["users"] == 3 and term["exposure"] == "high" and term["proposal"]["type"] == "code_name"
    assert any(i["kind"] == "collection" for i in d.insights())
    assert d.decide(term["id"], "approved", "admin")["status"] == "approved"
    with pytest.raises(ValueError):
        d.decide(term["id"], "enforce-now", "admin")
    d2 = discovery.Discovery(bcfg().discovery, clock=Clock(), covered=lambda: {"bluefin"})
    d2.observe(found, {"user_key": "u:a", "event_id": "x"})
    assert not any(i["term"] == "Bluefin" for i in d2.insights())


# ------------------------------------------------------------ model governance

def test_model_calibration_activation_and_rollback():
    cfg = bcfg(models={"min_labels": 20, "require_distinct_approver": True})
    initial = {"weights": dict(cfg.risk.weights), "thresholds": {"silent_alert": 35, "coach": 50, "justify": 65,
                                                                 "block": 85}}
    reg = ModelRegistry(cfg.models, initial, clock=Clock())
    with pytest.raises(ValueError):
        reg.calibrate("alice")
    for i in range(30):
        real = i % 2 == 0
        c = comps(deviation=90 if real else 10, context=70 if real else 0, sensitivity=60, destination=50)
        assert reg.add_label(f"evt:{i}", "true_positive" if real else "false_positive", c, "eng" if i % 4 else "fin")
    assert reg.add_label("evt:0", "true_positive", comps(deviation=90, context=70, sensitivity=60, destination=50))
    assert reg.label_stats()["total"] == 30  # a relabel replaces, never duplicates
    cand = reg.calibrate("alice")
    assert cand["version"] == 2 and cand["status"] == "candidate" and cand["provenance"]["labels"] == 30
    assert set(cand["metrics"]) >= {"current", "candidate", "evaluated_on"} and "flagged" in cand["bias_check"]
    assert reg.active()["version"] == 1
    assert reg.activate(2, "alice")["status"] == "pending_second_approval"
    assert reg.activate(2, "bob")["status"] == "active" and reg.active()["version"] == 2
    assert reg.activate(1, "alice")["status"] == "active"  # rollback to a retired version
    assert [v["status"] for v in reg.listing()] == ["retired", "active"]


# ------------------------------------------------------------ runtime / dashboard / portal

@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def make_runtime(engine, tmp_path):
    return make_addon(engine, tmp_path, mode="rules", gemma_enabled=False).runtime


async def _inspect_gist(rt):
    identity = {"username": "bob", "verified": True, "auth_method": "kerberos", "department": "Engineering"}
    norm = normalize("/upload", [], [], b"def main():\n    return 42\n", "text/plain")
    tenant = {"provider": "github", "tenant": "bob", "personal": True, "evidence": "gist (user-owned)"}
    return await rt.inspect(norm, "r1", "gist.github.com", client="10.0.0.5", identity=identity,
                            extra={"channel": "web", "activity": "upload", "app": "GitHub",
                                   "app_category": "code_hosting", "tenant": tenant})


def test_runtime_applies_personal_tenant_policy_by_phase(engine, tmp_path):
    rt = make_runtime(engine, tmp_path)
    res = asyncio.run(_inspect_gist(rt))
    b = res.event["behavioral"]
    assert res.decision.action.value == "alert" and b["phase"] == "monitor"
    assert any(r.startswith("CASB_TENANT:personal:github") for r in res.decision.reason_codes)
    assert res.event["tenant"]["provider"] == "github"
    rt.behavioral.set_phase("enforce", "admin", "test")
    res = asyncio.run(_inspect_gist(rt))
    assert res.decision.action.value == "block"


def login(rt, monkeypatch):
    monkeypatch.setenv("BMDLP_ADMIN_PASSWORD", "pw-123456")
    ensure_admin(rt)
    client = TestClient(create_app(rt))
    client.post("/login", data={"username": "admin", "password": "pw-123456"})
    return client


def test_dashboard_pages_roles_and_context_api(engine, tmp_path, monkeypatch):
    rt = make_runtime(engine, tmp_path)
    rt.cfg.behavioral_ai.context.api_tokens = ["ingest-token"]
    asyncio.run(_inspect_gist(rt))
    client = login(rt, monkeypatch)
    for path in ("/behavioral", "/behavioral/incidents", "/behavioral/governance",
                 "/behavioral/incident?key=u:bob"):
        r = client.get(path)
        assert r.status_code == 200 and "\u2014" not in r.text, path
    assert "AI Security Copilot" in client.get("/behavioral/incidents").text

    page = client.get("/behavioral").text
    csrf = page.split('name="csrf" value="')[1].split('"')[0]
    r = client.post("/behavioral/phase", data={"phase": "coach", "reason": "FP review done", "csrf": csrf})
    assert r.status_code == 200 and rt.behavioral.phase() == "coach"
    r = client.post("/behavioral/incident/label", data={"key": "u:bob", "label": "benign", "csrf": csrf})
    assert r.status_code == 200 and rt.behavioral.models.label_stats()["total"] >= 1

    rows = [{"type": "hr", "kind": "offboarding", "user": "bob", "ts": rt.behavioral.clock() - 60}]
    assert client.post("/api/context/hr", json=rows).status_code == 401
    r = client.post("/api/context/hr", json=rows, headers={"Authorization": "Bearer ingest-token"})
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert client.post("/api/context/payroll", json=rows,
                       headers={"Authorization": "Bearer ingest-token"}).status_code == 404

    rt.cfg.behavioral_ai.roles = {"admin": "auditor"}
    assert client.get("/behavioral/governance").status_code == 200
    r = client.post("/behavioral/phase", data={"phase": "enforce", "reason": "x", "csrf": csrf})
    assert r.status_code == 403 and rt.behavioral.phase() == "coach"


async def test_insufficient_justification_goes_to_review(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    rt = addon.runtime
    rt.pac_base = "http://127.0.0.1:8082"
    rt.save_rules(actions={**rt.policy.category_actions, "PII": "warn"})
    f = flow(json.dumps({"prompt": f"Email {EMAIL} please"}).encode())
    await addon.request(f)
    err = json.loads(f.response.content)["error"]
    token = err["confirm_url"].rsplit("/", 1)[1]

    status, _, page = portal(addon, "POST", f"/n/{token}/confirm", form="justification=testing")
    assert status == 202 and b"More detail needed" in page
    case = next(c for c in rt.cases.list() if c["event_id"] == err["event_id"])
    assert case["justification_analysis"]["verdict"] == "insufficient"
    assert rt.events.get(err["event_id"])["justification_analysis"]["verdict"] == "insufficient"

    f = flow(json.dumps({"prompt": f"Email {EMAIL} please"}).encode())
    await addon.request(f)
    assert f.response is not None  # not released by the vague justification
    assert _event(addon)["action"] == "warn"
