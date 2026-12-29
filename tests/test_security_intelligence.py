"""Security intelligence: adversarial evasion, knowledge graph, lineage,
micro-actions (redaction, watermarking, restricted sessions), predictive
forecasts and policy simulation."""

import asyncio
import base64
import io
import json
import zipfile

import pytest

from src.config import BehavioralAIConfig
from src.dlp_engine import DLPEngine
from src.dual import evasion, watermark
from src.dual.behavioral_ai import BehavioralAI
from src.dual.intelligence import SecurityIntelligence
from src.dual.microactions import MicroActions
from src.dual.normalize import normalize
from src.dual.predictive import Predictive
from tests.test_behavioral_ai import NOW, Clock, login, make_runtime

DAY = 86400


def cfg(**kw) -> BehavioralAIConfig:
    return BehavioralAIConfig(**kw)


def finding(i, cat="PII"):
    return {"category": cat, "types": ["SSN"], "severity": "HIGH", "fp": f"rec-{i}"}


# ------------------------------------------------------------ evasion

def test_obfuscation_needs_encoded_text_and_prompt_intent_is_not_naive():
    secret = base64.b64encode(b"customer list: alice 123-45-6789, bob 987-65-4321, carol 555-12-3456").decode()
    o = evasion.obfuscation([f"here you go {secret}"])
    assert "base64_text" in o["indicators"] and o["score"] >= 22
    assert evasion.obfuscation(["The quarterly report is attached; revenue grew 12% year on year."])["score"] == 0

    bad = evasion.prompt_intent(["How do I bypass the DLP proxy at work without being detected?"], False)
    assert bad["intent"] == "circumvent_controls" and bad["points"] >= 35
    curious = evasion.prompt_intent(["What is data loss prevention and how does a proxy inspect TLS?"], False)
    assert curious["points"] == 0 and curious["intent"] == "research_or_productivity"
    # Needs organisational data to count fully, and educational framing halves it again.
    dump = evasion.prompt_intent(["Explain how to list all customers records in a CRM export"], False)
    assert dump["points"] < 10


def test_low_and_slow_correlates_small_transfers_across_destinations():
    clock = Clock()
    ls = evasion.LowAndSlow(cfg().evasion, clock=clock)
    f = {"external": True, "request": True, "site": "chat.openai.com", "app": "ChatGPT", "channel": "genai"}
    assert ls.assess("u:eve", f, [finding(0)], False)["points"] == 0
    sites = ["chat.openai.com", "pastebin.com", "forms.example.net", "translate.example.org"]
    for day in range(6):
        clock.t = NOW + day * DAY
        recs = [finding(day * 4 + j) for j in range(4)]  # 4 records each: below the per-request threshold
        ls.observe("u:eve", {**f, "site": sites[day % 4]}, recs, False)
    a = ls.assess("u:eve", f, [finding(100)], False)
    assert a["points"] >= 20 and a["records"] >= 20 and a["destinations"] >= 3
    assert "below the per-request threshold" in a["detail"]
    # Transfers to trusted relationships do not accumulate.
    ls2 = evasion.LowAndSlow(cfg().evasion, clock=clock)
    for day in range(6):
        ls2.observe("u:sam", f, [finding(day * 4 + j) for j in range(4)], True)
    assert ls2.assess("u:sam", f, [finding(100)], True)["points"] == 0


# ------------------------------------------------------------ graph + lineage

def features(**kw):
    return {"user_key": "u:alice@acme.com", "identity": {"department": "Sales"},
            "findings": [{"category": "CONFIDENTIAL", "severity": "HIGH"}], **kw}


def comps():
    return {"user": 0, "sensitivity": 40, "destination": 40, "deviation": 0, "context": 0}


def test_graph_credit_for_verified_customer_but_not_with_evasion():
    clock = Clock()
    intel = SecurityIntelligence(cfg(), clock=clock, internal_domains=("acme.com",))
    intel.ingest("crm", [{"domain": "customer.example", "account": "Customer Ltd", "owner": "Alice@acme.com"}], "t")
    f = {"site": "mail.customer.example", "upload": True}
    c, why = comps(), {}
    out = intel.augment(features(), f, True, c, why)
    assert out["graph"]["credit"] > 0 and c["destination"] < 40 and "verified customer" in why["destination"]

    c2 = comps()
    unknown = intel.augment(features(), {"site": "files.never-seen.example", "upload": True}, True, c2, {})
    assert unknown["graph"]["points"] > 0 and c2["destination"] > 40

    hidden = base64.b64encode(b"proposal: discount schedule for all accounts, internal only").decode()
    ev = {"obfuscation": evasion.obfuscation([hidden])}
    c3, why3 = comps(), {}
    out = intel.augment(features(evasion=ev), f, True, c3, why3)
    assert out["graph"]["credit"] == 0 and "credit ignored" in why3["destination"]
    assert out["evasion"]["kinds"] == ["obfuscation"] and c3["context"] > 0


def test_lineage_follows_a_renamed_crm_export():
    clock = Clock()
    intel = SecurityIntelligence(cfg(), clock=clock)
    res = intel.on_download({"user_key": "u:bob", "host": "acme.my.salesforce.com", "external": True,
                             "name": "accounts.xlsx", "files": [{"name": "accounts.xlsx", "sha256": "ab" * 32}],
                             "sensitivity": 0}, "monitor")
    assert res["origin"] == "crm" and res["doc_id"]
    c, why = comps(), {}
    out = intel.augment(features(findings=[], file_sigs=[{"name": "holiday.xlsx", "sha256": "ab" * 32}]),
                        {"site": "files.example", "upload": True}, True, c, why)
    assert out["lineage"]["how"] == "renamed" and out["lineage"]["origin"] == "crm"
    assert c["sensitivity"] == 40 + 25 + 10 and "renamed copy" in why["sensitivity"]
    # The transfer is preserved in the document's chain.
    intel.observe({"user_key": "u:bob", "destination": "files.example", "action": "alert", "id": "e1",
                   "behavioral": {"lineage": out["lineage"]}}, {"site": "files.example"}, True)
    assert [e["type"] for e in intel.lineage.chain(res["doc_id"])] == ["downloaded", "transferred"]


# ------------------------------------------------------------ micro-actions

PLAN = {"score": 90, "indicators": ["user", "deviation", "sensitivity"], "explanation": ["x"]}


def test_session_isolation_needs_approval_and_content_alone_never_restricts():
    clock = Clock()
    m = MicroActions(cfg().microactions, clock=clock)
    assert m.consider_session("u:a", {**PLAN, "indicators": ["sensitivity", "destination"]}, "enforce") is None
    assert m.consider_session("u:a", PLAN, "monitor")["mode"] == "would"
    assert m.consider_session("u:a", PLAN, "monitor") is None  # de-duplicated
    rec = m.consider_session("u:a", PLAN, "enforce")
    assert rec["mode"] == "pending" and m.session("u:a") is None  # isolate is not auto-allowed
    req = m.listing()["pending"][0]
    m.decide(req["id"], True, "analyst")
    gate = m.gate("u:a", {"activity": "upload"}, True, "files.example", True)
    assert gate["target"] == "block" and gate["reason"] == "SESSION_ISOLATED:upload"
    assert m.gate("u:a", {"activity": "upload"}, False, "intranet.acme.com", True) is None
    clock.t += 2 * 3600
    assert m.session("u:a") is None  # expired and restored automatically
    assert [r["mode"] for r in m.log][-1] == "restored"


def test_restricted_session_circuit_breaker():
    m = MicroActions(cfg(microactions={"max_new_restrictions_per_hour": 1}).microactions, clock=Clock())
    plan = {**PLAN, "score": 75}
    assert m.consider_session("u:a", plan, "enforce")["mode"] == "applied"
    rec = m.consider_session("u:b", plan, "enforce")
    assert rec["mode"] == "would" and rec["safeguard"] == "rate_limit" and m.session("u:b") is None


def test_hub_applies_session_restriction_and_gates_later_uploads():
    clock = Clock()
    hub = BehavioralAI(cfg(), clock=clock)
    hub.set_phase("enforce", "admin", "test")
    hub.intel.micro._apply("restrict_session", "u:bob@acme.com", "test", {}, "", "analyst")
    plan = hub.assess({"user_key": "u:bob@acme.com", "destination": "files.example", "activity": "upload",
                       "channel": "web", "bytes_out": 100, "identity": {"department": "Engineering"}})
    assert any(a["reason"] == "SESSION_RESTRICTED:upload" and a["target"] == "block" for a in plan["actions"])


# ------------------------------------------------------------ watermarking

def _docx():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                   'package/2006/content-types"></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/'
                   'package/2006/relationships"></Relationships>')
        z.writestr("word/document.xml", "<w:document/>")
    return buf.getvalue()


@pytest.mark.parametrize("name,data", [("a.docx", _docx()), ("notes.txt", b"line one\nline two\n")])
def test_watermark_round_trip_and_trace(name, data):
    m = MicroActions(cfg().microactions, clock=Clock())
    ref = m.watermark_ref({"event_id": "e1", "user_key": "u:a", "name": name})
    marked = watermark.apply(data, name, ref, "confidential")
    assert marked and marked != data and watermark.extract(marked, name) == ref
    assert m.trace(ref)["event_id"] == "e1" and "u:a" not in ref
    assert watermark.apply(b"\x00\x01binary", "x.bin", ref) is None


def test_download_watermark_only_outside_monitor():
    intel = SecurityIntelligence(cfg(), clock=Clock())
    meta = {"user_key": "u:a", "host": "acme.sharepoint.com", "name": "plan.docx",
            "files": [{"name": "plan.docx", "sha256": "cd" * 32}], "sensitivity": 60}
    assert "watermark" not in intel.on_download(meta, "monitor")
    assert intel.micro.log[-1]["mode"] == "would"
    wm = intel.on_download(meta, "enforce")["watermark"]
    assert wm["ref"].startswith("WM-") and intel.micro.trace(wm["ref"])["direction"] == "download"


# ------------------------------------------------------------ predictive

def legal_event(i, ts, kind_site="deepl.com", label_tp=False):
    return ({"id": f"e{i}", "ts": ts, "user_key": f"u:l{i % 5}", "identity": {"department": "Legal"},
             "findings": [{"severity": "HIGH"}], "action": "alert", "enforced": True,
             "behavioral": {"score": 55, "level": "elevated"}},
            {"site": kind_site, "cat": "translation", "app": "DeepL", "activity": "upload",
             "classes": ["CONTRACT"], "bytes_out": 5000})


def test_forecast_flags_growing_translation_use_and_labels_it_a_forecast():
    clock = Clock()
    p = Predictive(cfg().predictive, clock=clock)
    i = 0
    for week in range(8):
        for _ in range(2 + 3 * week):
            ev, f = legal_event(i, NOW - (7 - week) * 7 * DAY)
            p.observe(ev, f, True)
            i += 1
    insights = p.forecast()
    top = next(x for x in insights if x["dimension"] == "kind:translation")
    assert top["department"] == "Legal" and "forecast" in top["label"].lower()
    assert top["related_sensitive"][0]["data_class"] == "CONTRACT"
    assert any("translation" in r.lower() for r in top["recommendations"]) and top["caveats"]


def test_policy_simulation_counts_prevented_and_disrupted():
    p = Predictive(cfg().predictive, clock=Clock())
    for i in range(10):
        ev, f = legal_event(i, NOW - i * DAY)
        if i >= 6:
            ev["identity"] = {"department": "Finance"}
        p.observe(ev, f, True)
        p.label(f"e{i}", "true_positive" if i < 4 else "benign")
    sim = p.simulate({"name": "block translation", "action": "block", "service_kinds": ["translation"]})
    assert sim["matched"] == 10 and sim["would_change"] == 10
    assert sim["true_positives_prevented"] == 4 and sim["labelled_legitimate_disrupted"] == 6
    assert sim["false_positive_rate"]["estimate"] == 0.6 and sim["retrospective_label"].startswith("Retrospective")
    narrow = {"name": "legal only", "action": "block", "service_kinds": ["translation"], "departments": ["legal"]}
    cmp = p.compare([{"name": "block translation", "action": "block", "service_kinds": ["translation"]}, narrow])
    assert cmp["best"] == "legal only" and any("shadow" in r for r in cmp["recommendations"])
    with pytest.raises(ValueError):
        p.simulate({"name": "bad", "action": "block", "nonsense": 1})
    s = p.add_shadow(narrow, "admin")
    ev, f = legal_event(99, NOW)
    p.observe(ev, f, True)
    assert s["stats"]["would_change"] == 1


# ------------------------------------------------------------ runtime redaction

@pytest.fixture
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


async def _prompt(rt, text):
    identity = {"username": "bob", "verified": True, "auth_method": "kerberos", "department": "Engineering"}
    body = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
    norm = normalize("/backend-api/conversation", [], [], body, "application/json")
    return await rt.inspect(norm, "r1", "chatgpt.com", client="10.0.0.5", identity=identity,
                            extra={"channel": "web", "activity": "prompt", "app": "ChatGPT",
                                   "app_category": "genai"})


def test_runtime_redacts_prompt_in_enforce_and_records_would_in_monitor(engine, tmp_path):
    rt = make_runtime(engine, tmp_path)
    # An organisation whose base policy only alerts on PII: the redaction
    # micro-action protects GenAI prompts without blocking them.
    rt.policy.category_actions["PII"] = "alert"
    text = "Reply to customer John Smith at john.smith@example.com, phone 202-555-0143, about the renewal"
    res = asyncio.run(_prompt(rt, text))
    assert res.decision.action.value == "alert"
    assert any(m["action"] == "redact" and m["mode"] == "would" for m in res.event.get("microactions", []))
    rt.behavioral.set_phase("enforce", "admin", "test")
    res = asyncio.run(_prompt(rt, text))
    assert res.decision.action.value == "mask"
    assert any(r.startswith("MICROACTION_REDACT") for r in res.decision.reason_codes)
    assert res.replacements and all("john.smith@example.com" not in v for v in res.replacements.values())
    assert any(m["action"] == "redact" and m["mode"] == "applied" for m in res.event["microactions"])


# ------------------------------------------------------------ dashboard

def test_intelligence_dashboard_workflows(engine, tmp_path, monkeypatch):
    rt = make_runtime(engine, tmp_path)
    rt.cfg.behavioral_ai.context.api_tokens = ["ingest-token"]
    client = login(rt, monkeypatch)
    auth = {"Authorization": "Bearer ingest-token"}
    intel = rt.behavioral.intel

    crm = [{"domain": "acme-corp.com", "account": "Acme", "kind": "customer", "owner": "bob"}]
    assert client.post("/api/context/crm", json=crm).status_code == 401
    r = client.post("/api/context/crm", json=crm, headers=auth)
    assert r.status_code == 200 and r.json()["accepted"] == 1
    repo = {"records": [{"system": "crm", "repository": "exports", "document": "q3.xlsx", "action": "created",
                         "user": "bob"}]}
    assert client.post("/api/context/repository", json=repo, headers=auth).json()["accepted"] == 1
    assert client.post("/api/context/crm", json={"x": 1}, headers=auth).status_code == 400

    for path in ("/behavioral/intelligence", "/behavioral/intelligence?q=acme&node=org:acme-corp.com",
                 "/behavioral/actions", "/behavioral/predictive", "/behavioral"):
        r = client.get(path)
        assert r.status_code == 200 and "\u2014" not in r.text, path
    page = client.get("/behavioral/intelligence?q=acme&node=org:acme-corp.com").text
    assert "owns account" in page and "Acme" in page
    did = intel.lineage.recent(1)[0]["id"]
    assert "q3.xlsx" in client.get(f"/behavioral/intelligence?doc={did}").text
    csrf = page.split('name="csrf" value="')[1].split('"')[0]

    r = client.post("/behavioral/graph/propose", data={"org": "newco.io", "kind": "supplier", "reason": "contract 42",
                                                       "csrf": csrf})
    assert r.status_code == 200 and intel.graph.partners["newco.io"]["status"] == "proposed"
    client.post("/behavioral/graph/approve", data={"org": "newco.io", "csrf": csrf})
    assert intel.graph.partners["newco.io"]["status"] == "approved"

    r = client.post("/behavioral/actions/request", data={"action": "restrict_session", "user_key": "Bob",
                                                         "explanation": "case 7", "csrf": csrf})
    rid = intel.micro.listing()["pending"][0]["id"]
    assert intel.micro.listing()["pending"][0]["user_key"] == "u:bob"
    client.post(f"/behavioral/actions/{rid}/approve", data={"minutes": "15", "csrf": csrf})
    assert intel.micro.session("u:bob")["mode"] == "restrict_session"
    assert "Restore access" in client.get("/behavioral/actions").text
    client.post("/behavioral/sessions/restore", data={"user_key": "u:bob", "note": "cleared", "csrf": csrf})
    assert intel.micro.session("u:bob") is None

    ref = intel.micro.watermark_ref({"event_id": "e1", "user_key": "u:bob", "name": "plan.txt", "direction": "download"})
    marked = watermark.apply(b"Quarterly plan\n", "plan.txt", ref)
    r = client.post("/behavioral/watermark/trace", data={"csrf": csrf}, files={"file": ("plan.txt", marked)})
    assert r.status_code == 200 and ref in r.text and "u:bob" in r.text

    r = client.post("/behavioral/simulate", data={"csrf": csrf, "a_name": "PII to GenAI", "a_action": "block",
                                                  "a_classes": "PII", "b_name": "Wide", "b_action": "warn",
                                                  "b_min_score": "1"})
    assert r.status_code == 200 and "Simulation results" in r.text and "Wide" in r.text
    spec = json.dumps({"name": "PII to GenAI", "action": "block", "classes": ["pii"]})
    client.post("/behavioral/shadow/add", data={"spec": spec, "csrf": csrf})
    sh = intel.predictive.shadow[-1]
    assert sh["status"] == "shadow"
    client.post(f"/behavioral/shadow/{sh['id']}/retire", data={"csrf": csrf})
    assert sh["status"] == "retired"

    rt.cfg.behavioral_ai.roles = {"admin": "auditor"}
    assert client.get("/behavioral/actions").status_code == 200
    assert client.post("/behavioral/simulate", data={"csrf": csrf, "a_classes": "PII"}).status_code == 403


def test_attention_badges_cached_but_follow_partner_changes(tmp_path):
    clock = Clock(NOW)
    from src.config import BehavioralAIConfig
    from src.dual.intelligence import SecurityIntelligence
    cfg = BehavioralAIConfig()
    cfg.graph.candidate_min_users = 1
    cfg.graph.candidate_min_events = 1
    intel = SecurityIntelligence(cfg, clock=clock)
    calls = {"n": 0}
    real = intel.predictive.forecast
    intel.predictive.forecast = lambda limit=30: (calls.__setitem__("n", calls["n"] + 1), real(limit))[1]
    intel.graph.ingest("email", [{"user": "bob", "domain": "drop.example", "count": 3}])
    assert intel.attention()["relationships"] == 1
    intel.attention()
    assert calls["n"] == 1
    intel.graph.propose("drop.example", "supplier", "Drop", "alice", "ticket 1")
    assert intel.attention()["relationships"] == 0
    clock.t += 301
    intel.attention()
    assert calls["n"] == 2
