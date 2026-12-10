"""AI enforcement, behaviour, exceptions, user confirmation portal, providers."""

import json
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest
from fastapi.testclient import TestClient

from src.dlp_engine import DLPEngine
from src.dual import providers
from src.dual.dashboard import create_app, ensure_admin
from src.dual.pac import PacServer, agent_script
from tests.test_dual_addon import AWS, EMAIL, KNOWN, _event, flow, gemma_oracle, make_addon


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def ai_oracle(assessment: dict):
    """gemma_oracle that also returns a whole-request assessment."""
    inner = gemma_oracle(KNOWN)

    async def transport(body):
        reply = json.loads(await inner(body))
        reply["assessment"] = assessment
        return json.dumps(reply)

    return transport


def portal(addon, method, path, client="127.0.0.1", form=None):
    pac = PacServer("127.0.0.1", 0, 8080, "", runtime=addon.runtime)
    handler = SimpleNamespace(path=path, client_address=(client, 5000))
    return pac.portal(handler, None if method == "GET" else parse_qs(form or ""))


async def test_ai_verdict_escalates_capped_and_never_downgrades(engine, tmp_path):
    risky = {"intent": "data_exfiltration", "risk_score": 90, "recommended_action": "block", "rationale": "dump"}
    addon = make_addon(engine, tmp_path, transport=ai_oracle(risky))
    addon.runtime.settings.update("intelligence", {"ai_max_action": "alert"})
    f = flow(json.dumps({"prompt": "What is the capital of France?"}).encode())
    await addon.request(f)
    ev = _event(addon)
    assert f.response is None and ev["action"] == "alert"  # capped at ai_max_action, forwarded
    assert any(r.startswith("AI_VERDICT:alert:risk=90") for r in ev["reasons"]) and ev["ai"]["intent"] == "data_exfiltration"

    benign = {"intent": "routine_work", "risk_score": 95, "recommended_action": "allow"}
    addon = make_addon(engine, tmp_path / "b", transport=ai_oracle(benign))
    f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
    await addon.request(f)
    assert f.response.status_code == 403 and _event(addon)["action"] == "block"

    low = {"intent": "unknown", "risk_score": 40, "recommended_action": "block"}
    addon = make_addon(engine, tmp_path / "c", transport=ai_oracle(low))
    f = flow(json.dumps({"prompt": "hello"}).encode())
    await addon.request(f)
    assert f.response is None and _event(addon)["action"] == "allow"


async def test_approved_exception_lets_the_same_value_through(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    body = b"Status of Project Falcon launch?"
    f = flow(body, ctype="text/plain")
    await addon.request(f)
    case_id = json.loads(f.response.content)["error"]["case_id"]
    exc = addon.runtime.approve_exception(case_id, "destination", 30, "admin", "public codename")
    assert addon.runtime.cases.get(case_id)["status"] != "open"

    f = flow(body, ctype="text/plain")
    await addon.request(f)
    ev = _event(addon)
    assert f.response is None and ev["action"] == "allow"
    assert ev["excepted_types"] == ["PROJECT"] and f"EXCEPTION:{exc['id']}:PROJECT" in ev["reasons"]

    addon.runtime.learning.revoke_exception(exc["id"])
    f = flow(body, ctype="text/plain")
    await addon.request(f)
    assert f.response.status_code == 403


async def test_behaviour_burst_raises_an_alert(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    rt = addon.runtime
    rt.save_rules(actions={**rt.policy.category_actions, "PII": "allow"})
    rt.settings.update("intelligence", {"behavior_burst": 3, "behavior_alert_score": 30})
    actions = []
    for _ in range(5):
        f = flow(json.dumps({"prompt": f"mail {EMAIL}"}).encode())
        await addon.request(f)
        assert f.response is None  # ALERT forwards
        actions.append(_event(addon)["action"])
    assert actions[0] == "allow" and actions[-1] == "alert"
    assert any(r.startswith("BEHAVIOR:") for r in _event(addon)["reasons"])


async def test_warning_is_held_until_the_user_confirms(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    rt = addon.runtime
    rt.pac_base = "http://127.0.0.1:8082"
    rt.save_rules(actions={**rt.policy.category_actions, "PII": "warn"})
    body = json.dumps({"prompt": f"Email {EMAIL} please"}).encode()

    f = flow(body)
    await addon.request(f)
    err = json.loads(f.response.content)["error"]
    assert f.response.status_code == 403 and err["code"] == "dlp_confirmation_required"
    token = err["confirm_url"].rsplit("/", 1)[1]

    status, _, notes = portal(addon, "GET", "/api/notifications?since=0")
    notes = json.loads(notes)["notices"]
    assert status == 200 and notes[-1]["kind"] == "held" and notes[-1]["url"] == err["confirm_url"]
    assert json.loads(portal(addon, "GET", "/api/notifications", client="10.0.0.9")[2])["notices"] == []
    assert portal(addon, "GET", f"/n/{token}", client="10.0.0.9")[0] == 404  # another computer
    status, _, page = portal(addon, "GET", f"/n/{token}")
    assert status == 200 and b"/confirm" in page and EMAIL.encode() not in page

    assert portal(addon, "POST", f"/n/{token}/confirm", form="justification=")[0] == 400
    assert portal(addon, "POST", f"/n/{token}/confirm", form="justification=customer+asked")[0] == 200
    assert portal(addon, "POST", f"/n/{token}/confirm", form="justification=again")[0] == 409

    f = flow(body)
    await addon.request(f)
    ev = _event(addon)
    assert f.response is None and f.request.content == body
    assert "USER_CONFIRMED" in ev["reasons"] and ev["outcome"] == "confirmed_by_user"
    assert rt.events.get(err["event_id"])["user_justification"] == "customer asked"


async def test_blocked_user_can_request_an_exception(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    addon.runtime.pac_base = "http://127.0.0.1:8082"
    f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode(), ctype="application/json")
    f.request.headers["Accept"] = "text/html"
    await addon.request(f)
    assert f.response.status_code == 403 and b"/n/" in f.response.content
    token = f.response.text.split("/n/", 1)[1].split("'", 1)[0]
    status, _, page = portal(addon, "POST", f"/n/{token}/request", form="justification=test+key+only")
    assert status == 200
    case = next(c for c in addon.runtime.cases.list() if c.get("kind") == "exception_request")
    assert case["justification"] == "test key only"
    assert b"NotifyIcon" in agent_script("http://dlp:8082").encode()


def test_provider_translation():
    body = {"model": "m", "temperature": 0, "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": "S"}, {"role": "user", "content": "U"}]}
    url, out = providers.translate(providers.get("anthropic"), "https://api.anthropic.com/v1/", body)
    assert url == "https://api.anthropic.com/v1/messages"
    assert out["system"] == "S" and out["messages"] == [{"role": "user", "content": "U"}]
    assert providers.parse_reply(providers.get("anthropic"), {"content": [{"type": "text", "text": "ok"}]}) == "ok"
    url, out = providers.translate(providers.get("gemini"), "https://g/v1beta", {**body, "model": "models/gm"})
    assert url == "https://g/v1beta/models/gm:generateContent"
    assert out["generationConfig"]["responseMimeType"] == "application/json"
    assert providers.headers(providers.get("gemini"), "k")["x-goog-api-key"] == "k"
    assert providers.get("nope").id == "custom"


def test_dashboard_intelligence_page(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("DIDLP_ADMIN_PASSWORD", "correct horse battery")
    addon = make_addon(engine, tmp_path)
    ensure_admin(addon.runtime)
    client = TestClient(create_app(addon.runtime))
    client.post("/login", data={"username": "admin", "password": "correct horse battery"})
    page = client.get("/intelligence")
    assert page.status_code == 200
    csrf = page.text.split('name="csrf" value="', 1)[1].split('"', 1)[0]
    form = {"csrf": csrf, "org_context": "Insurance company", "ai_enforcement": "on", "ai_min_risk": "80",
            "ai_max_action": "warn", "behavior_alert_score": "50", "behavior_block_score": "0",
            "behavior_burst": "4", "warn_style": "notify", "confirm_valid_minutes": "5", "ai_examples": "3"}
    assert client.post("/intelligence", data=form, follow_redirects=False).status_code == 303
    intel = addon.runtime.intel()
    assert intel["org_context"] == "Insurance company" and intel["ai_max_action"] == "warn"
    assert intel["behavior_enabled"] is False and intel["warn_style"] == "notify"
    assert "Insurance company" in addon.runtime.ai_context("api.example", "127.0.0.1")
    assert client.post("/intelligence", data={**form, "csrf": "bad"}).status_code in (400, 403)


async def test_agent_reports_identity_shown_on_events_cases_and_users(engine, tmp_path, monkeypatch):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    rt = addon.runtime
    assert "&host=$hn&user=$who" in agent_script("http://x")
    portal(addon, "GET", "/api/notifications?since=0&host=PC-042%3Cx%3E&user=CORP%5Cdana")
    f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
    await addon.request(f)
    ev = _event(addon)
    assert (ev["host"], ev["user"]) == ("PC-042x", "CORP\\dana")  # sanitised, whoami form kept
    assert rt.cases.open(ev)["user"] == "CORP\\dana"

    rt.identities._resolve = lambda ip: "laptop7.corp.local"
    assert rt.identities.lookup("10.1.2.3")["user"] == ""  # unknown IP: DNS runs in the background
    rt.identities.wait()
    assert rt.identities.lookup("10.1.2.3") == {"host": "laptop7.corp.local", "user": "", "source": "dns", "seen": None}

    monkeypatch.setenv("DIDLP_ADMIN_PASSWORD", "pw-123456")
    monkeypatch.setattr("src.dual.dashboard._is_server", lambda ip, own: False)  # test clients are all loopback
    ensure_admin(rt)
    client = TestClient(create_app(rt))
    client.post("/login", data={"username": "admin", "password": "pw-123456"})
    page = client.get("/users").text
    assert "CORP\\dana" in page and "PC-042x" in page and "laptop7.corp.local" in page
    assert "CORP\\dana" in client.get("/events").text


def test_users_page_hides_the_proxy_server_itself():
    from src.dual.dashboard import _is_server
    own = {"10.0.0.5"}
    assert _is_server("127.0.0.1", own) and _is_server("::1", own) and _is_server("::ffff:10.0.0.5", own)
    assert not _is_server("10.0.0.6", own) and not _is_server("PC-042", own)


def test_overview_traffic_charts(engine, tmp_path, monkeypatch):
    from src.dual import charts
    now = 1_800_000_000.0
    events = [
        {"ts": now - 30, "direction": "request", "action": "block", "destination": "api.openai.com",
         "client": "10.0.0.7", "host": "PC-7", "user": "dana", "latency_ms": 40.0,
         "findings": [{"types": ["AWS_ACCESS_KEY"]}]},
        {"ts": now - 90, "direction": "request", "action": "allow", "destination": "api.openai.com",
         "client": "10.0.0.8", "latency_ms": 12.0, "findings": []},
        {"ts": now - 60, "direction": "response", "action": "mask", "destination": "x"},
        {"ts": now - 7200, "direction": "request", "action": "mask", "destination": "old.example"},
    ]
    hour = charts.build(events, "1h", now=now)
    assert (hour["total"], hour["blocked"], hour["flagged"]) == (2, 1, 1)
    assert "old.example" not in hour["destinations"] and "api.openai.com" in hour["destinations"]
    assert "dana @ PC-7" in hour["clients"] and "AWS_ACCESS_KEY" in hour["entities"]
    assert "<svg" in hour["timeline"] and "block 1" in hour["timeline"]
    assert charts.build(events, "24h", now=now)["total"] == 3
    assert charts.build([], "nonsense", now=now)["range"] == "24h"
    assert "No traffic" in charts.build([], "1h", now=now)["timeline"]
    assert "Nothing sensitive" in charts.build(events[1:2], "1h", now=now)["entities"]
    assert [charts._nice_max(v) for v in (3, 9, 30, 45)] == [4, 12, 40, 60]
    assert "&lt;x&gt;" in charts.hbars([("<x>", 3)], "t")

    monkeypatch.setenv("DIDLP_ADMIN_PASSWORD", "pw-123456")
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    req = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
    import asyncio
    asyncio.run(addon.request(req))
    ensure_admin(addon.runtime)
    client = TestClient(create_app(addon.runtime))
    client.post("/login", data={"username": "admin", "password": "pw-123456"})
    page = client.get("/?range=1h").text
    assert "Requests over time" in page and "<svg" in page and 'class="on">Last hour' in page
