"""User intelligence pages: per-user UEBA profiles, filters, access control and analyst actions."""

import pytest
from fastapi.testclient import TestClient

from src.dlp_engine import DLPEngine
from src.dual.dashboard import create_app, ensure_admin
from tests.test_dual_addon import make_addon

CARD = {"types": ["CREDIT_CARD"], "category": "FINANCIAL", "severity": "CRITICAL", "sources": ["dlp", "gemma"],
        "status": "both"}


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def ev(user, ip, **kw):
    e = {"direction": "request", "destination": "docs.corp.example", "channel": "web", "activity": "view",
         "app": "Docs", "app_category": "collaboration", "bytes_out": 2000, "bytes_in": 20000, "action": "allow",
         "reasons": [], "findings": [], "user_key": "u:" + user, "identity_verified": True, "user": user.title(),
         "client": ip, "identity": {"username": user, "user_id": "id-" + user, "email": user + "@corp.example",
                                    "department": "Finance", "title": "Analyst", "auth_method": "basic_local",
                                    "hostname": "pc-" + user, "verified": True}}
    e.update(kw)
    return e


def feed(runtime, e):
    e = runtime.events.add(e)
    runtime.ueba.observe(e)
    return e


@pytest.fixture
def app(engine, tmp_path, monkeypatch):
    addon = make_addon(engine, tmp_path)
    rt = addon.runtime
    for _ in range(3):
        feed(rt, ev("alice", "10.0.0.5"))
    feed(rt, ev("bob", "10.0.0.6", app="ChatGPT", app_category="genai", activity="prompt",
                destination="chatgpt.com", action="block", findings=[CARD]))
    audits = []
    rt.ueba._audit_cb = lambda action, **kw: audits.append((action, kw))
    monkeypatch.setenv("BMDLP_ADMIN_PASSWORD", "pw-123456")
    ensure_admin(rt)
    client = TestClient(create_app(rt))
    client.post("/login", data={"username": "admin", "password": "pw-123456"})
    return client, rt, audits


def csrf(client):
    page = client.get("/settings").text
    return page.split('name="csrf" value="', 1)[1].split('"', 1)[0]


def users(client, query):
    """The users table of the list page (without the recent anomalies table below it)."""
    return client.get("/users/intel?" + query).text.split('id="users"', 1)[1].split('id="anomalies"', 1)[0]


def pid(rt, user):
    return rt.ueba.pseudonym("u:" + user)


def test_list_shows_real_profiles_and_filters(app):
    client, rt, _ = app
    page = client.get("/users/intel").text
    assert "Alice" in page and "Bob" in page and pid(rt, "alice") in page
    assert "\u2014" not in page
    assert 'href="/users/intel"' in client.get("/").text  # nav entry
    level = rt.ueba.risk("u:bob")["level"]
    other = "critical" if level != "critical" else "low"
    assert "Bob" in users(client, f"level={level}")
    assert "Bob" not in users(client, f"level={other}")
    by_ip = users(client, "ip=10.0.0.5")
    assert "Alice" in by_ip and "Bob" not in by_ip
    by_app = users(client, "app=ChatGPT")
    assert "Bob" in by_app and "Alice" not in by_app
    by_engine = users(client, "engine=both&action=block")
    assert "Bob" in by_engine and "Alice" not in by_engine


def test_pseudonymized_list_hides_names(app):
    client, rt, _ = app
    rt.cfg.ueba.pseudonymize_lists = True
    try:
        page = client.get("/users/intel").text
    finally:
        rt.cfg.ueba.pseudonymize_lists = False
    assert pid(rt, "alice") in page and "alice@corp.example" not in page and "Alice" not in page


def test_profile_requires_justification_and_is_audited(app):
    client, rt, audits = app
    rt.cfg.ueba.require_justification = True
    p = pid(rt, "alice")
    gate = client.get(f"/users/intel/{p}").text
    assert "Why are you opening this profile?" in gate and "alice@corp.example" not in gate
    assert not audits
    page = client.get(f"/users/intel/{p}?reason=incident&note=INC-42")
    assert page.status_code == 200
    assert "alice@corp.example" in page.text and "Behavioural baseline" in page.text and "\u2014" not in page.text
    action, kw = audits[-1]
    assert action == "ueba_profile_view" and kw["justification"] == "Incident response: INC-42"
    assert kw["user"] == "admin" and kw["target"] == "u:alice"
    # the raw key redirects to the pseudonym, so emails don't end up in URLs
    r = client.get("/users/intel/u:alice?reason=routine", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith(f"/users/intel/{p}?")


def test_unknown_profile_is_404(app):
    client, _, _ = app
    r = client.get("/users/intel/user-000000?reason=routine")
    assert r.status_code == 404 and "Profile not found" in r.text


def test_analyst_actions_need_csrf_and_work(app):
    client, rt, audits = app
    p = pid(rt, "bob")
    token = csrf(client)
    base = {"csrf": token, "reason": "routine", "note": ""}
    assert client.post(f"/users/intel/{p}/suppress", data={**base, "csrf": "bad", "type": "first_time_destination"},
                       follow_redirects=False).status_code == 403
    r = client.post(f"/users/intel/{p}/suppress", data={**base, "type": "first_time_destination", "days": "7"},
                    follow_redirects=False)
    assert r.status_code == 303 and "reason=routine" in r.headers["location"]
    assert any(s["type"] == "first_time_destination" and s["active"] for s in rt.ueba.profile(p)["suppressions"])
    client.post(f"/users/intel/{p}/unsuppress", data={**base, "type": "first_time_destination"})
    assert not any(s["active"] for s in rt.ueba.profile(p)["suppressions"])
    r = client.post(f"/users/intel/{p}/accept", data={**base, "type": "first_time_destination"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.post(f"/users/intel/{p}/reset", data={**base, "why": "role change"},
                       follow_redirects=False).headers["location"].count("tick")  # no confirmation, nothing done
    assert not any(a == "ueba_reset_baseline" for a, _ in audits)
    client.post(f"/users/intel/{p}/reset", data={**base, "why": "role change", "confirm": "yes"})
    assert any(a == "ueba_reset_baseline" for a, _ in audits)
    r = client.post(f"/users/intel/{p}/delete", data={**base, "why": "erasure request", "confirm": "yes"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/users/intel?msg=")
    assert rt.ueba.risk(p) is None
    assert client.post(f"/users/intel/{p}/accept", data={**base, "type": "first_time_destination"}).status_code == 404


def test_ai_review_in_rules_mode_explains_why(app):
    client, rt, _ = app
    p = pid(rt, "alice")
    r = client.post(f"/users/intel/{p}/review", data={"csrf": csrf(client), "reason": "routine"})
    assert r.status_code == 200 and "AI review not available" in r.text


def test_events_filter_by_profile_and_identity(app):
    client, rt, _ = app
    p = pid(rt, "alice")
    alice = rt.events.recent(100)[-1]["id"]
    bob = rt.events.recent(1)[0]["id"]
    page = client.get(f"/events?user_key={p}").text
    assert alice in page and bob not in page
    page = client.get("/events?user_id=id-bob").text
    assert bob in page and alice not in page
    page = client.get("/events?device=pc-bob").text
    assert bob in page and alice not in page
    data = client.get(f"/api/events?user_key={p}").json()
    assert data and all(e["user_key"] == "u:alice" for e in data)


def test_event_detail_shows_identity_and_behaviour(app):
    client, rt, _ = app
    e = feed(rt, ev("carol", "10.0.0.9", identity_headers_ignored=["X-Forwarded-User"],
                    identity_reasons=["IDENTITY_HEADER_IGNORED"]))
    e["ueba"] = {"score": 12, "anomalies": [], "learning": True, "user_risk": 3, "user_level": "low", "reasons": []}
    page = client.get(f"/events/{e['id']}").text
    assert "id-carol" in page and "X-Forwarded-User" in page and "Behaviour score" in page
    assert f"/users/intel/{pid(rt, 'carol')}" in page


def test_settings_shows_identity_card_and_signs_out(app):
    client, rt, _ = app
    page = client.get("/settings").text
    assert 'id="identity"' in page and "Identity audit log" in page and "Signed-in users" in page
    calls = []
    rt.identity_resolver.signout = lambda ip, actor="", reason="user": calls.append((ip, actor)) or True
    r = client.post("/settings/identity/signout", data={"csrf": csrf(client), "ip": "10.0.0.5"},
                    follow_redirects=False)
    assert r.status_code == 303 and calls == [("10.0.0.5", "admin")]
