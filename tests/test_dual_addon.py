"""End-to-end tests: DualDLPAddon on mitmproxy test flows, and the dashboard."""

import asyncio
import json
import re

import pytest
from fastapi.testclient import TestClient
from mitmproxy import http
from mitmproxy.test import tflow

from src.config import DualConfig
from src.dlp_engine import DLPEngine
from src.dual.addon import DualDLPAddon
from src.dual.dashboard import create_app, ensure_admin
from src.dual.runtime import DualRuntime
from src.dual.store import SettingsStore

EMAIL = "dana.cohen@corp.example"
AWS = "AKIAIOSFODNN7EXAMPLE"


def gemma_oracle(evidence_types: dict[str, tuple[str, str, str]]):
    """Fake OpenAI-compatible model: reports each known value it sees."""

    async def transport(body):
        payload = body["messages"][1]["content"]
        data = json.loads(re.search(r"\n(\{.*\})\n", payload, re.S).group(1))
        findings = []
        for seg in data["segments"]:
            for value, (etype, cat, sev) in evidence_types.items():
                if value in seg["text"]:
                    findings.append({"segment_id": seg["id"], "evidence": value, "entity_type": etype,
                                     "category": cat, "severity": sev, "confidence": 0.95})
        return json.dumps({"findings": findings})

    return transport


KNOWN = {
    EMAIL: ("EMAIL_ADDRESS", "PII", "MEDIUM"),
    AWS: ("AWS_ACCESS_KEY", "CREDENTIAL", "CRITICAL"),
    "Project Falcon": ("PROJECT", "CONFIDENTIAL", "HIGH"),
}


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def _start_workers(engine):
    # What the running() hook does. The module-scoped engine is shared across
    # per-test event loops, so give it a queue bound to this test's loop.
    engine.task_queue = asyncio.Queue(maxsize=engine.config.ml_queue_maxsize)
    engine.start_workers()


def make_addon(engine, tmp_path, mode="dual_strict", transport=None, gemma_enabled=True):
    cfg = DualConfig(mode=mode, data_dir=str(tmp_path), use_presidio=False)
    cfg.gemma.enabled = gemma_enabled
    runtime = DualRuntime(cfg, engine, SettingsStore(tmp_path),
                          gemma_transport=transport or gemma_oracle(KNOWN))
    return DualDLPAddon(engine, runtime)


def flow(body: bytes, ctype="application/json", path="/v1/chat"):
    f = tflow.tflow()
    f.request.method = "POST"
    f.request.path = path
    f.request.headers["Content-Type"] = ctype
    f.request.content = body
    return f


def _event(addon):
    return addon.runtime.events.recent(1)[0]


async def test_clean_request_is_allowed(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    f = flow(json.dumps({"prompt": "What is the capital of France?"}).encode())
    await addon.request(f)
    assert f.response is None
    assert _event(addon)["action"] == "allow"


async def test_agreed_pii_is_masked_everywhere(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    body = {"prompt": f"Email {EMAIL} about it", "cc": EMAIL}
    f = flow(json.dumps(body).encode(), path=f"/v1/chat?user={EMAIL}")
    await addon.request(f)
    assert f.response is None
    out = json.loads(f.request.content)
    assert out == {"prompt": "Email [EMAIL_ADDRESS_1] about it", "cc": "[EMAIL_ADDRESS_1]"}
    assert f.request.query["user"] == "[EMAIL_ADDRESS_1]"
    ev = _event(addon)
    assert ev["action"] == "mask" and ev["agreement"].get("agreed", 0) >= 1
    assert EMAIL not in json.dumps(ev)  # events carry no values


async def test_credentials_are_blocked(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
    await addon.request(f)
    assert f.response.status_code == 403
    assert json.loads(f.response.content)["error"]["code"] == "dlp_blocked"
    assert AWS.encode() not in f.response.content


async def test_engine_disagreement_goes_to_review(engine, tmp_path):
    # Model sees a confidential project the rules don't know about.
    addon = make_addon(engine, tmp_path)
    f = flow(b"Status of Project Falcon launch?", ctype="text/plain")
    await addon.request(f)
    assert f.response.status_code == 403
    err = json.loads(f.response.content)["error"]
    assert err["code"] == "dlp_review_required" and err["case_id"].startswith("case-")
    assert addon.runtime.cases.get(err["case_id"])["status"] == "open"


async def test_gemma_failure_blocks_in_strict_mode(engine, tmp_path):
    async def broken(body):
        raise ConnectionError("down")

    addon = make_addon(engine, tmp_path, transport=broken)
    f = flow(b'{"prompt": "hello"}')
    await addon.request(f)
    assert f.response.status_code == 403
    assert any(r.startswith("ENGINE_FAILURE:gemma") for r in _event(addon)["reasons"])


async def test_gemma_disabled_blocks_in_strict_mode(engine, tmp_path):
    addon = make_addon(engine, tmp_path, gemma_enabled=False)
    f = flow(b'{"prompt": "hello"}')
    await addon.request(f)
    assert f.response.status_code == 403


async def test_page_load_does_not_need_gemma_in_strict_mode(engine, tmp_path):
    calls = []

    async def rate_limited(body):
        calls.append(body)
        raise RuntimeError("429 Too Many Requests")

    addon = make_addon(engine, tmp_path, transport=rate_limited)
    f = tflow.tflow()
    f.request.method, f.request.host, f.request.path = "GET", "www.youtube.com", "/watch?v=dQw4w9WgXcQ"
    f.request.content = b""
    await addon.request(f)
    assert f.response is None and _event(addon)["action"] == "allow" and not calls

    # A GenAI app is still checked by both engines, even without a body.
    g = tflow.tflow()
    g.request.method, g.request.host, g.request.path = "GET", "chatgpt.com", "/?q=hello"
    g.request.content = b""
    await addon.request(g)
    assert g.response.status_code == 403
    assert any(r.startswith("ENGINE_FAILURE:gemma") for r in _event(addon)["reasons"])


async def test_rules_mode_applies_policy_without_gemma(engine, tmp_path):
    async def must_not_call(body):
        raise AssertionError("Gemma must not be called in rules mode")

    addon = make_addon(engine, tmp_path, mode="rules", transport=must_not_call, gemma_enabled=False)
    f = flow(json.dumps({"prompt": f"Email {EMAIL} please"}).encode())
    await addon.request(f)
    assert f.response is None
    assert json.loads(f.request.content) == {"prompt": "Email [EMAIL_ADDRESS_1] please"}
    assert _event(addon)["engines"]["gemma"] == "disabled"

    f = flow(json.dumps({"prompt": f"key {AWS}"}).encode())
    await addon.request(f)
    assert f.response.status_code == 403


async def test_unsupported_content_blocks(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    f = flow(b'{"a": 1, "a": 2}')
    await addon.request(f)
    assert f.response.status_code == 403
    assert "UNSUPPORTED_CONTENT:duplicate_json_keys" in _event(addon)["reasons"]


async def test_residual_check_still_applies(engine, tmp_path):
    """Base64-hidden data the structured engines cannot see is still caught
    by the original residual gate (no terms loaded here, so just check the
    gate runs without false positives on clean traffic)."""
    addon = make_addon(engine, tmp_path)
    f = flow(b'{"prompt": "aGVsbG8gd29ybGQ="}')
    await addon.request(f)
    assert f.response is None


async def test_presidio_and_gemma_agree_on_a_name(engine, tmp_path):
    cfg = DualConfig(mode="dual_strict", data_dir=str(tmp_path), use_presidio=True)
    cfg.gemma.enabled = True
    known = {"John Smith": ("PERSON", "PII", "MEDIUM")}
    runtime = DualRuntime(cfg, engine, SettingsStore(tmp_path), gemma_transport=gemma_oracle(known))
    addon = DualDLPAddon(engine, runtime)
    _start_workers(engine)
    f = flow(json.dumps({"prompt": "Please write a birthday card for John Smith"}).encode())
    try:
        await addon.request(f)
    finally:
        engine.shutdown()
    assert f.response is None, f.response and f.response.content
    assert "John Smith" not in f.request.text and "[PERSON_1]" in f.request.text


def test_dlp_only_is_an_alias_for_rules(engine, tmp_path):
    assert DualConfig(mode="dlp_only").mode == "rules"
    addon = make_addon(engine, tmp_path, mode="rules")
    addon.runtime.settings.update("mode", "dlp_only")  # stored by an older version
    assert addon.runtime.mode == "rules"


async def test_mode_switch_from_settings(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules")
    addon.runtime.settings.update("mode", "dual_strict")
    f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
    await addon.request(f)
    assert f.response.status_code == 403
    assert _event(addon)["mode"] == "dual_strict"


async def test_response_secret_is_masked(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    f = flow(b'{"prompt": "hello"}')
    f.request.host = "api.openai.com"
    await addon.request(f)
    f.response = http.Response.make(200, json.dumps({"text": f"use {AWS}"}).encode(),
                                    {"Content-Type": "application/json"})
    await addon.response(f)
    assert AWS.encode() not in f.response.content
    assert json.loads(f.response.content)["text"].startswith("use [AWS_ACCESS_KEY")


async def test_response_block_policy(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    addon.runtime.cfg.response_policy = "block"
    f = flow(b'{"prompt": "hello"}')
    f.request.host = "api.openai.com"
    await addon.request(f)
    f.response = http.Response.make(200, f"use {AWS}".encode(), {"Content-Type": "text/plain"})
    await addon.response(f)
    assert f.response.status_code == 502


async def test_ordinary_page_response_is_not_inspected(engine, tmp_path):
    # Public pages (YouTube, news sites) embed client API keys, signed URLs
    # and long numeric ids; checking them broke the pages.
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    addon.runtime.cfg.response_policy = "block"
    f = tflow.tflow()
    f.request.method, f.request.host, f.request.path = "GET", "www.youtube.com", "/watch?v=abc"
    f.request.headers["X-Request-ID"] = "r-page"
    page = f'<script>var c={{"INNERTUBE_API_KEY":"AIzaSyAO_FJ2SlqU8Q4STEHLGCilw_Y9_11qcW8","t":4111111111111111,"k":"{AWS}"}}</script>'
    f.response = http.Response.make(200, page.encode(), {"Content-Type": "text/html"})
    await addon.response(f)
    assert f.response.status_code == 200 and f.response.content == page.encode()
    addon.runtime.cfg.response_scope = "all"
    await addon.response(f)
    assert f.response.status_code == 502


# ------------------------------------------------- warn / monitor / alerts


class FakeSenders(dict):
    def __init__(self):
        super().__init__()
        self.sent = []
        for ch in ("email", "teams", "webhook", "syslog", "eventlog"):
            self[ch] = (lambda ch: lambda cfg, alert: self.sent.append((ch, alert)))(ch)


async def test_warn_forwards_unchanged_and_notifies_user(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    addon.runtime.save_rules(actions={**addon.runtime.policy.category_actions, "PII": "warn"})
    addon.runtime.settings.update("intelligence", {"warn_style": "notify"})
    body = json.dumps({"prompt": f"Email {EMAIL} please"}).encode()
    f = flow(body)
    await addon.request(f)
    assert f.response is None and f.request.content == body
    ev = _event(addon)
    assert ev["action"] == "warn" and ev["enforced"] is True
    f.response = http.Response.make(200, b"<html><body><p>hi</p></body></html>", {"Content-Type": "text/html"})
    await addon.response(f)
    assert f.response.headers["X-DLP-Warning"].startswith(f"event={ev['id']}")
    assert "EMAIL_ADDRESS" in f.response.headers["X-DLP-Warning"]
    assert b"<body><div" in f.response.content and b"<p>hi</p>" in f.response.content


async def test_monitor_only_never_blocks(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    addon.runtime.settings.update("monitor_only", True)
    body = json.dumps({"prompt": f"my key is {AWS} and {EMAIL}"}).encode()
    f = flow(body)
    await addon.request(f)
    assert f.response is None and f.request.content == body
    ev = _event(addon)
    assert ev["action"] == "block" and ev["enforced"] is False
    assert addon.runtime.stats.snapshot()["counters"].get("not_enforced") == 1


async def test_alerts_follow_channel_actions_and_carry_no_values(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    alerts = addon.runtime.alerts
    fake = FakeSenders()
    alerts.senders = fake
    alerts.save("webhook", {"enabled": True, "actions": ["block"], "url": "https://hook.example/x"})
    alerts.save("syslog", {"enabled": True, "actions": ["mask"], "host": "siem.local"})
    alerts.save("teams", {"enabled": False, "actions": ["block", "mask"]})
    await addon.request(flow(json.dumps({"prompt": f"my key is {AWS}"}).encode()))
    await addon.request(flow(json.dumps({"prompt": f"Email {EMAIL}"}).encode()))
    await addon.request(flow(b'{"prompt": "hello"}'))
    assert alerts.flush(5)
    assert sorted((ch, a["action"]) for ch, a in fake.sent) == [("syslog", "mask"), ("webhook", "block")]
    dumped = json.dumps([a for _, a in fake.sent])
    assert AWS not in dumped and EMAIL not in dumped
    assert "AWS_ACCESS_KEY" in dumped and "EMAIL_ADDRESS" in dumped
    assert all(h["ok"] for h in alerts.history)


async def test_html_clients_get_a_block_page(engine, tmp_path):
    addon = make_addon(engine, tmp_path, mode="rules", gemma_enabled=False)
    f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
    f.request.headers["Accept"] = "text/html,application/xhtml+xml"
    await addon.request(f)
    assert f.response.status_code == 403
    assert f.response.headers["Content-Type"].startswith("text/html")
    assert b"Blocked" in f.response.content and AWS.encode() not in f.response.content


# --------------------------------------------------------------- dashboard


@pytest.fixture
def dash(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("BMDLP_ADMIN_PASSWORD", "correct horse battery")
    addon = make_addon(engine, tmp_path)
    assert ensure_admin(addon.runtime) is None
    client = TestClient(create_app(addon.runtime))
    return client, addon.runtime


def _login(client):
    r = client.post("/login", data={"username": "admin", "password": "correct horse battery"},
                    follow_redirects=False)
    assert r.status_code == 303
    page = client.get("/settings").text
    return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def test_dashboard_requires_login(dash):
    client, _ = dash
    assert client.get("/", follow_redirects=False).status_code == 303
    assert client.get("/api/stats", follow_redirects=False).status_code == 303
    assert client.get("/api/health").json()["status"] == "ok"
    r = client.post("/login", data={"username": "admin", "password": "wrong"})
    assert "Invalid" in r.text
    r = client.post("/login", data={"username": "ädmin", "password": "wrong"})
    assert r.status_code == 200 and "Invalid" in r.text


def test_logout_revokes_the_session_cookie(dash):
    client, _ = dash
    csrf = _login(client)
    stolen = client.cookies.get("bmdlp_session")
    assert client.post("/logout", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    client.cookies.set("bmdlp_session", stolen)
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("/login")


def test_session_survives_a_dashboard_restart(dash):
    client, runtime = dash
    csrf = _login(client)
    cookie = client.cookies.get("bmdlp_session")
    restarted = TestClient(create_app(runtime))
    restarted.cookies.set("bmdlp_session", cookie)
    assert restarted.get("/", follow_redirects=False).status_code == 200
    assert restarted.post("/logout", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    again = TestClient(create_app(runtime))
    again.cookies.set("bmdlp_session", cookie)
    assert again.get("/", follow_redirects=False).status_code == 303


def test_dashboard_checks_host_and_sets_security_headers(engine, tmp_path):
    addon = make_addon(engine, tmp_path)
    client = TestClient(create_app(addon.runtime, allowed_hosts={"dlp.corp.example"}))
    ok = client.get("/api/health", headers={"Host": "dlp.corp.example"})
    assert ok.status_code == 200
    assert ok.headers["X-Content-Type-Options"] == "nosniff" and ok.headers["Referrer-Policy"] == "no-referrer"
    assert client.get("/api/health", headers={"Host": "10.1.2.3:8081"}).status_code == 200
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_admin_password_env_overrides_stored(dash, monkeypatch):
    client, runtime = dash
    monkeypatch.setenv("BMDLP_ADMIN_PASSWORD", "new-pass")
    ensure_admin(runtime)
    r = client.post("/login", data={"username": "admin", "password": "new-pass"}, follow_redirects=False)
    assert r.status_code == 303


def test_dashboard_settings_and_csrf(dash):
    client, runtime = dash
    csrf = _login(client)
    form = {"mode": "rules", "enabled": "on", "base_url": "https://api.example.com/v1",
            "model": "gemma-4-27b-it", "api_key": "sk-secret-123456", "timeout": "20"}
    assert client.post("/settings", data={**form, "csrf": "bad"}).status_code == 403
    r = client.post("/settings", data={**form, "csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    g = runtime.gemma_settings()
    assert runtime.mode == "rules" and g.model == "gemma-4-27b-it" and g.api_key == "sk-secret-123456"
    assert g.allow_external_ai_runtime is False
    page = client.get("/settings").text
    assert "sk-secret-123456" not in page  # write-only
    # External runtime needs the acknowledgement.
    client.post("/settings", data={**form, "csrf": csrf, "allow_external": "on"})
    assert runtime.gemma_settings().allow_external_ai_runtime is False
    client.post("/settings", data={**form, "csrf": csrf, "allow_external": "on", "acknowledge": "on"})
    assert runtime.gemma_settings().allow_external_ai_runtime is True
    assert runtime.gemma_settings().api_key == "sk-secret-123456"  # kept when left blank


async def test_dashboard_case_resolution(dash):
    client, runtime = dash
    addon = DualDLPAddon(runtime.detector.legacy, runtime)
    f = flow(b"Status of Project Falcon launch?", ctype="text/plain")
    await addon.request(f)
    case_id = json.loads(f.response.content)["error"]["case_id"]
    csrf = _login(client)
    assert case_id in client.get("/cases").text
    client.post(f"/cases/{case_id}/resolve", data={"label": "true_positive", "note": "", "csrf": csrf})
    assert runtime.cases.get(case_id)["label"] == "true_positive"
    assert "true_positive" in client.get("/feedback.jsonl").text
    for page in ("/", "/events", f"/events/{_event(addon)['id']}", "/api/stats", "/api/events"):
        assert client.get(page).status_code == 200, page


async def test_dashboard_pattern_configuration(dash):
    client, runtime = dash
    csrf = _login(client)
    assert "DLP Pattern Configuration" in client.get("/rules").text

    def save(**form):
        return client.post("/rules/save", data={"csrf": csrf, **form}, follow_redirects=False)

    assert save(name="emp", pattern="EMP-(\\d{6}", category="PII").status_code == 200  # bad regex shown
    assert runtime.active_rules == []
    r = save(name="emp", pattern="\\bEMP-\\d{6}\\b", category="CONFIDENTIAL", severity="HIGH")
    assert r.status_code == 303
    preview = await runtime.preview("ticket EMP-123456 done")
    assert preview["action"] == "mask" and preview["findings"][0]["rule"] == "EMP"

    # Category action, then a built-in detector switched off: both active at once.
    actions = {f"action_{c}": "mask" for c in ("PII", "FINANCIAL", "HEALTH", "CUSTOM", "SOURCE_CODE")}
    client.post("/rules/actions", data={"csrf": csrf, **actions, "action_CONFIDENTIAL": "block",
                                        "action_CREDENTIAL": "block", "action_SECRET": "block"})
    assert (await runtime.preview("EMP-123456"))["action"] == "block"
    enabled = [n for n in runtime.builtin_names() if n != "EMAIL_ADDRESS"]
    client.post("/rules/builtins", data={"csrf": csrf, "enabled": enabled})
    rules_hit = [f["rule"] for f in (await runtime.preview("mail a@b.example.com"))["findings"]]
    assert "EMAIL_ADDRESS" not in rules_hit

    # Import in the original inline-dlp-proxy format (appends).
    original = {"patterns": [{"name": "Contract Reference", "pattern": "CTR-\\d{5}",
                              "severity": "medium", "category": "Legal"}]}
    client.post("/rules/import", data={"csrf": csrf, "data": json.dumps(original)})
    assert [r["name"] for r in runtime.active_rules] == ["EMP", "CONTRACT_REFERENCE"]
    assert runtime.active_rules[1]["category"] == "CONFIDENTIAL"
    exported = json.loads(client.get("/rules/export.json").text)
    assert exported["disabled_builtins"] == ["EMAIL_ADDRESS"]

    # Per-pattern action overrides the category action (CONFIDENTIAL blocks).
    client.post("/rules/import", data={"csrf": csrf, "data": json.dumps(
        {"patterns": [], "pattern_actions": {"contract_reference": "mask"}})})
    assert (await runtime.preview("ref CTR-12345"))["action"] == "mask"
    assert (await runtime.preview("EMP-123456"))["action"] == "block"
    bad = client.post("/rules/pattern-actions", data={"csrf": csrf, "data": "EMP=explode"})
    assert "Not saved" in bad.text and runtime.policy.pattern_actions == {"CONTRACT_REFERENCE": "mask"}

    # Persisted: a fresh runtime on the same settings store has the same rules.
    again = DualRuntime(runtime.cfg, runtime.detector.legacy, settings=runtime.settings)
    assert [r["name"] for r in again.active_rules] == ["EMP", "CONTRACT_REFERENCE"]
    assert again.policy.pattern_actions == {"CONTRACT_REFERENCE": "mask"}
    client.post("/rules/delete", data={"csrf": csrf, "idx": "0"})
    assert [r["name"] for r in runtime.active_rules] == ["CONTRACT_REFERENCE"]
    client.post("/rules/reset", data={"csrf": csrf})
    assert runtime.active_rules == [] and runtime.disabled_builtins() == set()
    assert runtime.policy.pattern_actions == {}


def test_dashboard_alerts_and_monitor(dash):
    client, runtime = dash
    csrf = _login(client)
    assert "Microsoft Teams" in client.get("/alerts").text
    r = client.post("/alerts/webhook", data={"csrf": csrf, "enabled": "on", "actions": ["block", "warn", "bogus"],
                                             "url": "https://hook.example/secret-path", "auth_header": ""},
                    follow_redirects=False)
    assert r.status_code == 303
    cfg = runtime.alerts.config()["webhook"]
    assert cfg["enabled"] and cfg["actions"] == ["block", "warn"] and cfg["url"].endswith("secret-path")
    assert "secret-path" not in client.get("/alerts").text  # write-only
    client.post("/alerts/webhook", data={"csrf": csrf, "enabled": "on", "actions": ["block"], "url": ""})
    assert runtime.alerts.config()["webhook"]["url"].endswith("secret-path")  # kept when blank
    assert client.post("/alerts/webhook", data={"csrf": "bad"}).status_code == 403
    runtime.alerts.senders = FakeSenders()
    r = client.post("/alerts/webhook/test", data={"csrf": csrf})
    assert "Test webhook: sent" in r.text
    form = {"csrf": csrf, "mode": "rules", "base_url": "http://127.0.0.1:11434/v1", "model": "gemma",
            "api_key": "", "timeout": "20", "monitor_only": "on"}
    client.post("/settings", data=form)
    assert runtime.monitor_only is True and "MONITOR ONLY" in client.get("/").text
    client.post("/settings", data={k: v for k, v in form.items() if k != "monitor_only"})
    assert runtime.monitor_only is False
