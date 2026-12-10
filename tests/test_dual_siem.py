"""SIEM forwarding: formats, platform connectors, multiple destinations, decision/audit/system streams."""

import json
import logging
import re
import socket
import threading

import httpx
import pytest
from fastapi.testclient import TestClient

from src.dlp_engine import DLPEngine
from src.dual import siem
from src.dual.dashboard import create_app, ensure_admin
from tests.test_dual_addon import AWS, flow, make_addon


@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


class TcpSink:
    """A tiny syslog-over-TCP receiver."""

    def __init__(self):
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        self.data = b""
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._read, args=(conn,), daemon=True).start()

    def _read(self, conn):
        with conn:
            while chunk := conn.recv(65536):
                self.data += chunk

    def lines(self):
        return [ln for ln in self.data.decode().split("\n") if ln]

    def close(self):
        self.srv.close()


def test_leef_and_cef_records():
    rec = siem.decision_record({"id": "e1", "ts": 1765000000.5, "action": "block", "direction": "request",
                                "client": "10.0.0.5", "destination": "203.0.113.7:443",
                                "reasons": ["CREDENTIAL_DETECTED"],
                                "findings": [{"types": ["AWS_ACCESS_KEY"], "category": "CREDENTIAL"}]})
    line = siem.leef(rec)
    head, _, body = line.partition("|^|")
    assert head == "LEEF:2.0|DualIntelligence|DLP|1.0|DLP_BLOCK"
    kv = dict(p.split("=", 1) for p in body.split("^"))
    assert kv["src"] == "10.0.0.5" and kv["dst"] == "203.0.113.7" and kv["sev"] == "8"
    assert kv["entityTypes"] == "AWS_ACCESS_KEY" and kv["devTimeFormat"] == "MMM dd yyyy HH:mm:ss.SSS Z"
    assert re.fullmatch(r"\w{3} \d\d \d{4} \d\d:\d\d:\d\d\.\d{3} \+0000", kv["devTime"])

    c = siem.cef(siem.audit_record("login", "ad=min", "10.0.0.9", "failure", reason="bad\ncredentials"))
    assert c.startswith("CEF:0|DualIntelligence|DLP|1.0|AUDIT_LOGIN|login|6|")
    assert "suser=ad\\=min" in c and "outcome=failure" in c and "\n" not in c
    assert siem.syslog_line("leef", rec, "dlp01").startswith(b"<131>1 ")


def _wait(sink, n):
    for _ in range(60):
        if len(sink.lines()) >= n:
            break
        threading.Event().wait(0.05)
    return sink.lines()


async def test_decisions_audit_and_system_logs_reach_the_siem(engine, tmp_path):
    sink = TcpSink()
    addon = make_addon(engine, tmp_path)
    fwd = addon.runtime.siem
    dest = fwd.save_destination({"platform": "generic", "transport": "tcp", "host": "127.0.0.1",
                                 "port": sink.port, "format": "leef"})
    fwd.install_log_handler("dual_dlp.test")
    try:
        f = flow(json.dumps({"prompt": f"my key is {AWS}"}).encode())
        await addon.request(f)
        await addon.request(flow(json.dumps({"prompt": "hello"}).encode()))  # clean allow: not sent
        fwd.audit("admin_change", user="admin", src="10.1.1.1", resource="/rules")
        logging.getLogger("dual_dlp.test").error("Gemma engine unreachable")
        logging.getLogger("dual_dlp.test").info("noise below the level")
        assert fwd.flush()
        lines = _wait(sink, 3)
        assert len(lines) == 3, lines
        assert "LEEF:2.0|DualIntelligence|DLP|1.0|DLP_BLOCK|" in lines[0] and "AWS_ACCESS_KEY" in lines[0]
        assert "AUDIT_ADMIN_CHANGE" in lines[1] and "usrName=admin" in lines[1]
        assert "SYSTEM_ERROR" in lines[2] and "Gemma engine unreachable" in lines[2]
        assert AWS not in sink.data.decode()  # metadata only, never the value
        assert fwd.status(dest)["sent"] == 3 and fwd.status()["failed"] == 0

        fwd.save_destination({"include_clean": True, "decision_actions": ["allow"]}, dest)
        await addon.request(flow(json.dumps({"prompt": "hello again"}).encode()))
        await addon.request(flow(json.dumps({"prompt": f"my key is {AWS}"}).encode()))  # block not selected
        assert fwd.flush()
        threading.Event().wait(0.2)
        later = [ln for ln in sink.lines()[3:] if "|DLP_" in ln]
        assert len(later) == 1 and "|DLP_ALLOW|" in later[0]
    finally:
        logging.getLogger("dual_dlp.test").removeHandler(fwd._handler)
        sink.close()


def test_each_destination_gets_its_own_filters_and_format(engine, tmp_path):
    a, b = TcpSink(), TcpSink()
    fwd = make_addon(engine, tmp_path).runtime.siem
    try:
        fwd.save_destination({"platform": "arcsight", "host": "127.0.0.1", "port": a.port, "audit": False})
        fwd.save_destination({"platform": "wazuh", "host": "127.0.0.1", "port": b.port,
                              "decision_actions": [], "system": False})
        fwd.decision({"id": "e9", "action": "block", "client": "10.0.0.5", "findings": [{"types": ["IBAN"]}]})
        fwd.audit("login", user="admin")
        assert fwd.flush()
        arc, waz = _wait(a, 1), _wait(b, 1)
        assert len(arc) == 1 and "CEF:0|DualIntelligence|DLP|1.0|DLP_BLOCK|" in arc[0]
        assert len(waz) == 1 and json.loads(waz[0])["event_id"] == "AUDIT_LOGIN"  # bare JSON, no syslog header
    finally:
        a.close()
        b.close()


def _req(platform, **values):
    d = siem.normalize({"platform": platform, "id": "x", **values})
    conn = siem.Connector(d)
    conn._token, conn._token_exp = "entra-token", 1e12
    rec = siem.decision_record({"id": "e1", "ts": 1765000000.5, "action": "block", "client": "10.0.0.5",
                                "user": "dana", "destination": "api.openai.com:443",
                                "findings": [{"types": ["AWS_ACCESS_KEY"], "category": "CREDENTIAL"}]})
    return conn.request([rec, rec])


def test_platform_payloads():
    url, h, body = _req("splunk", url="https://splunk:8088/", token="t0k", index="dlp")
    assert url == "https://splunk:8088/services/collector/event" and h["Authorization"] == "Splunk t0k"
    ev = [json.loads(x) for x in body.decode().splitlines()]
    assert len(ev) == 2 and ev[0]["index"] == "dlp" and ev[0]["sourcetype"] == "iai:itc:dlp"
    assert ev[0]["event"]["event_id"] == "DLP_BLOCK" and ev[0]["time"] == 1765000000.5

    url, h, body = _req("sentinel", url="https://dce.ingest.monitor.azure.com", dcr_id="dcr-1",
                        stream="Custom-IAIITCDLP_CL")
    assert url == ("https://dce.ingest.monitor.azure.com/dataCollectionRules/dcr-1/streams/"
                   "Custom-IAIITCDLP_CL?api-version=2023-01-01")
    rows = json.loads(body)
    assert h["Authorization"] == "Bearer entra-token" and rows[0]["EventId"] == "DLP_BLOCK"
    assert rows[0]["SourceIp"] == "10.0.0.5" and rows[0]["UserName"] == "dana" and rows[0]["Severity"] == 8
    assert {c for c, _ in siem.SENTINEL_COLUMNS} == set(rows[0])

    url, h, body = _req("elastic", url="https://es:9200", token="ZW5jb2RlZA==")
    lines = body.decode().splitlines()
    assert url == "https://es:9200/_bulk" and h["Authorization"] == "ApiKey ZW5jb2RlZA=="
    assert json.loads(lines[0]) == {"create": {"_index": "logs-iai_itc_dlp-default"}} and len(lines) == 4
    doc = json.loads(lines[1])
    assert doc["source"]["ip"] == "10.0.0.5" and doc["user"]["name"] == "dana" and doc["event"]["code"] == "DLP_BLOCK"
    assert doc["event"]["kind"] == "alert" and doc["dlp"]["entityTypes"] == "AWS_ACCESS_KEY"
    assert _req("elastic", url="https://es:9200", token="u:p")[1]["Authorization"] == "Basic dTpw"

    url, h, body = _req("datadog", site="datadoghq.eu", token="k", tags="env:prod")
    entries = json.loads(body)
    assert url == "https://http-intake.logs.datadoghq.eu/api/v2/logs" and h["DD-API-KEY"] == "k"
    assert entries[0]["ddsource"] == "iai-itc-dlp" and entries[0]["ddtags"] == "env:prod"
    assert entries[0]["status"] == "error" and len(entries) == 2

    url, h, body = _req("sumo", collector_url="https://endpoint.sumologic.com/receiver/v1/http/abc")
    assert url.endswith("/abc") and h["X-Sumo-Category"] == "security/dlp" and len(body.splitlines()) == 2

    url, h, body = _req("graylog", url="http://graylog:12201/gelf")
    g = json.loads(body)
    assert g["version"] == "1.1" and g["_event_id"] == "DLP_BLOCK" and g["_usrName"] == "dana" and g["level"] == 3

    url, h, body = _req("chronicle", url="https://x-chronicle.googleapis.com/feed:importPushLogs",
                        token="api", webhook_secret="sec")
    assert h["X-goog-api-key"] == "api" and h["X-Webhook-Access-Key"] == "sec"
    assert json.loads(body)["event_id"] == "DLP_BLOCK"

    url, h, body = _req("qradar", transport="http", url="https://qradar:12469/")
    assert body.decode().startswith("LEEF:2.0|") and h["Content-Type"].startswith("text/plain")
    assert _req("generic", transport="http", url="https://x", auth_header="X-Key: v", format="json")[1]["X-Key"] == "v"


def test_http_delivery_batches_and_reports_errors():
    seen = []

    def handler(request):
        seen.append(request)
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "abc", "expires_in": 3600})
        if request.url.path.endswith("/_bulk"):
            return httpx.Response(200, json={"errors": True, "items": [{"create": {"error": {"type": "mapper"}}}]})
        return httpx.Response(204)

    rec = siem.audit_record("login", "admin")
    d = siem.normalize({"platform": "sentinel", "id": "s", "url": "https://dce", "dcr_id": "dcr-1",
                        "stream": "Custom-IAIITCDLP_CL", "tenant_id": "t1", "client_id": "c", "client_secret": "s"})
    conn = siem.Connector(d)
    conn._http = httpx.Client(transport=httpx.MockTransport(handler))
    conn.send([rec] * 250)  # two batches, one sign-in
    assert [r.url.host for r in seen] == ["login.microsoftonline.com", "dce", "dce"]
    assert b"client_credentials" in seen[0].content and seen[1].headers["Authorization"] == "Bearer abc"
    assert len(json.loads(seen[1].content)) == 200 and len(json.loads(seen[2].content)) == 50

    conn = siem.Connector(siem.normalize({"platform": "elastic", "id": "e", "url": "https://es"}))
    conn._http = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(RuntimeError, match="mapper"):
        conn.send([rec])


def test_validation_and_legacy_settings(engine, tmp_path):
    fwd = make_addon(engine, tmp_path).runtime.siem
    with pytest.raises(ValueError, match="HEC token is required"):
        fwd.save_destination({"platform": "splunk", "url": "https://splunk:8088"})
    with pytest.raises(ValueError, match="doesn't support udp"):
        fwd.save_destination({"platform": "splunk", "transport": "udp"})
    with pytest.raises(ValueError, match="unknown SIEM platform"):
        fwd.save_destination({"platform": "carrier-pigeon"})
    off = fwd.save_destination({"platform": "splunk", "enabled": False})  # incomplete is fine while off
    fwd.save_destination({"url": "https://splunk:8088", "token": "t", "enabled": True}, off)
    assert fwd.destination(off)["token"] == "t"
    fwd.save_destination({"token": ""}, off)  # blank keeps the secret
    assert fwd.destination(off)["token"] == "t"
    fwd.delete_destination(off)
    assert fwd.destinations() == []

    fwd.settings.update("siem", {"enabled": True, "transport": "udp", "host": "10.9.9.9", "port": 1514,
                                 "format": "leef", "auth_header": "x"})
    (d,) = fwd.destinations()
    assert d["platform"] == "generic" and d["host"] == "10.9.9.9" and d["port"] == 1514 and d["format"] == "leef"
    assert d["enabled"] and d["transport"] == "udp"


def test_failures_are_counted_and_disabled_sends_nothing(tmp_path, engine):
    fwd = make_addon(engine, tmp_path).runtime.siem
    closed = socket.create_server(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    dest = fwd.save_destination({"platform": "generic", "enabled": False, "host": "127.0.0.1", "port": port})
    fwd.audit("login", user="admin")  # disabled: nothing queued
    assert fwd.status()["queued"] == 0 and fwd.status()["sent"] == 0
    fwd.save_destination({"enabled": True}, dest)
    fwd.audit("login", user="admin")
    assert fwd.flush()
    assert fwd.status(dest)["failed"] == 1 and fwd.status(dest)["last_error"]
    ok, detail = fwd.send_test(dest)
    assert not ok and fwd.history[0]["event_id"] == "TEST"


def test_dashboard_siem_page_saves_and_audits_logins(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("DIDLP_ADMIN_PASSWORD", "correct horse battery")
    sink = TcpSink()
    addon = make_addon(engine, tmp_path)
    ensure_admin(addon.runtime)
    client = TestClient(create_app(addon.runtime))
    try:
        client.post("/login", data={"username": "admin", "password": "correct horse battery"})
        page = client.get("/siem")
        assert page.status_code == 200 and all(p.label in page.text for p in siem.PLATFORMS.values())
        assert "Universal LEEF" in client.get("/siem?new=qradar").text
        assert "IAIITCDLP_CL" in client.get("/siem?new=sentinel").text
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        r = client.post("/siem/destination", data={
            "csrf": csrf, "platform": "generic", "name": "SOC", "enabled": "on", "transport": "tcp",
            "host": "127.0.0.1", "port": str(sink.port), "format": "leef", "audit": "on",
            "auth_header": "Bearer s3cret", "decision_actions": ["block"]}, follow_redirects=False)
        assert r.status_code == 303 and "Saved" in r.headers["location"]
        (cfg,) = addon.runtime.siem.destinations()
        assert cfg["enabled"] and cfg["port"] == sink.port and cfg["decision_actions"] == ["block"]
        assert cfg["auth_header"] == "Bearer s3cret" and cfg["name"] == "SOC"
        assert "s3cret" not in client.get("/siem").text and "s3cret" not in client.get(f"/siem?edit={cfg['id']}").text
        bad = client.post("/siem/destination", data={"csrf": csrf, "platform": "generic", "id": cfg["id"],
                                                     "transport": "carrier-pigeon"}, follow_redirects=False)
        assert "unknown+transport" in bad.headers["location"] or "unknown%20transport" in bad.headers["location"]
        client.post("/siem/destination", data={"csrf": csrf, "platform": "splunk", "name": "Splunk",
                                               "url": "https://splunk:8088", "token": "hec"})  # off: no checkbox
        assert len(addon.runtime.siem.destinations()) == 2

        TestClient(create_app(addon.runtime)).post("/login", data={"username": "admin", "password": "nope"})
        assert addon.runtime.siem.flush()
        threading.Event().wait(0.2)
        text = sink.data.decode()
        assert "AUDIT_LOGIN|" in text and "outcome=failure" in text and "reason=bad_credentials" in text
        assert "resource=/siem/destination" in text  # the configuration change itself is audited
        assert "nope" not in text and "s3cret" not in text and "hec" not in text

        client.post("/siem/destination/delete", data={"csrf": csrf, "id": cfg["id"]})
        assert [d["name"] for d in addon.runtime.siem.destinations()] == ["Splunk"]
    finally:
        sink.close()
