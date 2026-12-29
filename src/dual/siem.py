"""SIEM log forwarding with built-in connectors for the common SIEM platforms.

Unlike the alert channels, which fire only for selected decisions and are
rate limited, this streams the system's log to one or more SIEMs:

  decisions  every DLP decision (allow / alert / warn / mask / review / block)
  audit      administrator and end-user actions: dashboard logins (success
             and failure), every configuration change, case resolutions,
             warning confirmations and exception requests
  system     the application's own warnings and errors (engine failures,
             invalid rules, startup)

Each destination picks a platform, and each platform talks the SIEM's own
intake protocol:

  splunk     HTTP Event Collector (HEC)
  sentinel   Azure Monitor Logs Ingestion API (DCE + DCR, Entra app login)
  elastic    Elasticsearch / OpenSearch Bulk API, ECS field names
  qradar     LEEF 2.0 over syslog (UDP/TCP/TLS) or the HTTP Receiver
  arcsight   CEF over syslog (SmartConnector)
  logrhythm  CEF / LEEF / JSON over syslog (System Monitor collector)
  wazuh      JSON lines over syslog (remote syslog connection)
  graylog    GELF over HTTP
  datadog    Logs intake API v2
  sumo       Sumo Logic HTTP Source
  chronicle  Google SecOps webhook feed
  generic    syslog (UDP/TCP/TLS, LEEF/CEF/JSON) or HTTP POST for anything else

Every destination has its own filters, its own queue and its own worker
thread, so a slow or unreachable SIEM never delays traffic or the other
destinations. Events carry metadata only, never the detected values.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import queue
import secrets
import socket
import ssl
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from src.dual.alerts import summarize

logger = logging.getLogger("dual_dlp.siem")

TRANSPORTS = ("udp", "tcp", "tls", "http")
FORMATS = ("leef", "cef", "json")
DECISION_ACTIONS = ("allow", "alert", "warn", "mask", "review", "block")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
SECRET_FIELDS = ("auth_header", "token", "client_secret", "webhook_secret", "collector_url")
DATADOG_SITES = ("datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu",
                 "ap1.datadoghq.com", "ap2.datadoghq.com", "ddog-gov.com")
SOURCE_NAME = "bmdlp"
QUEUE_SIZE = 10000
MAX_DESTINATIONS = 20
VENDOR, PRODUCT, VERSION = "DualIntelligence", "DLP", "1.0"
HOSTNAME = socket.gethostname()

DEST_DEFAULTS = {
    "id": "",
    "name": "",
    "platform": "generic",
    "enabled": True,
    "transport": "tcp",
    "host": "",
    "port": 514,
    "tls_verify": True,
    "ca_file": "",
    "url": "",
    "format": "cef",
    # platform specific
    "auth_header": "",
    "token": "",  # nosec B105 - not a credential
    "index": "",
    "sourcetype": "",
    "tenant_id": "",
    "client_id": "",
    "client_secret": "",  # nosec B105 - not a credential
    "dcr_id": "",
    "stream": "",
    "site": "datadoghq.com",
    "tags": "",
    "category": "",
    "webhook_secret": "",  # nosec B105 - not a credential
    "collector_url": "",
    # what to send
    "decision_actions": list(DECISION_ACTIONS),
    "include_clean": False,
    "audit": True,
    "system": True,
    "system_level": "WARNING",
}

_DECISION_SEV = {"allow": 1, "mask": 4, "warn": 5, "alert": 6, "review": 6, "block": 8}
_LEVEL_SEV = {"DEBUG": 1, "INFO": 2, "WARNING": 5, "ERROR": 7, "CRITICAL": 9}
_SYSLOG_SEV = {1: 6, 2: 6, 3: 5, 4: 5, 5: 4, 6: 4, 7: 3, 8: 3, 9: 2, 10: 2}


# ---------------------------------------------------------------- platforms


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    kind: str = "text"  # text | secret | number | checkbox | select
    placeholder: str = ""
    help: str = ""
    required: bool = False
    when: str = ""  # "syslog" or "http": only used with that kind of transport
    options: tuple = ()


@dataclass(frozen=True)
class Platform:
    key: str
    label: str
    intake: str
    transports: tuple
    formats: tuple
    defaults: dict
    fields: tuple
    batch_max: int = 1
    syslog_header: bool = True
    extra: dict = field(default_factory=dict)


_TRANSPORT_LABELS = {"udp": "Syslog UDP", "tcp": "Syslog TCP", "tls": "Syslog TLS (encrypted)", "http": "HTTP(S) POST"}
_FORMAT_LABELS = {"leef": "LEEF 2.0", "cef": "CEF", "json": "JSON"}


def _transport(*keys: str) -> Field:
    return Field("transport", "Transport", "select", options=tuple((k, _TRANSPORT_LABELS[k]) for k in keys))


def _format(*keys: str) -> Field:
    return Field("format", "Format", "select", options=tuple((k, _FORMAT_LABELS[k]) for k in keys))


def _host(placeholder: str) -> Field:
    return Field("host", "Syslog host", placeholder=placeholder, required=True, when="syslog")


_PORT = Field("port", "Syslog port", "number", help="514 for UDP/TCP, usually 6514 for TLS.", when="syslog")
_VERIFY = Field("tls_verify", "Verify the SIEM's TLS certificate", "checkbox")
_CA = Field("ca_file", "CA certificate file on this server (PEM, optional)", placeholder="C:\\certs\\siem-ca.pem")

PLATFORMS: dict[str, Platform] = {p.key: p for p in (
    Platform(
        "splunk", "Splunk", "HTTP Event Collector", ("http",), ("json",),
        {"transport": "http", "format": "json", "sourcetype": "iai:itc:dlp"},
        (Field("url", "HEC URL", placeholder="https://splunk.company.local:8088", required=True,
               help="The base URL is enough; /services/collector/event is added for you."),
         Field("token", "HEC token", "secret", required=True),
         Field("index", "Index (optional)", placeholder="dlp", help="Leave blank to use the token's default index."),
         Field("sourcetype", "Sourcetype", placeholder="iai:itc:dlp"),
         _VERIFY, _CA),
        batch_max=100,
    ),
    Platform(
        "sentinel", "Microsoft Sentinel", "Azure Monitor Logs Ingestion API", ("http",), ("json",),
        {"transport": "http", "format": "json", "stream": "Custom-IAIITCDLP_CL"},
        (Field("url", "Data collection endpoint (logs ingestion URL)", required=True,
               placeholder="https://dlp-dce-abcd.westeurope-1.ingest.monitor.azure.com"),
         Field("dcr_id", "Data collection rule immutable ID", placeholder="dcr-0123456789abcdef0123456789abcdef",
               required=True),
         Field("stream", "Stream name", placeholder="Custom-IAIITCDLP_CL", required=True),
         Field("tenant_id", "Directory (tenant) ID", required=True),
         Field("client_id", "Application (client) ID", required=True),
         Field("client_secret", "Client secret", "secret", required=True)),
        batch_max=200,
    ),
    Platform(
        "elastic", "Elastic / OpenSearch", "Bulk API (ECS fields)", ("http",), ("json",),
        {"transport": "http", "format": "json", "index": "logs-bmdlp-default"},
        (Field("url", "Elasticsearch / OpenSearch URL", placeholder="https://elastic.company.local:9200", required=True),
         Field("token", "API key, or user:password", "secret",
               help="An encoded API key is sent as ApiKey; anything with a colon is sent as basic auth."),
         Field("index", "Index or data stream", placeholder="logs-bmdlp-default", required=True),
         _VERIFY, _CA),
        batch_max=200,
    ),
    Platform(
        "qradar", "IBM QRadar", "LEEF over syslog or HTTP Receiver", ("udp", "tcp", "tls", "http"), ("leef", "cef"),
        {"transport": "tcp", "format": "leef", "port": 514},
        (_transport("udp", "tcp", "tls", "http"), _format("leef", "cef"),
         _host("qradar-ec.company.local"), _PORT,
         Field("url", "HTTP Receiver URL", placeholder="https://qradar-ec.company.local:12469/", required=True,
               when="http"),
         _VERIFY, _CA),
    ),
    Platform(
        "arcsight", "ArcSight", "CEF over syslog (SmartConnector)", ("udp", "tcp", "tls"), ("cef",),
        {"transport": "tcp", "format": "cef", "port": 514},
        (_transport("udp", "tcp", "tls"), _host("arcsight-connector.company.local"), _PORT, _VERIFY, _CA),
    ),
    Platform(
        "logrhythm", "LogRhythm", "Syslog to a System Monitor collector", ("udp", "tcp", "tls"), ("cef", "leef", "json"),
        {"transport": "tcp", "format": "cef", "port": 514},
        (_transport("udp", "tcp", "tls"), _format("cef", "leef", "json"),
         _host("logrhythm-sysmon.company.local"), _PORT, _VERIFY, _CA),
    ),
    Platform(
        "wazuh", "Wazuh", "JSON lines over syslog", ("udp", "tcp"), ("json",),
        {"transport": "tcp", "format": "json", "port": 514},
        (_transport("tcp", "udp"), _host("wazuh-manager.company.local"), _PORT),
        syslog_header=False,
    ),
    Platform(
        "graylog", "Graylog", "GELF over HTTP", ("http",), ("json",),
        {"transport": "http", "format": "json"},
        (Field("url", "GELF HTTP input URL", placeholder="http://graylog.company.local:12201/gelf", required=True),
         Field("auth_header", "Auth header (optional)", "secret", placeholder="Authorization: Basic ..."),
         _VERIFY, _CA),
    ),
    Platform(
        "datadog", "Datadog", "Logs intake API v2", ("http",), ("json",),
        {"transport": "http", "format": "json", "site": "datadoghq.com"},
        (Field("site", "Datadog site", "select", options=tuple((s, s) for s in DATADOG_SITES)),
         Field("token", "API key", "secret", required=True),
         Field("tags", "Tags (optional)", placeholder="env:prod,team:security")),
        batch_max=500,
    ),
    Platform(
        "sumo", "Sumo Logic", "HTTP Source", ("http",), ("json",),
        {"transport": "http", "format": "json", "category": "security/dlp"},
        (Field("collector_url", "HTTP Source URL", "secret", required=True,
               help="The URL carries the source's token, so it's stored like a password."),
         Field("category", "Source category", placeholder="security/dlp")),
        batch_max=200,
    ),
    Platform(
        "chronicle", "Google SecOps (Chronicle)", "Webhook feed", ("http",), ("json",),
        {"transport": "http", "format": "json"},
        (Field("url", "Feed endpoint URL", required=True,
               placeholder="https://europe-chronicle.googleapis.com/v1alpha/projects/.../feeds/...:importPushLogs"),
         Field("token", "Google Cloud API key", "secret", required=True),
         Field("webhook_secret", "Feed secret key", "secret", required=True)),
    ),
    Platform(
        "generic", "Other SIEM (syslog / HTTP)", "Syslog or HTTP POST", TRANSPORTS, FORMATS,
        {"transport": "tcp", "format": "cef", "port": 514},
        (_transport(*TRANSPORTS), _format(*FORMATS), _host("siem.company.local"), _PORT,
         Field("url", "HTTP URL", placeholder="https://siem.company.local/ingest", required=True, when="http"),
         Field("auth_header", "Auth header (optional)", "secret", placeholder="Authorization: Bearer ...",
               when="http", help="Either 'Name: value' or just the Authorization value."),
         _VERIFY, _CA),
    ),
)}


def is_syslog(dest: dict) -> bool:
    return dest.get("transport") != "http"


# ------------------------------------------------------------------ records
# A record is a flat dict: event_id (the QRadar QID key), sev (1-10), ts and
# fields. Field names follow LEEF where a predefined key exists (src, dst,
# usrName, cat, ...); each connector maps them to its platform's schema.


def decision_record(event: dict) -> dict:
    a = summarize(event)
    action = a["action"] or "allow"
    fields = {
        "cat": "DLP Decision",
        "action": action,
        "enforced": str(a.get("enforced", True)).lower(),
        "direction": a.get("direction") or "",
        "mode": a.get("mode") or "",
        "src": a.get("client") or "",
        "identHostName": a.get("client_host") or "",
        "usrName": a.get("client_user") or "",
        "identSource": a.get("identity_source") or "",
        "dhost": a.get("destination") or "",
        "entityTypes": ",".join(a["entity_types"]),
        "categories": ",".join(a["categories"]),
        "reasons": ";".join(a["reasons"]),
        "findings": str(len(event.get("findings") or [])),
        "dlpEventId": a.get("event_id") or "",
        "caseId": a.get("case_id") or "",
        "requestId": event.get("request_id") or "",
        "latencyMs": str(event.get("latency_ms") or ""),
        "engines": ",".join(f"{k}:{v}" for k, v in (event.get("engines") or {}).items()),
    }
    host = fields["dhost"].rsplit(":", 1)[0].strip("[]")
    if _is_ip(host):
        fields["dst"] = host
    return {"event_id": f"DLP_{action.upper()}", "sev": _DECISION_SEV.get(action, 3),
            "ts": event.get("ts") or time.time(), "fields": fields}


def audit_record(action: str, user: str = "", src: str = "", outcome: str = "success", **detail) -> dict:
    fields = {"cat": "Audit", "action": action, "usrName": user, "src": src, "outcome": outcome}
    fields.update({k: str(v)[:500] for k, v in detail.items() if v not in (None, "")})
    event_id = "AUDIT_" + "".join(c if c.isalnum() else "_" for c in action.upper()).strip("_")
    sev = 6 if outcome != "success" else (3 if action in ("login", "logout") else 4)
    return {"event_id": event_id[:60], "sev": sev, "ts": time.time(), "fields": fields}


def system_record(level: str, message: str, source: str = "") -> dict:
    fields = {"cat": "System", "level": level, "logger": source, "msg": message[:1000]}
    return {"event_id": f"SYSTEM_{level}", "sev": _LEVEL_SEV.get(level, 3), "ts": time.time(), "fields": fields}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _values(rec: dict) -> dict:
    return {k: v for k, v in rec["fields"].items() if v != ""}


def summary(rec: dict) -> str:
    """One readable line, for platforms that want a message string."""
    f = rec["fields"]
    parts = [f"{k}={f[k]}" for k in ("action", "usrName", "src", "dhost", "entityTypes", "reasons", "outcome")
             if f.get(k)]
    if f.get("msg"):
        parts.append(f["msg"])
    return f"{rec['event_id']}: " + " ".join(parts)


# --------------------------------------------------------------- formatting


def _clean(v) -> str:
    return str(v).replace("\r", " ").replace("\n", " ").replace("\t", " ")


def leef(rec: dict) -> str:
    dt = datetime.fromtimestamp(rec["ts"], timezone.utc)
    fields = {"devTime": dt.strftime("%b %d %Y %H:%M:%S.") + f"{dt.microsecond // 1000:03d} +0000",
              "devTimeFormat": "MMM dd yyyy HH:mm:ss.SSS Z", "sev": str(rec["sev"]), **rec["fields"]}
    body = "^".join(f"{k}={_clean(v).replace('^', ' ')}" for k, v in fields.items() if v != "")
    return f"LEEF:2.0|{VENDOR}|{PRODUCT}|{VERSION}|{rec['event_id']}|^|{body}"


def _cef_escape(v) -> str:
    return _clean(v).replace("\\", "\\\\").replace("=", "\\=")


_CEF_KEYS = {"src": "src", "dst": "dst", "dhost": "dhost", "usrName": "suser", "identHostName": "shost", "action": "act",
             "outcome": "outcome", "cat": "cat", "msg": "msg"}


def cef(rec: dict) -> str:
    ext, custom = {"rt": str(int(rec["ts"] * 1000))}, 0
    for k, v in rec["fields"].items():
        if v == "":
            continue
        if k in _CEF_KEYS:
            ext[_CEF_KEYS[k]] = v
        elif custom < 6:
            custom += 1
            ext[f"cs{custom}Label"], ext[f"cs{custom}"] = k, v
    name = rec["fields"].get("action") or rec["fields"].get("level") or rec["event_id"]
    head = "|".join(["CEF:0", VENDOR, PRODUCT, VERSION, rec["event_id"],
                     _clean(name).replace("|", "/"), str(rec["sev"])])
    return head + "|" + " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items())


def json_doc(rec: dict) -> dict:
    return {"time": _iso(rec["ts"]), "vendor": VENDOR, "product": PRODUCT, "event_id": rec["event_id"],
            "severity": rec["sev"], **_values(rec)}


def as_json(rec: dict) -> str:
    return json.dumps(json_doc(rec), ensure_ascii=False)


def render(fmt: str, rec: dict) -> str:
    return {"cef": cef, "json": as_json}.get(fmt, leef)(rec)


def syslog_line(fmt: str, rec: dict, hostname: str | None = None) -> bytes:
    pri = 16 * 8 + _SYSLOG_SEV.get(rec["sev"], 5)  # facility local0
    host = hostname or HOSTNAME
    return f"<{pri}>1 {_iso(rec['ts'])} {host} bmdlp - {rec['event_id']} - {render(fmt, rec)}".encode("utf-8")


# ----------------------------------------------- platform-specific payloads


def ecs_doc(rec: dict) -> dict:
    """Elastic Common Schema; the DLP-specific fields go under `dlp`."""
    f = dict(_values(rec))
    category = {"DLP Decision": ["intrusion_detection"], "Audit": ["iam", "configuration"]}.get(f.get("cat", ""), ["host"])
    doc: dict = {
        "@timestamp": _iso(rec["ts"]),
        "message": summary(rec),
        "event": {"kind": "alert" if rec["event_id"] not in ("DLP_ALLOW",) and f.get("cat") == "DLP Decision"
                  else "event",
                  "category": category, "code": rec["event_id"], "severity": rec["sev"],
                  "action": f.pop("action", f.get("level", "")), "dataset": "bmdlp"},
        "observer": {"vendor": VENDOR, "product": PRODUCT, "version": VERSION, "hostname": HOSTNAME,
                     "type": "dlp"},
    }
    if "outcome" in f:
        doc["event"]["outcome"] = f.pop("outcome")
    src = f.pop("src", "")
    if src:
        doc["source"] = {"ip": src} if _is_ip(src) else {"address": src}
    if f.get("dhost"):
        doc["destination"] = {"address": f.pop("dhost")}
        if f.get("dst"):
            doc["destination"]["ip"] = f.pop("dst")
    if f.get("usrName"):
        doc["user"] = {"name": f.pop("usrName")}
    if f.get("identHostName"):
        doc["host"] = {"name": f.pop("identHostName")}
    if f.get("reasons"):
        doc["rule"] = {"name": f["reasons"]}
    if f.get("msg") and rec["event_id"].startswith("SYSTEM_"):
        doc["log"] = {"level": f.get("level", "").lower(), "logger": f.get("logger", "")}
    doc["dlp"] = f
    return doc


SENTINEL_COLUMNS = (
    ("TimeGenerated", "datetime"), ("Computer", "string"), ("EventId", "string"), ("Severity", "int"),
    ("Category", "string"), ("Action", "string"), ("Outcome", "string"), ("SourceIp", "string"),
    ("SourceHost", "string"), ("UserName", "string"), ("Destination", "string"), ("EntityTypes", "string"),
    ("Categories", "string"), ("Reasons", "string"), ("CaseId", "string"), ("Message", "string"),
    ("Details", "dynamic"),
)


def sentinel_row(rec: dict) -> dict:
    f = _values(rec)
    return {
        "TimeGenerated": _iso(rec["ts"]), "Computer": HOSTNAME, "EventId": rec["event_id"], "Severity": rec["sev"],
        "Category": f.get("cat", ""), "Action": f.get("action", f.get("level", "")), "Outcome": f.get("outcome", ""),
        "SourceIp": f.get("src", ""), "SourceHost": f.get("identHostName", ""), "UserName": f.get("usrName", ""),
        "Destination": f.get("dhost", ""), "EntityTypes": f.get("entityTypes", ""),
        "Categories": f.get("categories", ""), "Reasons": f.get("reasons", ""), "CaseId": f.get("caseId", ""),
        "Message": summary(rec), "Details": f,
    }


def sentinel_table_schema() -> str:
    cols = [{"name": n, "type": t} for n, t in SENTINEL_COLUMNS]
    return json.dumps({"properties": {"schema": {"name": "IAIITCDLP_CL", "columns": cols}}}, indent=2)


def gelf(rec: dict) -> dict:
    msg = {"version": "1.1", "host": HOSTNAME, "short_message": summary(rec)[:250], "full_message": summary(rec),
           "timestamp": round(rec["ts"], 3), "level": _SYSLOG_SEV.get(rec["sev"], 5),
           "_event_id": rec["event_id"], "_severity": rec["sev"], "_vendor": VENDOR, "_product": PRODUCT}
    msg.update({f"_{k}": v for k, v in _values(rec).items() if k != "id"})
    return msg


def _dd_status(sev: int) -> str:
    return "critical" if sev >= 9 else "error" if sev >= 7 else "warn" if sev >= 5 else "info"


def datadog_entry(rec: dict, tags: str) -> dict:
    entry = {"ddsource": SOURCE_NAME, "service": SOURCE_NAME, "hostname": HOSTNAME, "status": _dd_status(rec["sev"]),
             "message": summary(rec), **json_doc(rec)}
    if tags:
        entry["ddtags"] = tags
    return entry


# --------------------------------------------------------------- connector


class Connector:
    """One destination's connection, reopened after errors."""

    def __init__(self, dest: dict):
        self.d = dest
        self.platform = PLATFORMS.get(dest.get("platform", ""), PLATFORMS["generic"])
        self._sock: socket.socket | None = None
        self._http: httpx.Client | None = None
        self._token = ""  # nosec B105 - not a credential
        self._token_exp = 0.0

    def close(self) -> None:
        for obj in (self._sock, self._http):
            try:
                if obj is not None:
                    obj.close()
            except Exception:
                logger.debug("SIEM connector close failed", exc_info=True)
        self._sock = self._http = None

    # ---- syslog

    def _connect(self) -> socket.socket:
        host, port = self.d.get("host"), int(self.d.get("port") or 514)
        if not host:
            raise ValueError("syslog host is required")
        if self.d["transport"] == "udp":
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            s = socket.socket(family, socket.SOCK_DGRAM)
            s.connect((host, port))
            return s
        s = socket.create_connection((host, port), timeout=10)
        if self.d["transport"] == "tls":
            ctx = ssl.create_default_context(cafile=self.d.get("ca_file") or None)
            if not self.d.get("tls_verify", True):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        return s

    def syslog_payload(self, rec: dict) -> bytes:
        if self.platform.syslog_header:
            return syslog_line(self.d["format"], rec)
        return render(self.d["format"], rec).encode("utf-8")

    def _send_syslog(self, recs: list[dict]) -> None:
        if self._sock is None:
            self._sock = self._connect()
        for rec in recs:
            data = self.syslog_payload(rec)
            if self.d["transport"] == "udp":
                self._sock.send(data[:8000])
            else:
                self._sock.sendall(data + b"\n")

    # ---- HTTP

    def _client(self) -> httpx.Client:
        if self._http is None:
            verify: bool | ssl.SSLContext = bool(self.d.get("tls_verify", True))
            if verify and self.d.get("ca_file"):
                verify = ssl.create_default_context(cafile=self.d["ca_file"])
            # trust_env=False: never route SIEM traffic through a system proxy (possibly this one).
            self._http = httpx.Client(timeout=15, trust_env=False, verify=verify)
        return self._http

    @staticmethod
    def _header(raw: str) -> dict:
        raw = (raw or "").strip()
        if not raw:
            return {}
        name, sep, value = raw.partition(":")
        return {name.strip(): value.strip()} if sep and " " not in name.strip() else {"Authorization": raw}

    def request(self, recs: list[dict]) -> tuple[str, dict, bytes]:
        """The HTTP request (url, headers, body) that delivers `recs`."""
        d, key = self.d, self.platform.key
        url = (d.get("url") or "").rstrip("/")
        js = {"Content-Type": "application/json"}
        if key == "splunk":
            if "/services/collector" not in url:
                url += "/services/collector/event"
            meta = {"host": HOSTNAME, "source": SOURCE_NAME, "sourcetype": d.get("sourcetype") or "iai:itc:dlp"}
            if d.get("index"):
                meta["index"] = d["index"]
            body = "\n".join(json.dumps({"time": round(r["ts"], 3), **meta, "event": json_doc(r)}) for r in recs)
            return url, {**js, "Authorization": f"Splunk {d.get('token', '')}"}, body.encode()
        if key == "sentinel":
            url = f"{url}/dataCollectionRules/{d.get('dcr_id')}/streams/{d.get('stream')}?api-version=2023-01-01"
            body = json.dumps([sentinel_row(r) for r in recs])
            return url, {**js, "Authorization": f"Bearer {self._entra_token()}"}, body.encode()
        if key == "elastic":
            token = d.get("token") or ""
            headers = {"Content-Type": "application/x-ndjson"}
            if ":" in token:
                headers["Authorization"] = "Basic " + base64.b64encode(token.encode()).decode()
            elif token:
                headers["Authorization"] = f"ApiKey {token}"
            action = json.dumps({"create": {"_index": d.get("index") or "logs-bmdlp-default"}})
            body = "".join(f"{action}\n{json.dumps(ecs_doc(r))}\n" for r in recs)
            return f"{url}/_bulk", headers, body.encode()
        if key == "graylog":
            return url, {**js, **self._header(d.get("auth_header", ""))}, json.dumps(gelf(recs[0])).encode()
        if key == "datadog":
            site = d.get("site") if d.get("site") in DATADOG_SITES else "datadoghq.com"
            body = json.dumps([datadog_entry(r, d.get("tags", "")) for r in recs])
            return f"https://http-intake.logs.{site}/api/v2/logs", {**js, "DD-API-KEY": d.get("token", "")}, body.encode()
        if key == "sumo":
            headers = {**js, "X-Sumo-Name": SOURCE_NAME, "X-Sumo-Host": HOSTNAME}
            if d.get("category"):
                headers["X-Sumo-Category"] = d["category"]
            return d.get("collector_url", ""), headers, "\n".join(as_json(r) for r in recs).encode()
        if key == "chronicle":
            headers = {**js, "X-goog-api-key": d.get("token", ""), "X-Webhook-Access-Key": d.get("webhook_secret", "")}
            return url, headers, as_json(recs[0]).encode()
        fmt = d.get("format", "json")  # qradar HTTP Receiver and generic webhooks
        headers = {"Content-Type": "application/json" if fmt == "json" else "text/plain; charset=utf-8"}
        headers.update(self._header(d.get("auth_header", "")))
        return d.get("url", ""), headers, render(fmt, recs[0]).encode("utf-8")

    def _entra_token(self) -> str:
        if self._token and time.time() < self._token_exp:
            return self._token
        r = self._client().post(
            f"https://login.microsoftonline.com/{self.d.get('tenant_id')}/oauth2/v2.0/token",
            data={"grant_type": "client_credentials", "client_id": self.d.get("client_id", ""),
                  "client_secret": self.d.get("client_secret", ""), "scope": "https://monitor.azure.com//.default"})
        if r.status_code >= 300:
            raise RuntimeError(f"Entra ID sign-in failed: HTTP {r.status_code}: {r.text[:200]}")
        data = r.json()
        self._token = data["access_token"]
        self._token_exp = time.time() + int(data.get("expires_in", 3600)) - 120
        return self._token

    def _send_http(self, recs: list[dict]) -> None:
        url, headers, body = self.request(recs)
        if not url.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        r = self._client().post(url, content=body, headers=headers)
        if r.status_code >= 300:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:200]}")
        if self.platform.key == "elastic":
            try:
                result = r.json()
            except ValueError:
                return
            if result.get("errors"):
                first = next((i for i in result.get("items", []) if (i.get("create") or {}).get("error")), {})
                raise RuntimeError(f"Bulk API rejected events: {json.dumps(first.get('create', {}).get('error'))[:200]}")

    def send(self, recs: list[dict]) -> None:
        if not recs:
            return
        if is_syslog(self.d):
            self._send_syslog(recs)
            return
        size = max(1, self.platform.batch_max)
        for i in range(0, len(recs), size):
            self._send_http(recs[i:i + size])


Transport = Connector  # the old name


# --------------------------------------------------------------- forwarder


def normalize(raw: dict) -> dict:
    d = dict(DEST_DEFAULTS)
    platform = PLATFORMS.get(str(raw.get("platform", "")), PLATFORMS["generic"])
    d.update(platform.defaults)
    d.update({k: v for k, v in raw.items() if k in DEST_DEFAULTS})
    d["platform"] = platform.key
    if d["transport"] not in platform.transports:
        d["transport"] = platform.defaults.get("transport", platform.transports[0])
    if d["format"] not in platform.formats:
        d["format"] = platform.defaults.get("format", platform.formats[0])
    if d["system_level"] not in LEVELS:
        d["system_level"] = "WARNING"
    d["decision_actions"] = [a for a in d.get("decision_actions") or [] if a in DECISION_ACTIONS]
    try:
        d["port"] = max(1, min(int(d["port"]), 65535))
    except (TypeError, ValueError):
        d["port"] = 514
    d["name"] = str(d["name"] or platform.label)[:80]
    return d


def validate(d: dict) -> None:
    """Raise ValueError when an enabled destination can't work as configured."""
    platform = PLATFORMS[d["platform"]]
    mode = "syslog" if is_syslog(d) else "http"
    if not d["enabled"]:
        return
    for f in platform.fields:
        if f.required and f.when in ("", mode) and not str(d.get(f.key) or "").strip():
            raise ValueError(f"{platform.label}: {f.label} is required")
    for key in ("url", "collector_url"):
        value = str(d.get(key) or "")
        if value and any(f.key == key for f in platform.fields) and not value.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")


def public(d: dict) -> dict:
    """The destination with its secrets blanked, plus which secrets are set."""
    out = dict(d)
    out["has_secret"] = {k: bool(d.get(k)) for k in SECRET_FIELDS}
    for k in SECRET_FIELDS:
        out[k] = ""
    return out


class _LogHandler(logging.Handler):
    def __init__(self, forwarder: "SiemForwarder"):
        super().__init__(logging.DEBUG)
        self.forwarder = forwarder

    def emit(self, record: logging.LogRecord) -> None:
        if record.name.startswith("dual_dlp.siem") or record.msg == "dlp_decision":
            return
        try:
            self.forwarder.log_record(record)
        except Exception:  # noqa: S110  # nosec B110 - a logging handler must not log its own failures (recursion)
            pass


_STOP = object()


class _Lane:
    """The queue, worker thread and counters of one destination."""

    def __init__(self, dest_id: str):
        self.id = dest_id
        self.queue: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)
        self.thread: threading.Thread | None = None
        self.sent = self.failed = self.dropped = 0
        self.last_error = ""
        self.last_sent_ts: float | None = None

    def status(self) -> dict:
        return {"sent": self.sent, "failed": self.failed, "dropped": self.dropped, "queued": self.queue.qsize(),
                "last_error": self.last_error, "last_sent_ts": self.last_sent_ts}


class SiemForwarder:
    def __init__(self, settings, transport_factory=Connector):
        self.settings = settings
        self.transport_factory = transport_factory
        self._lock = threading.Lock()
        self._lanes: dict[str, _Lane] = {}
        self._dests: list[dict] | None = None
        self._version = -1
        self.history: deque[dict] = deque(maxlen=50)
        self._handler: _LogHandler | None = None

    # ------------------------------------------------------------ config

    def destinations(self) -> list[dict]:
        version = getattr(self.settings, "version", None)
        if self._dests is not None and version is not None and version == self._version:
            return [dict(d) for d in self._dests]
        stored = self.settings.get("siem") or {}
        if "destinations" in stored:
            raw = stored.get("destinations") or []
        elif stored.get("host") or stored.get("url"):
            # settings from the single-destination version: carry them over as-is
            raw = [{**stored, "id": "legacy", "name": "SIEM", "platform": "generic"}]
        else:
            raw = []
        self._dests = [normalize(r) for r in raw if isinstance(r, dict) and r.get("id")]
        self._version = version if version is not None else -1
        return [dict(d) for d in self._dests]

    def destination(self, dest_id: str) -> dict | None:
        return next((d for d in self.destinations() if d["id"] == dest_id), None)

    def _store(self, dests: list[dict]) -> None:
        self.settings.update("siem", {"destinations": dests})
        self._dests = None
        live = {d["id"] for d in dests}
        with self._lock:
            for dest_id in [i for i in self._lanes if i not in live]:
                self._lanes.pop(dest_id).queue.put(_STOP)
        for d in dests:  # wake the workers so they reconnect with the new settings
            if d["id"] in self._lanes:
                self._put(d["id"], None)

    def save_destination(self, values: dict, dest_id: str | None = None) -> str:
        """Create (no id) or update a destination; blank secrets keep the stored value."""
        dests = self.destinations()
        current = next((d for d in dests if d["id"] == dest_id), None) if dest_id else None
        if dest_id and current is None:
            raise ValueError("unknown destination")
        if current is None and len(dests) >= MAX_DESTINATIONS:
            raise ValueError(f"at most {MAX_DESTINATIONS} destinations")
        platform = str(values.get("platform") or (current or {}).get("platform") or "generic")
        if platform not in PLATFORMS:
            raise ValueError("unknown SIEM platform")
        p = PLATFORMS[platform]
        if "transport" in values and values["transport"] not in p.transports:
            raise ValueError("unknown transport" if values["transport"] not in TRANSPORTS
                             else f"{p.label} doesn't support {values['transport']}")
        if "format" in values and values["format"] not in p.formats:
            raise ValueError("unknown format" if values["format"] not in FORMATS
                             else f"{p.label} doesn't support {values['format']}")
        if "system_level" in values and values["system_level"] not in LEVELS:
            raise ValueError("unknown log level")
        new = {k: v for k, v in values.items() if k in DEST_DEFAULTS and k != "id"}
        for secret in SECRET_FIELDS:
            if secret in new and new[secret] is None:
                new[secret] = ""  # explicitly cleared
            elif not new.get(secret):
                new[secret] = (current or {}).get(secret, "")
        if current is not None and platform != current["platform"]:
            current = {k: v for k, v in current.items() if k not in PLATFORMS[current["platform"]].defaults}
        d = normalize({**(current or {}), **new, "platform": platform,
                       "id": dest_id or secrets.token_hex(4)})
        validate(d)
        self._store([d if x["id"] == d["id"] else x for x in dests] if current is not None else dests + [d])
        return d["id"]

    def delete_destination(self, dest_id: str) -> None:
        dests = self.destinations()
        if not any(d["id"] == dest_id for d in dests):
            raise ValueError("unknown destination")
        self._store([d for d in dests if d["id"] != dest_id])

    # ------------------------------------------------------------ sources

    def install_log_handler(self, *loggers: str) -> None:
        """Forward application log records (filtered by each destination's level)."""
        if self._handler is None:
            self._handler = _LogHandler(self)
        for name in loggers or ("",):
            lg = logging.getLogger(name)
            if self._handler not in lg.handlers:
                lg.addHandler(self._handler)

    def decision(self, event: dict) -> None:
        action = event.get("action") or "allow"
        clean = action == "allow" and not event.get("findings")
        targets = [d for d in self.destinations() if d["enabled"] and action in d["decision_actions"]
                   and (d["include_clean"] or not clean)]
        if targets:
            rec = decision_record(event)
            for d in targets:
                self._put(d["id"], rec)

    def audit(self, action: str, user: str = "", src: str = "", outcome: str = "success", **detail) -> None:
        targets = [d for d in self.destinations() if d["enabled"] and d["audit"]]
        if targets:
            rec = audit_record(action, user, src, outcome, **detail)
            for d in targets:
                self._put(d["id"], rec)

    def log_record(self, record: logging.LogRecord) -> None:
        targets = [d for d in self.destinations() if d["enabled"] and d["system"]
                   and record.levelno >= logging.getLevelName(d["system_level"])]
        if targets:
            rec = system_record(record.levelname, record.getMessage(), record.name)
            for d in targets:
                self._put(d["id"], rec)

    # ------------------------------------------------------------ sending

    def _lane(self, dest_id: str) -> _Lane:
        with self._lock:
            lane = self._lanes.get(dest_id)
            if lane is None:
                lane = self._lanes[dest_id] = _Lane(dest_id)
            if lane.thread is None or not lane.thread.is_alive():
                lane.thread = threading.Thread(target=self._run, args=(lane,), name=f"bmdlp-siem-{dest_id}",
                                               daemon=True)
                lane.thread.start()
            return lane

    def _put(self, dest_id: str, rec: dict | None) -> None:
        lane = self._lane(dest_id)
        try:
            lane.queue.put_nowait(rec)
        except queue.Full:
            lane.dropped += 1

    @staticmethod
    def _drain(lane: _Lane) -> list:
        items = [lane.queue.get()]
        while len(items) < 500:  # take what's waiting, so HTTP platforms can batch
            try:
                items.append(lane.queue.get_nowait())
            except queue.Empty:
                break
        return items

    def _deliver(self, lane: _Lane, conn, d: dict, recs: list[dict]):
        if conn is None:
            conn = self.transport_factory(d)
        try:
            conn.send(recs)
        except Exception:
            conn.close()  # one reconnect and retry
            try:
                conn.send(recs)
            except Exception:
                conn.close()
                raise
        lane.sent += len(recs)
        lane.last_sent_ts = time.time()
        return conn

    def _run(self, lane: _Lane) -> None:
        conn, key = None, None
        while True:
            items = self._drain(lane)
            recs = [r for r in items if isinstance(r, dict)]
            stop = any(r is _STOP for r in items)
            try:
                d = None if stop else self.destination(lane.id)
                new_key = json.dumps(d, sort_keys=True)
                if new_key != key:  # settings changed: reconnect
                    if conn is not None:
                        conn.close()
                    conn, key = None, new_key
                if d is None:
                    stop = True
                elif recs and d["enabled"]:
                    conn = self._deliver(lane, conn, d, recs)
            except Exception as e:
                lane.failed += len(recs)
                lane.last_error = f"{type(e).__name__}: {e}"[:300]
                self.history.appendleft({"ts": time.time(), "dest": lane.id,
                                         "event_id": recs[0]["event_id"] if recs else "-",
                                         "ok": False, "detail": lane.last_error})
            finally:
                for _ in items:
                    lane.queue.task_done()
            if stop:
                if conn is not None:
                    conn.close()
                return

    def send_test(self, dest_id: str) -> tuple[bool, str]:
        """Synchronous test event with the saved settings, even if the destination is disabled."""
        d = self.destination(dest_id)
        if d is None:
            return False, "unknown destination"
        rec = audit_record("siem_test", "admin", "127.0.0.1", "success", msg="BMDLP test event")
        rec["event_id"] = "TEST"
        conn = self.transport_factory(d)
        try:
            conn.send([rec])
            how = f"{d['transport']}, {d['format']}" if is_syslog(d) else PLATFORMS[d["platform"]].intake
            ok, detail = True, f"sent to {d['name']} ({how})"
        except Exception as e:
            ok, detail = False, f"{d['name']}: {type(e).__name__}: {e}"[:300]
        finally:
            conn.close()
        self.history.appendleft({"ts": time.time(), "dest": dest_id, "event_id": "TEST", "ok": ok, "detail": detail})
        return ok, detail

    def preview(self, dest_id: str | None = None, dest: dict | None = None) -> str:
        """A sample of what the destination receives, for the dashboard."""
        d = dest or (self.destination(dest_id) if dest_id else None) or normalize({})
        sample = decision_record({
            "id": "a1b2c3", "ts": time.time(), "action": "block", "direction": "request", "mode": "dual_strict",
            "client": "10.0.0.15", "destination": "api.openai.com", "reasons": ["CREDENTIAL_DETECTED"],
            "findings": [{"types": ["AWS_ACCESS_KEY"], "category": "CREDENTIAL"}],
        })
        conn = Connector(d)
        if is_syslog(d):
            return conn.syslog_payload(sample).decode()
        if d["platform"] == "sentinel":
            body = json.dumps([sentinel_row(sample)])
            url = f"{(d.get('url') or '').rstrip('/')}/dataCollectionRules/{d.get('dcr_id')}/streams/{d.get('stream')}"
        else:
            url, _, raw = conn.request([sample])
            body = raw.decode()
        if d["platform"] == "elastic":
            return f"POST {url}\n{body}"
        try:
            body = json.dumps(json.loads(body), indent=2)
        except ValueError:
            pass
        return f"POST {url or '(URL)'}\n{body}"

    def status(self, dest_id: str | None = None) -> dict:
        with self._lock:
            lanes = [self._lanes[dest_id]] if dest_id in self._lanes else [] if dest_id else list(self._lanes.values())
        stats = [lane.status() for lane in lanes]
        out = {k: sum(s[k] for s in stats) for k in ("sent", "failed", "dropped", "queued")}
        errors = [s for s in stats if s["last_error"]]
        out["last_error"] = errors[0]["last_error"] if errors else ""
        out["last_sent_ts"] = max((s["last_sent_ts"] for s in stats if s["last_sent_ts"]), default=None)
        return out

    def flush(self, timeout: float = 5.0) -> bool:
        end = time.time() + timeout
        with self._lock:
            lanes = list(self._lanes.values())
        while any(lane.queue.unfinished_tasks for lane in lanes) and time.time() < end:
            time.sleep(0.02)
        return not any(lane.queue.unfinished_tasks for lane in lanes)
