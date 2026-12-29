"""Context ingestion: HR, IAM / IdP and EDR events for behavioural AI.

The proxy sees requests; it does not see that a user handed in their notice,
moved to another department, was granted a privileged role, or zipped 3,000
files on their laptop ten minutes before an upload. This module receives that
context from enterprise systems, validates it and makes it usable:

* Vendor mappers turn Workday (RaaS / report JSON), SAP SuccessFactors
  (OData EmpJob / EmpEmployment), Microsoft Entra ID (Graph users, audit and
  risk events), Okta (users, System Log), Microsoft Defender for Endpoint,
  CrowdStrike Falcon and SentinelOne events, or the generic schema, into one
  normalised event: {"type": hr|iam|edr, "kind", "user", "ts", "attrs",
  "device", "ip", "source", "source_id"}.
* Validation: known kind, parseable timestamp inside the accepted window,
  identity association (UPN / e-mail / username / employee id alias, or for
  EDR the device / IP last seen with a verified user), duplicate rejection.
* HR / IAM lifecycle events become transparent, expiring, audited risk
  adjustments (points per kind from config) - never a verdict.
* EDR preparation signals are kept per user for `edr_window_minutes` and
  correlated with a later external transfer as a sequence.

Only metadata is kept (no file contents); everything is in an encrypted file.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
import uuid
from datetime import datetime, timezone

HR_KINDS = {"hire", "offboarding", "terminated", "department_change", "role_change", "leave", "return",
            "manager_change", "profile"}
IAM_KINDS = {"privilege_grant", "privilege_revoke", "group_add", "group_remove", "account_disabled",
             "account_enabled", "risky_signin", "mfa_reset", "profile"}
EDR_KINDS = {"archive_created", "mass_file_copy", "mass_file_modification", "removable_media",
             "file_staging", "encryption_tool", "screen_capture_burst", "cloud_sync_client", "other"}
PREP_KINDS = {"archive_created", "mass_file_copy", "removable_media", "file_staging", "encryption_tool",
              "mass_file_modification", "screen_capture_burst"}
ARCHIVE_EXT = re.compile(r"\.(zip|7z|rar|tar|tgz|gz|bz2|xz|cab|iso)$", re.I)
PROFILE_FIELDS = ("department", "job_title", "manager", "employment_status", "location", "cost_center",
                  "employee_id", "email", "upn", "groups", "privileged")


def _ts(value) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e11 else v
    s = str(value).strip()
    m = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d+)?\)/", s)  # SAP OData
    if m:
        return int(m.group(1)) / 1000.0
    if re.fullmatch(r"\d{10,13}(\.\d+)?", s):
        return _ts(float(s))
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _pick(d: dict, *names, default=""):
    for n in names:
        cur = d
        for part in n.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, "", []):
            return cur
    return default


# ------------------------------------------------------------------ mappers

def _hr_kind(text: str, status: str = "") -> str:
    t = f"{text} {status}".lower()
    if any(w in t for w in ("terminat", "separat", "dismiss", "fired")) and "pending" not in t:
        return "terminated"
    if any(w in t for w in ("resign", "notice", "offboard", "leaver", "end of employment", "pending termination")):
        return "offboarding"
    if any(w in t for w in ("transfer", "department", "org change", "reorg")):
        return "department_change"
    if any(w in t for w in ("promot", "job change", "position change", "title", "role")):
        return "role_change"
    if any(w in t for w in ("leave of absence", "loa", "sabbatical")):
        return "leave"
    if "return" in t:
        return "return"
    if any(w in t for w in ("hire", "new joiner", "onboard")):
        return "hire"
    if "manager" in t:
        return "manager_change"
    return "profile"


def map_workday(row: dict) -> dict:
    return {
        "type": "hr", "source_id": str(_pick(row, "Event_ID", "WID", "Business_Process_ID")),
        "kind": _hr_kind(str(_pick(row, "Event_Type", "Business_Process_Type", "Business_Process")),
                         str(_pick(row, "Worker_Status", "Status"))),
        "user": _pick(row, "Email_Address", "Work_Email", "Primary_Work_Email", "User_Name", "Employee_ID"),
        "ts": _pick(row, "Effective_Date", "Event_Date", "Completed_On", "Termination_Date"),
        "attrs": {"department": _pick(row, "Supervisory_Organization", "Department", "Cost_Center_Name"),
                  "job_title": _pick(row, "Business_Title", "Job_Profile", "Job_Title"),
                  "manager": _pick(row, "Manager", "Manager_Email"),
                  "employment_status": _pick(row, "Worker_Status", "Status"),
                  "employee_id": _pick(row, "Employee_ID", "Worker_ID"),
                  "email": _pick(row, "Email_Address", "Work_Email", "Primary_Work_Email"),
                  "last_day": _pick(row, "Termination_Date", "Last_Day_of_Work")},
    }


def map_sap(row: dict) -> dict:
    row = row.get("d", row) if isinstance(row.get("d"), dict) else row
    return {
        "type": "hr", "source_id": str(_pick(row, "seqNumber", "eventId", "__metadata.uri")),
        "kind": _hr_kind(f"{_pick(row, 'eventNav.label', 'event', 'eventReasonNav.name', 'eventReason')}",
                         str(_pick(row, "emplStatusNav.picklistLabels.results.0.label", "emplStatus"))),
        "user": _pick(row, "email", "userNav.email", "username", "userId", "personIdExternal"),
        "ts": _pick(row, "startDate", "eventDate", "lastModifiedDateTime"),
        "attrs": {"department": _pick(row, "departmentNav.name", "department"),
                  "job_title": _pick(row, "jobTitle", "jobCodeNav.name"),
                  "manager": _pick(row, "managerId"), "employment_status": _pick(row, "emplStatus"),
                  "employee_id": _pick(row, "userId", "personIdExternal"), "email": _pick(row, "email")},
    }


def map_entra(row: dict) -> dict:
    # Graph user object, directoryAudit or riskDetection.
    if "activityDisplayName" in row:
        act = str(row["activityDisplayName"]).lower()
        target = next((t for t in row.get("targetResources") or [] if t.get("userPrincipalName")), {})
        kind = ("privilege_grant" if "add member to role" in act or "add eligible member" in act
                else "privilege_revoke" if "remove member from role" in act
                else "group_add" if "add member to group" in act
                else "group_remove" if "remove member from group" in act
                else "account_disabled" if "disable account" in act
                else "mfa_reset" if "security info" in act or "strongauthentication" in act
                else "profile")
        return {"type": "iam", "kind": kind, "user": target.get("userPrincipalName", ""),
                "ts": row.get("activityDateTime"), "source_id": str(row.get("id", "")),
                "attrs": {"detail": str(row.get("activityDisplayName"))[:120],
                          "role": str(_pick(target, "modifiedProperties.0.newValue"))[:120]}}
    if "riskEventType" in row or "riskLevel" in row and "userPrincipalName" in row:
        return {"type": "iam", "kind": "risky_signin", "user": row.get("userPrincipalName", ""),
                "ts": row.get("detectedDateTime") or row.get("activityDateTime"), "source_id": str(row.get("id", "")),
                "attrs": {"detail": f"{row.get('riskEventType', '')} {row.get('riskLevel', '')}".strip()[:120]}}
    leave = row.get("employeeLeaveDateTime")
    kind = "account_disabled" if row.get("accountEnabled") is False else "offboarding" if leave else "profile"
    return {"type": "iam", "kind": kind, "user": row.get("userPrincipalName") or row.get("mail", ""),
            "ts": row.get("lastModifiedDateTime") or row.get("ts") or time.time(), "source_id": str(row.get("id", "")),
            "attrs": {"department": row.get("department") or "", "job_title": row.get("jobTitle") or "",
                      "employee_id": row.get("employeeId") or "", "email": row.get("mail") or "",
                      "upn": row.get("userPrincipalName") or "", "last_day": leave or ""}}


def map_okta(row: dict) -> dict:
    if "eventType" in row:
        et = str(row["eventType"])
        target = next((t for t in row.get("target") or [] if t.get("type") == "User"), {})
        actor = row.get("actor") or {}
        kind = {"user.lifecycle.deactivate": "account_disabled", "user.lifecycle.suspend": "account_disabled",
                "user.lifecycle.activate": "account_enabled", "user.lifecycle.reactivate": "account_enabled",
                "user.account.privilege.grant": "privilege_grant", "user.account.privilege.revoke": "privilege_revoke",
                "group.user_membership.add": "group_add", "group.user_membership.remove": "group_remove",
                "user.mfa.factor.reset_all": "mfa_reset", "user.risk.change": "risky_signin",
                "security.threat.detected": "risky_signin"}.get(et, "profile")
        return {"type": "iam", "kind": kind, "user": target.get("alternateId") or actor.get("alternateId", ""),
                "ts": row.get("published"), "source_id": str(row.get("uuid", "")),
                "attrs": {"detail": et[:120]}}
    prof = row.get("profile") or {}
    status = str(row.get("status", "")).upper()
    return {"type": "iam", "kind": "account_disabled" if status in ("DEPROVISIONED", "SUSPENDED") else "profile",
            "user": prof.get("login") or prof.get("email", ""), "ts": row.get("lastUpdated"),
            "source_id": str(row.get("id", "")),
            "attrs": {"department": prof.get("department", ""), "job_title": prof.get("title", ""),
                      "employee_id": prof.get("employeeNumber", ""), "email": prof.get("email", ""),
                      "manager": prof.get("manager", "")}}


def _edr_kind(action: str, file_name: str, folder: str, count: int) -> str:
    a = f"{action}".lower()
    if any(w in a for w in ("usb", "removable", "mount")) or re.match(r"^[d-z]:\\", folder.lower() or "") \
            and "removable" in a:
        return "removable_media"
    if ARCHIVE_EXT.search(file_name or "") and ("creat" in a or "write" in a or "written" in a or not a):
        return "archive_created"
    if "encrypt" in a or re.search(r"(veracrypt|gpg|axcrypt)", f"{file_name} {a}", re.I):
        return "encryption_tool"
    if "screenshot" in a or "screen capture" in a:
        return "screen_capture_burst"
    if "staging" in a:
        return "file_staging"
    if count >= 100 and ("copy" in a or "creat" in a or "rename" in a):
        return "mass_file_copy"
    if count >= 100 and "modif" in a:
        return "mass_file_modification"
    return "other"


def map_defender(row: dict) -> dict:
    action = str(_pick(row, "ActionType", "actionType"))
    name = str(_pick(row, "FileName", "fileName"))
    folder = str(_pick(row, "FolderPath", "folderPath"))
    count = int(_pick(row, "FileCount", "count", default=0) or 0)
    kind = _edr_kind(action, name, folder, count)
    if action.lower() in ("usbdrivemounted", "removablestoragefilewrite", "pnpdeviceconnected"):
        kind = "removable_media"
    return {"type": "edr", "kind": kind, "ts": _pick(row, "Timestamp", "timestamp"),
            "user": _pick(row, "InitiatingProcessAccountUpn", "AccountUpn", "InitiatingProcessAccountName"),
            "device": _pick(row, "DeviceName", "deviceName"), "ip": _pick(row, "LocalIP", "IPAddress"),
            "source_id": str(_pick(row, "ReportId", "EventId", "id")),
            "attrs": {"action": action[:80], "file_ext": ARCHIVE_EXT.search(name).group(1) if ARCHIVE_EXT.search(name)
                      else name.rsplit(".", 1)[-1][:10] if "." in name else "", "count": count,
                      "process": str(_pick(row, "InitiatingProcessFileName"))[:80]}}


def map_crowdstrike(row: dict) -> dict:
    action = str(_pick(row, "event_simpleName", "EventType"))
    name = str(_pick(row, "TargetFileName", "FileName"))
    count = int(_pick(row, "FileCount", default=0) or 0)
    kind = _edr_kind(action, name, "", count)
    if "removablemedia" in action.lower() or "usb" in action.lower():
        kind = "removable_media"
    return {"type": "edr", "kind": kind, "ts": _pick(row, "timestamp", "ContextTimeStamp"),
            "user": _pick(row, "UserPrincipal", "UserName"), "device": _pick(row, "ComputerName"),
            "ip": _pick(row, "LocalAddressIP4", "aip"), "source_id": str(_pick(row, "id", "event_id")),
            "attrs": {"action": action[:80], "count": count,
                      "file_ext": name.rsplit(".", 1)[-1][:10] if "." in name else ""}}


def map_sentinelone(row: dict) -> dict:
    action = str(_pick(row, "eventType", "event.type"))
    name = str(_pick(row, "tgtFilePath", "tgt.file.path"))
    count = int(_pick(row, "fileCount", default=0) or 0)
    return {"type": "edr", "kind": _edr_kind(action, name, "", count),
            "ts": _pick(row, "eventTime", "event.time", "createdAt"),
            "user": _pick(row, "user", "src.process.user"), "device": _pick(row, "endpointName", "endpoint.name"),
            "ip": _pick(row, "srcIp", "src.ip.address"), "source_id": str(_pick(row, "id")),
            "attrs": {"action": action[:80], "count": count,
                      "file_ext": name.rsplit(".", 1)[-1][:10] if "." in name else ""}}


def map_generic(row: dict) -> dict:
    return {k: row.get(k) for k in ("type", "kind", "user", "ts", "attrs", "device", "ip", "source_id")}


MAPPERS = {"workday": map_workday, "sap": map_sap, "successfactors": map_sap, "entra": map_entra,
           "azuread": map_entra, "okta": map_okta, "defender": map_defender, "mde": map_defender,
           "crowdstrike": map_crowdstrike, "sentinelone": map_sentinelone, "generic": map_generic}


# ------------------------------------------------------------------ store

class ContextHub:
    def __init__(self, cfg, file=None, audit=None, clock=time.time):
        self.cfg = cfg
        self.file = file
        self.audit = audit or (lambda *a, **k: None)
        self.clock = clock
        self._lock = threading.RLock()
        data = (file.load() if file else None) or {}
        self.users: dict[str, dict] = data.get("users", {})
        self.aliases: dict[str, str] = data.get("aliases", {})
        self.adjustments: list[dict] = data.get("adjustments", [])
        self.edr: dict[str, list[dict]] = data.get("edr", {})
        self.feeds: dict[str, dict] = data.get("feeds", {})
        self.seen_ids: dict[str, float] = data.get("seen_ids", {})
        self.ip_users: dict[str, list] = data.get("ip_users", {})
        self.nonces: dict[str, float] = {}
        self._last_save = 0.0

    # ------------------------------------------------------------ persistence

    def save(self, force: bool = False) -> None:
        if not self.file:
            return
        now = self.clock()
        if not force and now - self._last_save < 30:
            return
        self._last_save = now
        with self._lock:
            data = {"users": self.users, "aliases": self.aliases, "adjustments": self.adjustments,
                    "edr": self.edr, "feeds": self.feeds, "seen_ids": self.seen_ids, "ip_users": self.ip_users}
        self.file.save(data)

    # ------------------------------------------------------------ auth

    def authenticate(self, headers: dict, body: bytes) -> bool:
        """Bearer token, or HMAC signature over timestamp + "." + body with replay protection."""
        cfg = self.cfg
        auth = str(headers.get("authorization") or "")
        if auth.lower().startswith("bearer ") and cfg.api_tokens:
            token = auth[7:].strip().encode()
            if any(hmac.compare_digest(token, str(t).encode()) for t in cfg.api_tokens if t):
                return True
        # X-AIDLP-* are the names from before the BMDLP rename; existing senders keep working.
        sig = str(headers.get("x-bmdlp-signature") or headers.get("x-aidlp-signature") or "")
        stamp = str(headers.get("x-bmdlp-timestamp") or headers.get("x-aidlp-timestamp") or "")
        if cfg.hmac_secret and sig.startswith("sha256=") and stamp:
            try:
                when = float(stamp)
            except ValueError:
                return False
            now = self.clock()
            if abs(now - when) > cfg.max_skew_seconds:
                return False
            expected = hmac.new(cfg.hmac_secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig[7:], expected):
                return False
            with self._lock:
                for k in [k for k, t in self.nonces.items() if now - t > 2 * cfg.max_skew_seconds]:
                    self.nonces.pop(k)
                if sig in self.nonces:
                    return False  # replay
                self.nonces[sig] = now
            return True
        return False

    # ------------------------------------------------------------ identity

    @staticmethod
    def _norm(principal) -> str:
        return str(principal or "").strip().lower()[:200]

    def canonical(self, principal: str) -> str:
        p = self._norm(principal)
        if not p:
            return ""
        with self._lock:
            return self.aliases.get(p, p)

    def resolve(self, user_key: str, identity: dict | None = None) -> str:
        """The context key of a request's user (proxy user_key "u:<principal>")."""
        cands = []
        if user_key.startswith("u:"):
            cands.append(user_key[2:])
        i = identity or {}
        cands += [i.get(k) for k in ("upn", "email", "username", "whoami", "user_id", "employee_id")]
        with self._lock:
            for c in cands:
                c = self._norm(c)
                if c and (c in self.aliases or c in self.users):
                    return self.aliases.get(c, c)
        return self._norm(cands[0]) if cands and cands[0] else ""

    def note_ip(self, ip: str, user_key: str, ts: float | None = None) -> None:
        """A verified proxy user seen at `ip` (to attribute EDR events that only name a device IP)."""
        if not ip or not user_key.startswith("u:"):
            return
        with self._lock:
            self.ip_users[ip] = [user_key[2:], ts or self.clock()]
            if len(self.ip_users) > 100000:
                for k in sorted(self.ip_users, key=lambda k: self.ip_users[k][1])[:20000]:
                    self.ip_users.pop(k)

    # ------------------------------------------------------------ ingestion

    def ingest(self, source: str, vendor: str, rows, actor: str = "api") -> dict:
        vendor = (vendor or "generic").lower()
        mapper = MAPPERS.get(vendor)
        if mapper is None:
            raise ValueError(f"unknown vendor {vendor!r}; one of {', '.join(sorted(MAPPERS))}")
        if isinstance(rows, dict):
            rows = rows.get("value") or rows.get("events") or rows.get("Report_Entry") or \
                (rows.get("d") or {}).get("results") or [rows]
        if not isinstance(rows, list):
            raise ValueError("expected a JSON object or array")
        if len(rows) > self.cfg.max_batch:
            raise ValueError(f"batch too large (max {self.cfg.max_batch})")
        accepted, rejected, ids = 0, [], []
        for row in rows:
            if not isinstance(row, dict):
                rejected.append({"reason": "not an object"})
                continue
            try:
                ev = mapper(row)
            except Exception as e:  # a malformed vendor record must not stop the batch
                rejected.append({"reason": f"mapping failed: {type(e).__name__}"})
                continue
            ev["source"] = source[:60]
            ev["vendor"] = vendor
            problem = self._validate(ev)
            if problem:
                rejected.append({"reason": problem, "source_id": str(ev.get("source_id") or "")[:60]})
                continue
            ids.append(self._apply(ev))
            accepted += 1
        with self._lock:
            feed = self.feeds.setdefault(source[:60], {"vendor": vendor, "accepted": 0, "rejected": 0})
            feed.update(vendor=vendor, last=self.clock(), accepted=feed["accepted"] + accepted,
                        rejected=feed["rejected"] + len(rejected),
                        last_error=rejected[-1]["reason"] if rejected else feed.get("last_error", ""))
        self.audit("context_ingest", user=actor, outcome="success" if accepted else "failure",
                   source=source[:60], vendor=vendor, accepted=accepted, rejected=len(rejected))
        self.save(force=True)
        return {"accepted": accepted, "rejected": rejected[:50], "ids": ids[:200]}

    def _validate(self, ev: dict) -> str:
        t = ev.get("type")
        kind = str(ev.get("kind") or "")
        allowed = {"hr": HR_KINDS, "iam": IAM_KINDS, "edr": EDR_KINDS}.get(t)
        if not allowed:
            return "unknown type"
        if kind not in allowed:
            return f"unknown {t} kind {kind!r}"
        ts = _ts(ev.get("ts"))
        if ts is None:
            return "missing or unparseable timestamp"
        now = self.clock()
        if ts > now + self.cfg.max_skew_seconds:
            return "timestamp in the future"
        if t == "edr" and ts < now - self.cfg.edr_retention_days * 86400:
            return "too old"
        if t != "edr" and ts < now - self.cfg.max_age_days * 86400 and kind != "profile":
            return "too old"
        ev["ts"] = ts
        user = self._norm(ev.get("user"))
        if "\\" in user:
            user = user.split("\\", 1)[1]
        if not user and t == "edr":
            ip = str(ev.get("ip") or "")
            with self._lock:
                hit = self.ip_users.get(ip)
            if hit and abs(hit[1] - ts) < 12 * 3600:
                user = hit[0]
                ev["attrs"] = {**(ev.get("attrs") or {}), "attributed_by": "ip"}
        if not user:
            return "no identity to associate"
        ev["user"] = user
        sid = f"{ev.get('vendor')}|{ev.get('source_id') or ''}|{kind}|{user}|{int(ts)}"
        digest = hashlib.sha256(sid.encode()).hexdigest()[:20]
        with self._lock:
            if digest in self.seen_ids:
                return "duplicate"
            self.seen_ids[digest] = now
            if len(self.seen_ids) > 200000:
                for k in sorted(self.seen_ids, key=self.seen_ids.get)[:50000]:
                    self.seen_ids.pop(k)
        return ""

    def _apply(self, ev: dict) -> str:
        eid = "ctx-" + uuid.uuid4().hex[:10]
        attrs = {k: v for k, v in (ev.get("attrs") or {}).items() if v not in (None, "", [])}
        with self._lock:
            key = self.aliases.get(ev["user"], ev["user"])
            if ev["type"] == "edr":
                ring = self.edr.setdefault(key, [])
                kept = ("action", "count", "file_ext", "process", "attributed_by")
                ring.append({"id": eid, "ts": ev["ts"], "kind": ev["kind"], "device": str(ev.get("device") or "")[:120],
                             "source": ev["source"], "vendor": ev["vendor"],
                             "attrs": {k: v for k, v in attrs.items() if k in kept}})
                cutoff = self.clock() - self.cfg.edr_retention_days * 86400
                self.edr[key] = [e for e in ring if e["ts"] >= cutoff][-500:]
                return eid
            user = self.users.setdefault(key, {"history": []})
            changes = {}
            for f in PROFILE_FIELDS:
                if f in attrs and user.get(f) != attrs[f]:
                    changes[f] = [user.get(f), attrs[f]]
                    user[f] = attrs[f]
            for f in ("email", "upn", "employee_id"):
                alias = self._norm(attrs.get(f))
                if alias and alias != key:
                    self.aliases[alias] = key
            kind = ev["kind"]
            if kind == "profile" and "department" in changes and changes["department"][0]:
                kind = "department_change"
            elif kind == "profile" and "job_title" in changes and changes["job_title"][0]:
                kind = "role_change"
            user["updated"] = ev["ts"]
            user["history"] = (user.get("history", []) + [{"id": eid, "ts": ev["ts"], "type": ev["type"], "kind": kind,
                                                           "source": ev["source"], "detail": str(attrs.get("detail", ""))[:120],
                                                           "changes": {k: v[1] for k, v in changes.items()}}])[-50:]
            if kind in ("offboarding", "terminated"):
                user["employment_status"] = kind
        self._adjust(key, kind, ev, eid)
        return eid

    def _adjust(self, key: str, kind: str, ev: dict, eid: str) -> None:
        rule = self.cfg.lifecycle_adjustments.get(kind)
        if not rule or not rule.get("points"):
            return
        adj = {"id": "adj-" + uuid.uuid4().hex[:8], "user": key, "kind": kind, "points": int(rule["points"]),
               "created": ev["ts"], "expires": ev["ts"] + float(rule.get("days", 30)) * 86400,
               "source": ev["source"], "context_id": eid, "status": "active",
               "explanation": f"{kind.replace('_', ' ')} recorded by {ev['source']} ({ev['vendor']}): "
                              f"+{int(rule['points'])} contextual risk for {rule.get('days', 30):g} days "
                              "(policy-controlled adjustment, not a finding)"}
        with self._lock:
            self.adjustments.append(adj)
            self.adjustments = [a for a in self.adjustments if a["expires"] > self.clock() - 30 * 86400][-20000:]
        self.audit("context_risk_adjustment", user="system", outcome=kind, suser=key, points=adj["points"],
                   adjustment=adj["id"], source=ev["source"])

    def revoke_adjustment(self, adj_id: str, actor: str, reason: str) -> bool:
        with self._lock:
            for a in self.adjustments:
                if a["id"] == adj_id and a["status"] == "active":
                    a.update(status="revoked", revoked_by=actor, revoked_reason=reason[:300], revoked=self.clock())
                    break
            else:
                return False
        self.audit("context_adjustment_revoked", user=actor, outcome="success", adjustment=adj_id,
                   reason=reason[:300])
        self.save(force=True)
        return True

    # ------------------------------------------------------------ queries

    def profile(self, key: str) -> dict:
        with self._lock:
            u = self.users.get(key) or {}
            return {k: u.get(k) for k in PROFILE_FIELDS if u.get(k) not in (None, "", [])}

    def risk_context(self, key: str) -> dict:
        now = self.clock()
        with self._lock:
            active = [dict(a) for a in self.adjustments
                      if a["user"] == key and a["status"] == "active" and a["created"] <= now < a["expires"]]
        points = min(self.cfg.max_context_points, sum(a["points"] for a in active))
        return {"points": points, "adjustments": active, "profile": self.profile(key)}

    def edr_sequence(self, key: str, external_transfer: bool) -> dict:
        """Endpoint preparation signals that precede this external transfer."""
        if not external_transfer:
            return {"points": 0, "signals": []}
        now = self.clock()
        window = self.cfg.edr_window_minutes * 60
        with self._lock:
            sig = [dict(e) for e in self.edr.get(key, []) if e["kind"] in PREP_KINDS and 0 <= now - e["ts"] <= window]
        if not sig:
            return {"points": 0, "signals": []}
        kinds = sorted({s["kind"] for s in sig})
        points = min(100, self.cfg.edr_sequence_points + 10 * (len(kinds) - 1))
        return {"points": points, "signals": sig[-10:], "kinds": kinds,
                "explanation": f"endpoint {', '.join(k.replace('_', ' ') for k in kinds)} within "
                               f"{self.cfg.edr_window_minutes} min before this external transfer"}

    def timeline(self, key: str, since: float, until: float) -> list[dict]:
        with self._lock:
            out = [{**e, "type": "edr"} for e in self.edr.get(key, []) if since <= e["ts"] <= until]
            out += [{**h, "type": h.get("type", "hr")} for h in (self.users.get(key) or {}).get("history", [])
                    if since - 30 * 86400 <= h["ts"] <= until]
        return sorted(out, key=lambda e: e["ts"])

    def status(self) -> dict:
        now = self.clock()
        with self._lock:
            return {
                "feeds": {k: dict(v) for k, v in self.feeds.items()},
                "users": len(self.users),
                "active_adjustments": [dict(a) for a in self.adjustments
                                       if a["status"] == "active" and a["created"] <= now < a["expires"]][-200:],
                "edr_users": len(self.edr),
                "edr_recent": sorted((dict(e, user=k) for k, ring in self.edr.items() for e in ring[-5:]),
                                     key=lambda e: -e["ts"])[:50],
            }
