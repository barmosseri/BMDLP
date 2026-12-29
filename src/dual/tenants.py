"""Tenant-aware CASB: which account / tenant of a cloud service a request goes to.

Website-level blocking cannot tell the organisation's GitHub organisation,
SharePoint tenant or Slack workspace from a personal one on the same domain.
`detect` reads the tenant from the decrypted request (host, path, query and
selected headers); `TenantPolicy` classifies it as

  corporate  a tenant listed in casb.corporate_tenants for that provider
  personal   a consumer service / account (OneDrive personal, Gmail account,
             GitHub gist, ...) or a user-owned namespace
  external   another organisation's tenant (the provider has corporate
             tenants configured and this is not one of them)
  unknown    the tenant could not be determined, or the provider has no
             corporate tenants configured

and maps (kind, activity) to an action (escalation only). It also builds the
vendor tenant-restriction headers (Microsoft, Google, Slack, Dropbox) that
make the service itself refuse sign-in to non-corporate tenants.
"""

from __future__ import annotations

import fnmatch
import re
from urllib.parse import parse_qs

# Hosts whose path does not start with an owner / namespace.
_GITHUB_RESERVED = {
    "", "login", "logout", "session", "sessions", "settings", "notifications", "explore", "marketplace",
    "features", "pricing", "about", "orgs", "organizations", "new", "search", "topics", "trending",
    "collections", "sponsors", "codespaces", "copilot", "pulls", "issues", "dashboard", "account", "apps",
    "users", "site", "security", "enterprise", "team", "readme", "join", "signup", "_private", "assets",
}
_GITLAB_RESERVED = {"", "users", "-", "explore", "dashboard", "help", "api", "oauth", "admin", "search",
                    "assets", "projects", "groups"}
_PERSONAL_EMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
                   "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "gmx.com", "yandex.com",
                   "mail.com", "msn.com"}
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def _first(path: str) -> list[str]:
    return [p for p in path.split("?")[0].split("/") if p]


def _email_domain(value: str) -> str:
    m = _EMAIL.search(value or "")
    return m.group(1).lower() if m else ""


_SHAREPOINT = re.compile(r"([a-z0-9-]+?)(-my|-admin|-files)?\.sharepoint\.com")
_SUBDOMAIN_TENANTS = (
    # (regex, provider, reserved subdomains, personal, evidence)
    (re.compile(r"([a-z0-9-]+)\.slack\.com"), "slack",
     {"app", "www", "files", "api", "slack-files", "edgeapi", "wss-primary", "a"}, False, "workspace subdomain"),
    (re.compile(r"([a-z0-9-]+)\.atlassian\.net"), "atlassian", {"api", "id", "www"}, False, "site subdomain"),
    (re.compile(r"([a-z0-9-]+)\.(?:app\.|ent\.)?box\.com"), "box",
     {"app", "www", "api", "upload", "account", "dl", "public"}, False, "enterprise subdomain"),
    (re.compile(r"([a-z0-9-]+)\.zoom\.us"), "zoom",
     {"www", "api", "us02web", "us04web", "us05web", "us06web", "zoom"}, False, "vanity subdomain"),
    (re.compile(r"([a-z0-9-]+)\.(?:notion\.site)"), "notion", set(), True, "public notion site"),
    (re.compile(r"([a-z0-9.-]+)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"), "aws_s3", set(), False, "bucket host"),
)
_S3_PATH_HOST = re.compile(r"s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com")
_AZURE_BLOB = re.compile(r"([a-z0-9]+)\.blob\.core\.windows\.net")
_GCS_HOST = re.compile(r"([a-z0-9._-]+)\.storage\.googleapis\.com")
_ONEDRIVE_HOSTS = {"onedrive.live.com", "d.docs.live.net", "skyapi.onedrive.live.com", "api.onedrive.com", "1drv.ms"}


def _out(provider, tenant, personal=False, evidence=""):
    return {"provider": provider, "tenant": (tenant or "").lower()[:200], "personal": personal,
            "evidence": evidence}


def detect(host: str, path: str = "/", headers=None, query: str = "", tenant_headers: dict | None = None) -> dict | None:
    """{"provider", "tenant", "personal": bool, "evidence"} or None when the
    host is not a known multi-tenant service. `headers`: mapping-like with
    case-insensitive .get (mitmproxy Headers) or a dict."""
    host = (host or "").lower().rstrip(".")
    parts = _first(path or "/")
    for suffix, header in (tenant_headers or {}).items():
        if headers is not None and (host == suffix.lstrip(".") or host.endswith("." + suffix.lstrip("."))):
            value = _header(headers, header)
            if value:
                return _out(suffix.lstrip("."), value, evidence=f"header {header}")
    if host.endswith(".google.com") or host == "google.com":
        return _google(parts, query)
    return _code_hosting(host, parts) or _microsoft(host) or _subdomain_tenant(host) or _object_storage(host, parts)


def _code_hosting(host: str, parts: list[str]) -> dict | None:
    if host in ("github.com", "www.github.com"):
        if parts and parts[0].lower() not in _GITHUB_RESERVED:
            return _out("github", parts[0], evidence="path owner")
        if len(parts) >= 2 and parts[0].lower() == "orgs":
            return _out("github", parts[1], evidence="org path")
        return None
    if host in ("api.github.com", "uploads.github.com"):
        if len(parts) >= 2 and parts[0] in ("repos", "orgs", "users"):
            return _out("github", parts[1], evidence=f"api /{parts[0]}")
        return None
    if host == "gist.github.com" or host == "gist.githubusercontent.com":
        return _out("github", parts[0] if parts else "", personal=True, evidence="gist (user-owned)")
    if host == "raw.githubusercontent.com" and parts:
        return _out("github", parts[0], evidence="raw path owner")
    if host == "gitlab.com" and parts and parts[0].lower() not in _GITLAB_RESERVED:
        return _out("gitlab", parts[0], evidence="path namespace")
    if host == "bitbucket.org" and parts:
        return _out("bitbucket", parts[0], evidence="path workspace")
    if host == "huggingface.co" and len(parts) >= 2 and parts[0] not in ("api", "docs", "login"):
        return _out("huggingface", parts[1] if parts[0] in ("datasets", "spaces") else parts[0],
                    evidence="path namespace")
    return None


def _microsoft(host: str) -> dict | None:
    if host in _ONEDRIVE_HOSTS or host.endswith(".livefilestore.com") or host.endswith(".files.1drv.com"):
        return _out("microsoft", "consumer", personal=True, evidence="OneDrive personal")
    m = _SHAREPOINT.fullmatch(host)
    return _out("microsoft", m.group(1), evidence="SharePoint tenant") if m else None


def _google(parts: list[str], query: str) -> dict | None:
    if len(parts) >= 2 and parts[0] == "a":  # /a/<domain>/ Workspace URLs
        dom = parts[1].lower()
        return _out("google", dom, personal=dom in _PERSONAL_EMAIL, evidence="/a/<domain> path")
    q = parse_qs(query or "", keep_blank_values=False)
    for key in ("authuser", "login_hint", "Email"):
        dom = _email_domain((q.get(key) or [""])[0])
        if dom:
            return _out("google", dom, personal=dom in _PERSONAL_EMAIL, evidence=f"{key} account")
    return None


def _subdomain_tenant(host: str) -> dict | None:
    for rx, provider, reserved, personal, evidence in _SUBDOMAIN_TENANTS:
        m = rx.fullmatch(host)
        if m and m.group(1) not in reserved:
            return _out(provider, m.group(1), personal=personal, evidence=evidence)
    return None


def _object_storage(host: str, parts: list[str]) -> dict | None:
    if _S3_PATH_HOST.fullmatch(host) and parts:
        return _out("aws_s3", parts[0], evidence="bucket path")
    m = _AZURE_BLOB.fullmatch(host)
    if m:
        return _out("azure_storage", m.group(1), evidence="storage account")
    if host == "storage.googleapis.com" and parts:
        return _out("gcs", parts[0], evidence="bucket path")
    m = _GCS_HOST.fullmatch(host)
    return _out("gcs", m.group(1), evidence="bucket host") if m else None


def _header(headers, name: str) -> str:
    try:
        return str(headers.get(name) or "")[:200]
    except Exception:
        return ""


class TenantPolicy:
    def __init__(self, cfg):
        self.cfg = cfg

    def classify(self, info: dict | None) -> str:
        if not info:
            return "unknown"
        corporate = [str(t).lower() for t in self.cfg.corporate_tenants.get(info["provider"], [])]
        tenant = info.get("tenant") or ""
        if tenant and any(fnmatch.fnmatchcase(tenant, pat) for pat in corporate):
            return "corporate"
        if info.get("personal"):
            return "personal"
        if not corporate or not tenant:
            return "unknown"
        return "external"

    def decide(self, info: dict | None, activity: str) -> dict:
        """{"kind", "action": allow|alert|warn|block, "reason"}"""
        kind = self.classify(info)
        rules = self.cfg.policy.get(kind) or {}
        action = rules.get(activity) or rules.get("*") or "allow"
        reason = ""
        if action != "allow" and info:
            reason = (f"CASB_TENANT:{kind}:{info['provider']}:{(info.get('tenant') or '?')[:60]}"
                      f":{activity}:{action}")
        return {"kind": kind, "action": action, "reason": reason}

    def restriction_headers(self, host: str) -> dict[str, str]:
        """Tenant-restriction headers to add to a decrypted request to `host`."""
        r = self.cfg.restrictions
        if not r.enabled:
            return {}
        host = (host or "").lower()

        def under(*suffixes):
            return any(host == s or host.endswith("." + s) for s in suffixes)

        out: dict[str, str] = {}
        if r.microsoft_tenants and host in ("login.microsoftonline.com", "login.microsoft.com", "login.windows.net"):
            out["Restrict-Access-To-Tenants"] = ",".join(r.microsoft_tenants)
            if r.microsoft_context:
                out["Restrict-Access-Context"] = r.microsoft_context
        if r.google_domains and under("google.com", "googleusercontent.com"):
            out["X-GoogApps-Allowed-Domains"] = ",".join(r.google_domains)
        if r.slack_workspaces and under("slack.com"):
            out["X-Slack-Allowed-Workspaces"] = ",".join(r.slack_workspaces)
            if r.slack_requester:
                out["X-Slack-Allowed-Workspaces-Requester"] = r.slack_requester
        if r.dropbox_team_ids and under("dropbox.com", "dropboxapi.com"):
            out["X-Dropbox-allowed-Team-Ids"] = ",".join(r.dropbox_team_ids)
        for rule in r.extra:
            suffix = str(rule.get("host_suffix", "")).lower().lstrip(".")
            if suffix and rule.get("header") and under(suffix):
                out[str(rule["header"])] = str(rule.get("value", ""))
        return out
