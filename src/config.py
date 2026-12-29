import os
import logging
import yaml
from typing import Dict, Literal, Optional, List, get_args
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)

logger = logging.getLogger("dlp_proxy")


# Reject unknown keys inside every section. A mistyped nested key used to be
# dropped in silence, so the intended override simply never applied.
_STRICT = ConfigDict(extra="forbid")


class VaultConfig(BaseModel):
    model_config = _STRICT

    url: str = "http://localhost:8200"
    # Bounds the HTTP call itself. The circuit breaker counts *failures*, so a
    # Vault that is slow but not yet erroring could stall a fetch without ever
    # incrementing the failure count that would open the breaker.
    timeout: float = Field(10.0, gt=0)
    token: Optional[str] = None
    path: str = "bmdlp/terms"


class SecretsProviderConfig(BaseModel):
    model_config = _STRICT

    # A bare string compared with == "vault" meant that "Vault", "VAULT" or a
    # typo silently selected the file provider instead of failing.
    type: Literal["file", "vault"] = "file"
    vault: Optional[VaultConfig] = None

    @model_validator(mode="after")
    def _vault_payload_matches_type(self):
        """Keep the discriminator and its payload consistent.

        `type: vault` with no vault section used to construct happily and
        only fail later, at the first term fetch.
        """
        if self.type == "vault" and self.vault is None:
            raise ValueError(
                "secrets_provider.type is 'vault' but no secrets_provider.vault "
                "section was supplied"
            )
        return self


class DLPConfig(BaseModel):
    model_config = _STRICT

    static_terms_file: str = "terms.txt"
    ml_enabled: bool = True
    # Compared directly against a presidio confidence score, which is in
    # [0, 1]. Anything above 1.0 made every comparison false and silently
    # disabled ML redaction while the proxy kept reporting normal stats.
    ml_threshold: float = Field(0.5, ge=0.0, le=1.0)
    # Upper bound on a single ML analysis, in seconds. Exceeding it raises,
    # which the proxy turns into a fail-closed 500 rather than a hang.
    ml_timeout: float = 30.0
    # How often the background poller re-reads the term source, in seconds.
    # Applies to the file provider as well as Vault, so `bmdlp add-term`
    # reaches a running proxy without a restart.
    reload_interval: float = 60.0
    # When only the ML stage times out, forward with static-keyword redaction
    # instead of failing the request closed. OFF by default: partial redaction
    # is a real reduction in coverage, and for a DLP proxy that has to be a
    # deliberate choice rather than a default.
    degrade_to_static_on_ml_timeout: bool = False
    # ML analysis capacity. Previously literals in dlp_engine.py, so the only
    # way to add workers or deepen the queue was to edit the source.
    ml_workers: int = Field(4, ge=1, le=64)
    ml_queue_maxsize: int = Field(1000, ge=1)
    nlp_model: str = "en_core_web_sm"
    entities: Optional[List[str]] = None
    secrets_provider: SecretsProviderConfig = Field(
        default_factory=SecretsProviderConfig
    )
    replacement_token: str = "[REDACTED]"


class TlsDecryptConfig(BaseModel):
    """Which TLS connections are decrypted (and so inspected). Bypassed
    connections are relayed as opaque bytes: nothing in them is inspected."""

    model_config = _STRICT

    # all: decrypt everything except bypass_hosts. selective: decrypt only
    # hosts whose app category is in decrypt_categories ("unknown" = hosts
    # that are not in the app catalogue), and never bypass_hosts.
    mode: Literal["all", "selective"] = "all"
    # Exact names, "*.domain" (domain and subdomains) or shell globs, matched
    # against the TLS SNI, e.g. banking, health, certificate-pinned apps.
    bypass_hosts: List[str] = Field(default_factory=list)
    decrypt_categories: List[str] = Field(default_factory=lambda: [
        "genai", "cloud_storage", "email", "file_sharing", "code_hosting", "collaboration", "unknown",
    ])


class ProxyConfig(BaseModel):
    model_config = _STRICT

    port: int = Field(8080, ge=1, le=65535)

    # Loopback by default. The proxy authorises nobody unless auth_token is
    # set, so binding every interface would hand an open relay to any host
    # that can reach this machine. Widening this is an explicit decision.
    host: str = "127.0.0.1"

    metrics_port: int = Field(9090, ge=1, le=65535)

    # The Prometheus endpoint carries no authentication of its own, so it
    # stays off the network unless deliberately opened. Kept separate from
    # `host`: exposing the proxy should not silently expose its metrics.
    metrics_host: str = "127.0.0.1"

    # Shared secret that callers must present in Proxy-Authorization, as
    # either `Bearer <token>` or `Basic base64(user:<token>)`. With no token
    # the proxy serves loopback only; on any other interface it refuses to
    # relay rather than act as an open proxy.
    auth_token: Optional[str] = None

    # Client networks (CIDR, e.g. 192.168.1.0/24) that may use the proxy
    # without the token -- needed for automatic (PAC/WPAD) setup, because a
    # PAC file cannot carry a password. Other clients still need the token,
    # or are refused when none is set. 0.0.0.0/0 and ::/0 are rejected.
    trusted_networks: List[str] = Field(default_factory=list)

    # Built-in PAC/WPAD server for automatic client setup: serves
    # /proxy.pac, /wpad.dat, /ca.cer and /setup.ps1 on the proxy's address.
    # 0 disables it. Use 80 if clients discover it through DNS (wpad.<domain>).
    pac_port: int = Field(8082, ge=0, le=65535)
    # Name/IP the PAC file tells clients to use (default: the address the
    # client reached the PAC server on). Set it when clients use a DNS name.
    public_host: Optional[str] = None
    # Extra hosts that bypass the proxy (shExpMatch patterns, e.g. "*.corp.local").
    pac_bypass: List[str] = Field(default_factory=list)
    # When the proxy is down: false = no Internet (fail closed), true = go direct.
    pac_fallback_direct: bool = False

    # Proxy worker processes. Inspection is CPU-bound and Python runs it on
    # one core per process, so several workers use several cores. 1 = one
    # process (the proxy, dashboard and state together). 0 = automatic:
    # half the CPU cores, at most 8. With more than one, worker 1 listens on
    # `port` and the others on worker_base_port, worker_base_port+1, ...;
    # the PAC file gives each client a fixed worker. A coordinator process
    # keeps the shared state (events, cases, profiles, identities) and the
    # dashboard. Each worker needs ~0.5 GB of RAM (spaCy for Presidio).
    workers: int = Field(1, ge=0, le=64)
    worker_base_port: int = Field(8090, ge=1, le=65535)

    def worker_count(self) -> int:
        if self.workers:
            return self.workers
        return max(1, min(8, (os.cpu_count() or 2) // 2))

    def worker_ports(self) -> List[int]:
        n = self.worker_count()
        return [self.port] + [self.worker_base_port + i for i in range(n - 1)]

    @field_validator("trusted_networks")
    @classmethod
    def _check_networks(cls, value: List[str]) -> List[str]:
        import ipaddress

        out = []
        for item in value:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
            if net.prefixlen == 0:
                raise ValueError(f"trusted_networks: {item} would trust every address")
            out.append(str(net))
        return out

    # Skip verification of the certificate presented by the upstream server.
    # Turning this on means the proxy accepts ANY certificate, so the prompts
    # it forwards can be read and altered in transit by whoever answers.
    # Defaults to off since 2.0.0; before that it was effectively on.
    upstream_insecure: bool = False

    # Hosts the proxy may forward to: exact names or `*.example.com`
    # wildcards. Null allows any host that does not resolve to an internal
    # address. Listed hosts are trusted as named, internal or not.
    allowed_upstreams: Optional[List[str]] = None

    # Forward to loopback, private, link-local (cloud metadata), multicast
    # and reserved addresses. Off by default: a token holder could otherwise
    # use the proxy to reach the metrics port, Vault, 169.254.169.254 or the
    # Docker host.
    allow_internal_upstreams: bool = False

    # Check Authorization / X-API-Key / Api-Key for terms and refuse the
    # request on a hit (they are never rewritten: that would break upstream
    # auth). Turn off only if your terms list includes your own API keys.
    scan_credential_headers: bool = True

    # Deprecated in 2.0.0, kept only so an existing config.yaml is reported
    # rather than silently ignored. The name always promised TLS interception;
    # its one real effect was disabling upstream verification.
    ssl_bump: Optional[bool] = None

    # inspect: client WebSocket messages go through the DLP pipeline and an
    # offending message is dropped (the connection stays up). block: refuse
    # every WebSocket. allow: relay WebSocket messages uninspected.
    websocket_mode: Literal["inspect", "block", "allow"] = "inspect"
    # On a dropped WebSocket message, send the client a JSON notice frame.
    # Off by default: some web apps treat unknown frames as a protocol error.
    websocket_block_notice: bool = False
    # Binary WebSocket messages up to this size are inspected when they are
    # valid UTF-8; others count as unsupported content (policy decides).
    websocket_max_binary: int = Field(65536, ge=0)
    tls_decrypt: TlsDecryptConfig = Field(default_factory=TlsDecryptConfig)


class GemmaConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Off until an endpoint is configured (here or from the dashboard).
    enabled: bool = False
    # ollama | lmstudio | vllm | llamacpp | openai | anthropic | gemini | openrouter |
    # azure_openai | groq | mistral | deepseek | xai | custom (see src/dual/providers.py)
    provider: str = "ollama"
    # Blank = the provider's default URL. Ollama: http://127.0.0.1:11434/v1
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "gemma4"
    # Prefer setting this from the dashboard (stored encrypted) or via
    # BMDLP_DUAL__GEMMA__API_KEY; never commit it to config.yaml.
    api_key: Optional[str] = None
    timeout: float = 30.0
    max_concurrency: int = 4
    max_chars_per_call: int = 12000
    json_mode: bool = True
    # A non-local endpoint receives the very data being inspected. Refused
    # unless this is explicitly turned on.
    allow_external_ai_runtime: bool = False
    # Send images (screenshots, photos of documents) to the model as well, so it
    # can read and classify text in them. Only for OpenAI-compatible endpoints.
    vision: bool = True
    vision_max_px: int = Field(1600, ge=64, le=8192)  # longer side; larger images are downscaled
    vision_max_images: int = Field(4, ge=0, le=32)


_ACTIONS = ("allow", "alert", "warn", "mask", "review", "block")
_UNSCANNABLE_ACTIONS = ("allow", "alert", "review", "block")


class UnscannablePolicyConfig(BaseModel):
    """Action for files that cannot be inspected, by reason. An empty
    `unsupported` follows policy.on_unsupported_content."""
    model_config = ConfigDict(extra="forbid")

    encrypted: str = "block"
    oversized: str = "block"
    corrupted: str = "block"
    unsupported: str = ""

    @field_validator("encrypted", "oversized", "corrupted", "unsupported")
    @classmethod
    def _action(cls, v):
        v = (v or "").lower()
        if v and v not in _UNSCANNABLE_ACTIONS:
            raise ValueError("must be allow, alert, review or block")
        return v


class PolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    min_severity: str = "MEDIUM"
    category_actions: Dict[str, str] = Field(default_factory=dict)
    # Per-pattern override of the category action, e.g. {CREDIT_CARD: block}.
    pattern_actions: Dict[str, str] = Field(default_factory=dict)
    on_dlp_only: str = "review"
    on_gemma_only: str = "review"
    on_gemma_unlocated: str = "review"
    # None = follow dual.failure_mode (fail_closed -> block, fail_open ->
    # alert). An explicit value here overrides failure_mode.
    on_engine_failure: Optional[str] = None
    on_unsupported_content: str = "block"
    # Files that cannot be inspected: encrypted, oversized, corrupted, unsupported.
    unscannable: UnscannablePolicyConfig = Field(default_factory=UnscannablePolicyConfig)
    # A file whose name or declared type does not match its content.
    on_file_type_mismatch: str = "alert"
    min_gemma_confidence: float = 0.5

    @field_validator(
        "on_dlp_only", "on_gemma_only", "on_gemma_unlocated",
        "on_engine_failure", "on_unsupported_content", "on_file_type_mismatch",
    )
    @classmethod
    def _action(cls, v):
        if v is None:
            return v
        v = v.lower()
        if v not in _ACTIONS:
            raise ValueError("must be allow, alert, warn, mask, review or block")
        return v

    @field_validator("category_actions", "pattern_actions")
    @classmethod
    def _category_actions(cls, v: Dict[str, str]) -> Dict[str, str]:
        out = {}
        for k, action in v.items():
            action = action.lower()
            if action not in _ACTIONS:
                raise ValueError(f"{k}: must be allow, alert, warn, mask, review or block")
            out[k.upper()] = action
        return out


class IntelligenceConfig(BaseModel):
    """AI enforcement, behaviour analytics, learning and user notifications.
    All of it can be changed from the dashboard (AI & Learning page)."""

    model_config = ConfigDict(extra="forbid")

    # Free text given to the AI as trusted context: what the organisation does,
    # what is sensitive here, what is normal (e.g. "we are a hospital; patient
    # data must never go to public AI services").
    org_context: str = ""
    # Tell the AI the configured rules, categories and their actions.
    share_rules_with_ai: bool = True
    # Let the AI's whole-request assessment make a decision stricter (never laxer).
    ai_enforcement: bool = True
    ai_min_risk: int = Field(default=70, ge=0, le=100)
    ai_max_action: Literal["alert", "warn", "review", "block"] = "block"
    # Per-client behaviour analytics (burst, new destination, repeated blocks, off-hours, volume).
    behavior_enabled: bool = True
    behavior_alert_score: int = Field(default=60, ge=1, le=100)
    behavior_block_score: int = Field(default=0, ge=0, le=100)  # 0 = never block on behaviour alone
    behavior_burst: int = Field(default=5, ge=1)  # sensitive requests in 10 minutes
    # notify: forward and show a warning; confirm: hold until the user confirms with a justification.
    warn_style: Literal["notify", "confirm"] = "confirm"
    confirm_valid_minutes: int = Field(default=10, ge=1, le=1440)
    # Keep a short redacted excerpt (detected values replaced by [TYPE]) of non-allowed
    # requests, for analysts and as labelled examples for the AI.
    keep_excerpts: bool = True
    ai_examples: int = Field(default=8, ge=0, le=30)


class SyncConfig(BaseModel):
    """How the rules engine and the AI keep each other up to date
    (src/dual/correlation.py `reconcile`, src/dual/learning.py `SyncLearner`)."""

    model_config = ConfigDict(extra="forbid")

    # DLP -> AI: after both engines ran independently, ask the AI a second,
    # targeted question about the spans only the rules flagged, with the rule
    # hits (type, category, offsets) as hints.
    reconcile: bool = True
    reconcile_max_segments: int = Field(8, ge=1, le=64)
    # AI -> DLP: values the AI keeps finding and the rules miss become
    # deterministic (hash-only) detections.
    auto_learn: bool = True
    min_occurrences: int = Field(3, ge=1)
    min_confidence: float = Field(0.8, ge=0.0, le=1.0)
    requires_analyst_confirmation: bool = True
    # Analyst-confirmed false positives given to the AI as negative examples.
    negative_examples: int = Field(5, ge=0, le=30)


class DetectionConfig(BaseModel):
    """Extra detection methods of the rules engine: intellectual property,
    exact data matching (EDM) and document fingerprinting."""

    model_config = ConfigDict(extra="forbid")

    ip_markers: bool = True  # CONFIDENTIAL / PROPRIETARY / TRADE SECRET markings, patent markers
    source_code: bool = True  # source code heuristics
    source_code_min_lines: int = Field(8, ge=2)  # code lines that are always at least the alert tier
    source_code_min_score: int = Field(4, ge=1)  # report from this score (4 monitor, 7 alert, 10 review)
    code_names: List[str] = Field(default_factory=list)  # internal project code names
    # Identifiers that mark source code as the organisation's own (raise its data sensitivity).
    internal_domains: List[str] = Field(default_factory=list)  # e.g. acme.com, acme-corp.net
    internal_namespaces: List[str] = Field(default_factory=list)  # e.g. com.acme, Acme.Payments, @acme/
    internal_repositories: List[str] = Field(default_factory=list)  # e.g. acme/payments-api, git.acme.com
    edm_min_fields: int = Field(2, ge=1)  # fields of one record that must match together
    edm_window: int = Field(300, ge=10)  # characters within which those fields must appear
    fingerprint_k: int = Field(5, ge=2, le=20)  # words per shingle
    fingerprint_window: int = Field(4, ge=1, le=50)  # winnowing window
    fingerprint_threshold: float = Field(0.3, gt=0.0, le=1.0)
    fingerprint_min_matches: int = Field(3, ge=1)


class LabelsConfig(BaseModel):
    """Sensitivity labels (src/dual/labels.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    names: List[str] = Field(
        default_factory=lambda: ["Public", "Internal", "Confidential", "Highly Confidential"]
    )  # lowest to highest
    default_label: str = "Internal"  # auto label when no rule matches
    auto_label: bool = True
    rules: Optional[List[dict]] = None  # None = built-in rules (labels.DEFAULT_RULES)
    policy: Optional[Dict[str, Dict[str, str]]] = None  # None = labels.DEFAULT_POLICY
    label_ids: Dict[str, str] = Field(default_factory=dict)  # label name -> Purview label GUID
    site_id: str = "00000000-0000-0000-0000-000000000000"  # Entra tenant id written with labels


class CustomRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    pattern: str
    category: str = "CUSTOM"
    severity: str = "HIGH"
    confidence: float = 0.9
    group: int = 0
    ignore_case: bool = False
    # Optional built-in check on the matched value: luhn | iban | israeli_id | us_ssn
    validator: Optional[Literal["luhn", "iban", "israeli_id", "us_ssn"]] = None


class SmtpNextHopConfig(BaseModel):
    """Where the built-in mail relay sends mail it lets through."""

    model_config = ConfigDict(extra="forbid")

    # smarthost: hand everything to one server (Exchange, Microsoft 365, Gmail relay...).
    # direct: look up each recipient domain's MX records and deliver there.
    mode: Literal["smarthost", "direct"] = "smarthost"
    host: str = ""
    port: int = Field(25, ge=1, le=65535)
    starttls: bool = True
    # Accept the smarthost's certificate without verifying it (lab use only).
    tls_insecure: bool = False
    username: Optional[str] = None
    password: Optional[str] = None
    timeout: float = Field(30.0, gt=0)
    # Name announced in EHLO when delivering; empty uses the machine name.
    helo_name: str = ""


class SmtpConfig(BaseModel):
    """Built-in SMTP relay: inspects outgoing mail before it leaves."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = Field(2525, ge=1, le=65535)
    # Offer STARTTLS to mail clients with this certificate and key (PEM).
    tls_cert: Optional[str] = None
    tls_key: Optional[str] = None
    # Require clients to log in with this account (only over TLS or loopback).
    auth_username: Optional[str] = None
    auth_password: Optional[str] = None
    # Client addresses or networks allowed to relay without logging in.
    allowed_networks: List[str] = Field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    # Your own mail domains. Mail only to these is internal.
    internal_domains: List[str] = Field(default_factory=list)
    # Accept only senders (MAIL FROM and the From header) in internal_domains, so
    # an outside mailbox cannot receive the password for encrypted mail. Applies
    # only when internal_domains is set.
    internal_senders_only: bool = True
    inspect_internal: bool = True
    # What happens to sensitive mail going outside: encrypt it, block it, mask the
    # text where possible (else encrypt), or only alert.
    on_sensitive: Literal["encrypt", "block", "mask", "alert"] = "encrypt"
    # The same for mail only to internal domains (a lighter default).
    internal_on_sensitive: Literal["encrypt", "block", "mask", "alert"] = "alert"
    # A policy BLOCK (credentials, secrets, uninspectable content) is rejected even
    # when on_sensitive is encrypt.
    respect_block: bool = True
    # Tell the sender by email when a message is blocked or held.
    notify_sender: bool = True
    # Address the relay's own notices come from.
    notice_from: str = "dlp-noreply@localhost"
    max_message_size: int = Field(25 * 1024 * 1024, ge=1024)
    max_recipients: int = Field(100, ge=1)
    # Delivery queue (persistent, encrypted) and retries.
    queue_max: int = Field(1000, ge=1)
    retry_minutes: List[float] = Field(default_factory=lambda: [1, 5, 15, 60, 240])
    max_queue_hours: float = Field(48.0, gt=0)
    next_hop: SmtpNextHopConfig = Field(default_factory=SmtpNextHopConfig)


class AtRestConfig(BaseModel):
    """Scanner for data at rest on folders and network shares reachable from this server."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    # Local folders and UNC shares, e.g. D:\\Finance or \\\\fileserver\\share.
    targets: List[str] = Field(default_factory=list)
    include: List[str] = Field(default_factory=lambda: ["*"])
    exclude: List[str] = Field(default_factory=lambda: ["~$*", "*.tmp", "Thumbs.db", "desktop.ini"])
    max_file_size: int = Field(50 * 1024 * 1024, ge=1)
    # Minutes between scheduled scans; 0 = only when started from the dashboard.
    interval_minutes: float = Field(1440, ge=0)
    threads: int = Field(4, ge=1, le=64)
    follow_symlinks: bool = False
    # Record an event for clean files too (counters are always kept).
    record_clean: bool = False
    # Remediation: report (default) or move sensitive files to quarantine_dir.
    action: Literal["report", "quarantine"] = "report"
    quarantine_dir: str = ""
    # Write a classification label into files in place (needs the labels module).
    apply_labels: bool = False


class GenAIConfig(BaseModel):
    """Prompts sent to generative AI services."""

    model_config = ConfigDict(extra="forbid")

    # Block a prompt to a GenAI app when it contains policy-relevant findings
    # (reason GENAI_SENSITIVE_PROMPT), instead of masking or alerting.
    block_sensitive_prompts: bool = True
    # Sanctioned AI tools (app names from the catalogue, e.g. "Copilot").
    # Empty = every GenAI app is sanctioned unless listed in blocked_apps.
    allowed_apps: List[str] = Field(default_factory=list)
    blocked_apps: List[str] = Field(default_factory=list)
    # What happens to requests to an unsanctioned GenAI app (GENAI_UNSANCTIONED_APP).
    unsanctioned_action: Literal["allow", "alert", "warn", "review", "block"] = "block"


class AppRule(BaseModel):
    """An app catalogue entry: host pattern -> app name and category."""

    model_config = ConfigDict(extra="forbid")

    pattern: str  # exact host or *.domain
    app: str
    category: Literal["genai", "cloud_storage", "email", "code_hosting", "collaboration",
                      "file_sharing", "other"] = "other"


class LocalIdentityUser(BaseModel):
    """A directory entry kept in config.yaml, for labs and small sites without
    AD/LDAP. password_hash is a PBKDF2 hash made by
    `python -m src.dual.identity hash-password` (never a plain password)."""

    model_config = ConfigDict(extra="forbid")

    username: str
    password_hash: str = ""
    user_id: str = ""
    email: str = ""
    display_name: str = ""
    domain: str = ""
    department: str = ""
    title: str = ""
    groups: List[str] = Field(default_factory=list)


class LdapIdentityConfig(BaseModel):
    """Active Directory / LDAP: verifies passwords with a bind as the user and
    reads the user's directory attributes."""

    model_config = ConfigDict(extra="forbid")

    url: str = ""  # ldaps://dc01.corp.example:636 (ldap:// only with start_tls)
    start_tls: bool = True
    ca_file: str = ""  # PEM bundle for the directory's certificate; empty = system store
    domain: str = ""  # NetBIOS name, e.g. CORP (used for the CORP\user form)
    upn_suffix: str = ""  # e.g. corp.example: binds as user@corp.example
    # Service account used to look up attributes (read-only). Empty = read them
    # with the user's own bind.
    bind_dn: str = ""
    bind_password: str = ""
    base_dn: str = ""
    user_filter: str = "(&(objectClass=user)(sAMAccountName={username}))"
    timeout: float = 5.0
    attributes: Dict[str, str] = Field(default_factory=lambda: {
        "username": "sAMAccountName", "user_id": "objectGUID", "email": "mail",
        "display_name": "displayName", "department": "department", "title": "title",
        "groups": "memberOf", "upn": "userPrincipalName",
    })


class OidcIdentityConfig(BaseModel):
    """Single sign-on (Microsoft Entra ID, Okta, ADFS, Keycloak...) with the
    OpenID Connect authorization code flow on the client portal."""

    model_config = ConfigDict(extra="forbid")

    issuer: str = ""  # e.g. https://login.microsoftonline.com/<tenant-id>/v2.0
    client_id: str = ""
    client_secret: str = ""
    # Entra ID: only accept tokens whose tid claim is this tenant (empty = no check).
    tenant_id: str = ""
    # NetBIOS name shown in the DOMAIN\user form for SSO users (e.g. CORP).
    # Empty = the user's sign-in name (UPN) is used as is.
    domain: str = ""
    scopes: List[str] = Field(default_factory=lambda: ["openid", "profile", "email"])
    # Claim names (Entra ID defaults).
    claims: Dict[str, str] = Field(default_factory=lambda: {
        "username": "preferred_username", "user_id": "oid", "email": "email",
        "display_name": "name", "groups": "groups", "department": "department",
        "title": "jobTitle", "domain": "tid",
    })
    # Microsoft Graph lookup of department, job title and groups after sign-in
    # (app permission User.Read.All + GroupMember.Read.All). Uses client_id/secret.
    graph_enrichment: bool = False


class IdentityConfig(BaseModel):
    """User Identity & Context Resolver: who is behind each request.

    Only identities verified by the proxy itself are trusted: proxy
    authentication checked against the directory, or a sign-in on the
    client portal (LDAP password or SSO) that binds the computer's IP to the
    user for session_ttl_minutes. Client-supplied identity headers are never
    trusted. The tray agent's whoami is kept only as an unverified hint."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Verify Proxy-Authorization (Basic) credentials against: off, local or ldap.
    proxy_auth: Literal["off", "local", "ldap"] = "off"
    # Sign-in methods offered on the client portal (port pac_port, /signin).
    portal_login: List[Literal["local", "ldap", "oidc"]] = Field(default_factory=list)
    # Refuse traffic without a verified identity (407 for proxy auth, otherwise
    # a page that links to the portal sign-in).
    require_identity: bool = False
    session_ttl_minutes: int = Field(default=480, ge=5, le=7 * 24 * 60)
    # Successful directory checks are cached (hash of the credential) this long.
    credential_cache_seconds: int = Field(default=600, ge=0, le=86400)
    max_failures: int = Field(default=5, ge=1)
    lockout_seconds: int = Field(default=300, ge=10)
    # Identity headers clients might send to impersonate someone. They are
    # ignored, counted as IDENTITY_HEADER_IGNORED and (by default) removed.
    client_identity_headers: List[str] = Field(default_factory=lambda: [
        "X-Forwarded-User", "X-Remote-User", "Remote-User", "X-User", "X-Username", "X-Auth-User",
        "X-Authenticated-User", "X-WHOAMI", "X-User-Email", "X-MS-CLIENT-PRINCIPAL-NAME",
        "X-MS-CLIENT-PRINCIPAL-ID", "X-Goog-Authenticated-User-Email",
    ])
    strip_client_identity_headers: bool = True
    # Identity fields copied into every event (data minimisation).
    event_fields: List[str] = Field(default_factory=lambda: [
        "whoami", "username", "user_id", "email", "domain", "department", "title", "groups",
        "source_ip", "hostname", "device_id", "session_id", "auth_method", "verified",
    ])
    max_groups: int = Field(default=25, ge=0, le=500)
    local_users: List[LocalIdentityUser] = Field(default_factory=list)
    ldap: LdapIdentityConfig = Field(default_factory=LdapIdentityConfig)
    oidc: OidcIdentityConfig = Field(default_factory=OidcIdentityConfig)
    # The proxy listener and the portal are plain HTTP, so Basic proxy auth
    # and the portal password form would send directory passwords in clear
    # text. On a non-loopback bind they are turned off unless this is set
    # (e.g. the network path is already encrypted). Prefer portal_login: [oidc].
    allow_cleartext_credentials: bool = False


class UebaConfig(BaseModel):
    """Individual user behaviour analytics: a baseline and a 0-100 risk score
    per verified user (src/dual/ueba.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Unidentified traffic gets a profile per source IP, marked unverified.
    profile_unverified: bool = True
    # A baseline is "learning" (anomalies shown, not scored) until it has this much history.
    min_baseline_days: int = Field(default=7, ge=1, le=90)
    min_baseline_events: int = Field(default=100, ge=1)
    baseline_days: int = Field(default=30, ge=7, le=180)
    # Robust z-score (median/MAD) above which a daily metric is anomalous.
    anomaly_threshold: float = Field(default=3.5, ge=1.0, le=20.0)
    # Risk score: decayed contributions of the last risk_window_days.
    risk_window_days: int = Field(default=7, ge=1, le=90)
    risk_half_life_hours: float = Field(default=48.0, ge=1.0)
    weights: Dict[str, float] = Field(default_factory=lambda: {
        "anomalies": 1.0, "sensitive_access": 1.0, "external_transfer": 1.0,
        "genai": 1.0, "unusual_activity": 1.0, "dlp_violations": 1.0,
    })
    # Enforcement (only ever stricter): a request whose anomaly score reaches
    # alert_score is ALERTed; block_score > 0 blocks it. Sensitive transfers by a
    # user whose risk reaches review_risk (> 0) go to REVIEW.
    alert_score: int = Field(default=70, ge=1, le=100)
    block_score: int = Field(default=0, ge=0, le=100)
    review_risk: int = Field(default=0, ge=0, le=100)
    # Drift safeguards: blocked or highly anomalous activity is not learned as
    # normal; behaviour change is reported when the last 7 days differ from the
    # baseline by more than drift_threshold (Jensen-Shannon distance, 0-1).
    learn_from_blocked: bool = False
    drift_threshold: float = Field(default=0.35, ge=0.05, le=1.0)
    # Multivariate check: a per-user isolation forest trained on the user's own
    # daily activity vectors (needs 10+ active days); flags days scoring above
    # iforest_threshold (0.5 = ordinary, 1 = completely isolated).
    isolation_forest: bool = True
    iforest_threshold: float = Field(default=0.6, ge=0.5, le=1.0)
    # Sequence analysis: sensitive access / mass download / archive, then an
    # external upload or GenAI submission, by the same user within this window.
    sequence_window_hours: float = Field(default=24.0, ge=1.0, le=168.0)
    # Peer groups (secondary to the personal baseline): compare today with the
    # usual totals of verified users in the same department.
    peer_groups: bool = True
    peer_min_size: int = Field(default=5, ge=2, le=1000)
    peer_factor: float = Field(default=5.0, ge=1.5, le=100.0)
    # Privacy: data kept per user, and who may look at it.
    retention_days: int = Field(default=90, ge=7, le=3650)
    max_profiles: int = Field(default=50000, ge=10)
    require_justification: bool = True  # analysts state why they open a profile (audited)
    pseudonymize_lists: bool = False  # lists show a pseudonym until a profile is opened
    ai_review: bool = True  # on-demand AI summary of a profile (counts only, no content)


_ACTIVITY_NAMES = ("view", "download", "upload", "edit", "share", "send_message", "prompt", "login", "other")
_ACTIVITY_ACTIONS = ("inspect", "allow", "alert", "block")


# ---------------------------------------------------------------- behavioral AI

def _default_lifecycle() -> Dict[str, Dict[str, float]]:
    # Transparent, policy-controlled risk adjustments for authorised HR / IAM
    # lifecycle events: points added to the user's contextual risk, for days.
    return {
        "offboarding": {"points": 20, "days": 45},
        "terminated": {"points": 30, "days": 30},
        "department_change": {"points": 8, "days": 30},
        "role_change": {"points": 8, "days": 30},
        "privilege_grant": {"points": 8, "days": 14},
        "account_disabled": {"points": 30, "days": 7},
        "risky_signin": {"points": 10, "days": 3},
    }


class ContextIngestConfig(BaseModel):
    """HR (Workday, SAP SuccessFactors), IAM / IdP (Entra ID, Okta) and EDR
    (Defender, CrowdStrike, SentinelOne) context pushed to
    POST /api/context/{source} on the dashboard (src/dual/context.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Bearer tokens accepted by the ingestion API (prefer env / Vault); a
    # request may instead be signed: X-BMDLP-Timestamp + X-BMDLP-Signature:
    # sha256=HMAC(hmac_secret, timestamp + "." + body).
    api_tokens: List[str] = Field(default_factory=list)
    hmac_secret: str = ""
    # Validation: events older than max_age_days or more than max_skew_seconds
    # in the future are rejected; so are replays of a signed request.
    max_age_days: int = Field(default=30, ge=1, le=365)
    max_skew_seconds: int = Field(default=300, ge=10, le=3600)
    max_batch: int = Field(default=1000, ge=1, le=10000)
    lifecycle_adjustments: Dict[str, Dict[str, float]] = Field(default_factory=_default_lifecycle)
    max_context_points: int = Field(default=40, ge=0, le=100)
    # EDR -> proxy correlation: endpoint preparation (archive, mass copy,
    # staging, removable media) followed by an external transfer within this window.
    edr_window_minutes: int = Field(default=180, ge=5, le=10080)
    edr_sequence_points: int = Field(default=30, ge=0, le=100)
    edr_retention_days: int = Field(default=14, ge=1, le=365)


class PeerAnalyticsConfig(BaseModel):
    """Second UEBA layer: peer groups by department, job family and access
    profile; rarity of what a user does among their peers (src/dual/peers.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    window_days: int = Field(default=45, ge=7, le=180)
    min_group_size: int = Field(default=5, ge=2, le=1000)
    # A feature (destination, app activity, tenant kind, data-class flow) used
    # by fewer than this share of the peer group is "rare for the peers".
    rarity_threshold: float = Field(default=0.1, ge=0.0, le=0.5)
    rare_points: int = Field(default=20, ge=0, le=100)
    # Users whose group memberships overlap at least this much (Jaccard) form
    # an access-profile cluster when department / job family groups are too small.
    access_jaccard: float = Field(default=0.5, ge=0.1, le=1.0)


class TenantRestrictionConfig(BaseModel):
    """Vendor tenant-restriction headers the proxy adds to decrypted requests."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    microsoft_tenants: List[str] = Field(default_factory=list)  # Restrict-Access-To-Tenants
    microsoft_context: str = ""  # Restrict-Access-Context (directory id)
    google_domains: List[str] = Field(default_factory=list)  # X-GoogApps-Allowed-Domains
    slack_workspaces: List[str] = Field(default_factory=list)  # X-Slack-Allowed-Workspaces
    slack_requester: str = ""  # X-Slack-Allowed-Workspaces-Requester
    dropbox_team_ids: List[str] = Field(default_factory=list)  # X-Dropbox-allowed-Team-Ids
    # Extra [{"host_suffix": ".example.com", "header": "X-Foo", "value": "bar"}]
    extra: List[Dict[str, str]] = Field(default_factory=list)


class CasbConfig(BaseModel):
    """Tenant-aware cloud control (src/dual/tenants.py): corporate vs personal
    vs other-organisation accounts, with a policy per activity."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # provider -> corporate tenant ids (glob ok), e.g. github: [acme-corp],
    # microsoft: [acme], google: [acme.com], slack: [acme], atlassian: [acme]
    corporate_tenants: Dict[str, List[str]] = Field(default_factory=dict)
    # tenant kind -> activity -> allow | alert | warn | block (escalation only;
    # corporate tenants keep the normal DLP policy).
    policy: Dict[str, Dict[str, str]] = Field(default_factory=lambda: {
        "personal": {"upload": "block", "share": "block", "edit": "warn", "prompt": "warn", "login": "alert"},
        "external": {"upload": "warn", "share": "warn", "edit": "alert"},
    })
    # host suffix -> request header carrying a tenant / workspace id, if present.
    tenant_headers: Dict[str, str] = Field(default_factory=dict)
    restrictions: TenantRestrictionConfig = Field(default_factory=TenantRestrictionConfig)

    @field_validator("policy")
    @classmethod
    def _policy(cls, v: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
        out: Dict[str, Dict[str, str]] = {}
        for kind, rules in v.items():
            if kind not in ("personal", "external", "unknown", "corporate"):
                raise ValueError(f"casb.policy: unknown tenant kind {kind!r}")
            clean = {}
            for activity, action in (rules or {}).items():
                activity, action = str(activity).lower(), str(action).lower()
                if activity not in _ACTIVITY_NAMES and activity != "*":
                    raise ValueError(f"casb.policy.{kind}: unknown activity {activity!r}")
                if action not in ("allow", "alert", "warn", "block"):
                    raise ValueError(f"casb.policy.{kind}.{activity}: must be allow, alert, warn or block")
                clean[activity] = action
            out[kind] = clean
        return out


class RiskAdaptiveConfig(BaseModel):
    """Combined, explainable risk -> response ladder (src/dual/risk_adaptive.py).
    Weights and thresholds are the *initial* model version; the governed model
    registry (dashboard) may replace them after approval."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Gradual rollout: monitor (record, silent alerts only), coach (notify /
    # ask for justification, block only high-confidence) or enforce.
    phase: Literal["monitor", "coach", "enforce"] = "monitor"
    weights: Dict[str, float] = Field(default_factory=lambda: {
        "user": 0.15, "sensitivity": 0.25, "destination": 0.15, "activity": 0.10,
        "deviation": 0.20, "context": 0.15,
    })
    silent_alert: int = Field(default=35, ge=1, le=100)
    coach: int = Field(default=50, ge=1, le=100)
    justify: int = Field(default=65, ge=1, le=100)
    block: int = Field(default=85, ge=1, le=100)
    # Blocking needs this many independent elevated risk indicators (>= 50),
    # so a statistical deviation alone never blocks.
    min_indicators_to_block: int = Field(default=2, ge=1, le=6)
    # Escalate only when a behavioural / contextual component (user, deviation,
    # context, destination tenant) is elevated: content alone is the DLP policy's job.
    min_behavioral_component: int = Field(default=40, ge=0, le=100)
    coach_allows_high_confidence_block: bool = True
    coaching_followup_days: int = Field(default=7, ge=1, le=90)


class JustificationConfig(BaseModel):
    """NLP quality analysis of user justifications (src/dual/justification.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    min_chars: int = Field(default=12, ge=1, le=200)
    extra_generic_phrases: List[str] = Field(default_factory=list)
    # Bounded risk signal: insufficient adds up to max_risk_delta points for
    # signal_days; a verifiable, consistent one removes up to max_credit.
    max_risk_delta: int = Field(default=15, ge=0, le=50)
    max_credit: int = Field(default=10, ge=0, le=50)
    signal_days: int = Field(default=7, ge=1, le=90)
    # What an insufficient justification on a held warning does: "review"
    # (not confirmed; an exception request goes to the SOC) or "record".
    insufficient_action: Literal["review", "record"] = "review"


class CopilotConfig(BaseModel):
    """AI Security Copilot: correlated incident timelines and narratives."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    window_hours: float = Field(default=24.0, ge=1.0, le=720.0)
    max_events: int = Field(default=300, ge=10, le=5000)
    # Optional LLM rewrite of the deterministic narrative (pseudonymised
    # metadata only; every cited reference is validated).
    llm_narrative: bool = True


class TuningConfig(BaseModel):
    """Policy tuning recommendations (never applied without approval)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    min_events: int = Field(default=10, ge=3, le=10000)
    # Wilson lower bound of the benign share needed to recommend an exception.
    min_benign_lower_bound: float = Field(default=0.6, ge=0.3, le=0.99)
    exception_days: int = Field(default=90, ge=1, le=3650)
    require_distinct_approver: bool = False  # four-eyes: proposer != approver


class DiscoveryConfig(BaseModel):
    """Shadow data discovery (src/dual/discovery.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    min_occurrences: int = Field(default=5, ge=2, le=10000)
    min_users: int = Field(default=2, ge=1, le=1000)
    max_terms: int = Field(default=5000, ge=100, le=100000)
    retention_days: int = Field(default=60, ge=7, le=365)
    # Near-duplicate documents (MinHash Jaccard) form a collection.
    similarity: float = Field(default=0.6, ge=0.3, le=0.95)
    ignore_terms: List[str] = Field(default_factory=list)


class ModelGovernanceConfig(BaseModel):
    """Closed-loop calibration and versioned risk models (src/dual/modelgov.py)."""

    model_config = ConfigDict(extra="forbid")

    min_labels: int = Field(default=20, ge=5, le=100000)
    max_versions: int = Field(default=30, ge=2, le=500)
    # Candidate weights stay within [1/max_step, max_step] x the current ones.
    max_step: float = Field(default=2.0, ge=1.1, le=10.0)
    target_precision: float = Field(default=0.9, ge=0.5, le=1.0)
    # Bias check: ratio of benign-case flag rates across departments.
    bias_ratio: float = Field(default=2.0, ge=1.1, le=20.0)
    require_distinct_approver: bool = False


class EvasionConfig(BaseModel):
    """Adversarial evasion detection (src/dual/evasion.py). Every signal is
    corroborating context for the risk model, never a verdict on its own."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    obfuscation: bool = True  # entropy, encodings that decode to text, invisible characters, chunking
    steganography: bool = True  # trailers, embedded archives, oversized metadata, LSB uniformity
    prompt_intent: bool = True  # GenAI prompt purpose analysis
    # Most points content signals may add to the "context" risk component.
    max_context_points: int = Field(default=40, ge=0, le=100)
    low_and_slow: bool = True
    window_days: int = Field(default=30, ge=1, le=180)
    # A transfer with at most this many sensitive records is "small".
    per_request_threshold: int = Field(default=5, ge=1, le=1000)
    min_records: int = Field(default=20, ge=2, le=100000)  # cumulative distinct records to score
    min_transfers: int = Field(default=4, ge=2, le=10000)
    max_points: int = Field(default=60, ge=0, le=100)  # cap on the "deviation" contribution
    max_transfers: int = Field(default=500, ge=50, le=10000)  # per user, in the window
    max_users: int = Field(default=20000, ge=100, le=1000000)


class KnowledgeGraphConfig(BaseModel):
    """Organisational knowledge graph and collaboration mapping
    (src/dual/knowledge_graph.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # A relationship learned from traffic needs this many allowed transfers
    # spread over at least min_days before it counts (resists poisoning by
    # a burst of benign traffic just before an exfiltration).
    min_interactions: int = Field(default=3, ge=1, le=1000)
    min_days: float = Field(default=7.0, ge=0.0, le=365.0)
    user_credit: int = Field(default=15, ge=0, le=50)
    department_credit: int = Field(default=10, ge=0, le=50)
    partner_credit: int = Field(default=20, ge=0, le=50)  # verified customer / supplier / partner
    max_credit: int = Field(default=25, ge=0, le=50)
    # Relationships seen only in proxy traffic earn this share of the credit;
    # authoritative sources (CRM, email security, an approved proposal) earn all of it.
    observed_credit_factor: float = Field(default=0.5, ge=0.0, le=1.0)
    new_destination_points: int = Field(default=25, ge=0, le=100)  # first-seen organisation + sensitive data
    rejected_points: int = Field(default=40, ge=0, le=100)  # a relationship an analyst rejected
    candidate_min_users: int = Field(default=2, ge=1, le=1000)
    candidate_min_events: int = Field(default=5, ge=1, le=100000)
    require_distinct_approver: bool = False
    max_nodes: int = Field(default=50000, ge=1000, le=2000000)
    max_edges: int = Field(default=200000, ge=1000, le=5000000)


def _default_origins() -> Dict[str, str]:
    return {
        "*.salesforce.com": "crm", "*.force.com": "crm", "*.hubspot.com": "crm", "*.dynamics.com": "crm",
        "*.zoho.com": "crm", "*.myworkday.com": "hr", "*.workday.com": "hr", "*.bamboohr.com": "hr",
        "*.successfactors.com": "hr", "*.adp.com": "hr", "*.netsuite.com": "finance", "*.sap.com": "finance",
        "*.oraclecloud.com": "finance", "*.quickbooks.intuit.com": "finance", "*.xero.com": "finance",
        "github.com": "source_code", "*.github.com": "source_code", "gitlab.com": "source_code",
        "bitbucket.org": "source_code", "*.sharepoint.com": "document_repo", "*.box.com": "document_repo",
        "drive.google.com": "document_repo", "docs.google.com": "document_repo", "*.atlassian.net": "document_repo",
    }


class LineageConfig(BaseModel):
    """Data lineage and provenance (src/dual/lineage.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Host glob -> origin system (crm, hr, finance, source_code, document_repo
    # or any name). Downloads from these hosts start a provenance record.
    origins: Dict[str, str] = Field(default_factory=_default_origins)
    origin_points: Dict[str, int] = Field(default_factory=lambda: {
        "crm": 25, "hr": 30, "finance": 25, "source_code": 30, "document_repo": 10})
    similarity: float = Field(default=0.7, ge=0.3, le=0.99)  # MinHash match for a modified copy
    transformed_points: int = Field(default=10, ge=0, le=50)  # renamed / modified / converted before transfer
    max_documents: int = Field(default=20000, ge=100, le=1000000)
    max_events_per_document: int = Field(default=50, ge=5, le=1000)
    retention_days: int = Field(default=180, ge=7, le=3650)


class MicroActionsConfig(BaseModel):
    """Autonomous micro-actions (src/dual/microactions.py): proportionate,
    reversible interventions instead of allow / block."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    # Actions the platform may take without a person. Only low and medium
    # impact, reversible actions can be listed; anything else always waits
    # for an analyst (see microactions.CATALOGUE).
    auto_allowed: List[Literal["notify", "redact", "watermark", "justify", "restrict_session", "isolate"]] = Field(
        default_factory=lambda: ["notify", "redact", "watermark", "justify", "restrict_session"])
    # Dynamic redaction of maskable sensitive values in prompts to these
    # app categories; when a value cannot be masked safely, the fallback.
    redact_categories: List[str] = Field(default_factory=lambda: ["genai"])
    redaction_fallback: Literal["warn", "review", "block"] = "warn"
    # Restricted session / browser isolation thresholds (risk score 0..100).
    restrict_score: int = Field(default=70, ge=1, le=100)
    isolate_score: int = Field(default=85, ge=1, le=100)
    # Independent indicator families required before any session restriction.
    min_indicator_families: int = Field(default=2, ge=1, le=6)
    restrict_minutes: int = Field(default=60, ge=5, le=1440)
    max_restrict_minutes: int = Field(default=480, ge=5, le=10080)
    restrictions: List[Literal["upload", "download", "clipboard", "unapproved_destinations"]] = Field(
        default_factory=lambda: ["upload", "clipboard", "unapproved_destinations"])
    # Remote browser isolation: an isolated user's navigation to an
    # unapproved destination is redirected here ({url} is the original URL).
    rbi_url: str = ""
    # Destinations (host globs) an isolated / restricted user always reaches.
    approved_destinations: List[str] = Field(default_factory=list)
    # Safeguards.
    max_actions_per_user_hour: int = Field(default=20, ge=1, le=10000)
    max_new_restrictions_per_hour: int = Field(default=25, ge=1, le=100000)  # circuit breaker
    # Watermarking (src/dual/watermark.py).
    watermark_downloads: bool = True
    watermark_uploads: bool = False
    watermark_visible: bool = False
    watermark_min_sensitivity: int = Field(default=40, ge=0, le=100)
    require_distinct_approver: bool = False


def _default_service_kinds() -> Dict[str, List[str]]:
    return {
        "translation": ["deepl.com", "*.deepl.com", "translate.google.com", "*.translate.goog", "papago.naver.com",
                        "*.reverso.net", "translate.yandex.com", "*.systran.net"],
        "file_conversion": ["*.ilovepdf.com", "*.smallpdf.com", "*.zamzar.com", "*.cloudconvert.com",
                            "*.pdf2go.com"],
        "paste_sites": ["pastebin.com", "*.pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "rentry.co"],
        "personal_storage": ["*.wetransfer.com", "*.mega.nz", "mega.nz", "*.mediafire.com", "*.sendspace.com"],
    }


class PredictiveConfig(BaseModel):
    """Predictive risk intelligence and policy simulation (src/dual/predictive.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    weeks: int = Field(default=12, ge=4, le=104)  # weekly history kept
    min_weeks: int = Field(default=4, ge=3, le=52)  # history needed before forecasting
    min_growth: float = Field(default=0.5, ge=0.1, le=10.0)  # +50 % projected vs the recent average
    min_events: int = Field(default=5, ge=1, le=100000)
    horizon_weeks: int = Field(default=4, ge=1, le=26)
    service_kinds: Dict[str, List[str]] = Field(default_factory=_default_service_kinds)
    # Compact labelled history used for what-if simulation.
    max_corpus: int = Field(default=50000, ge=1000, le=1000000)
    max_shadow_policies: int = Field(default=10, ge=1, le=100)


class BehavioralAIConfig(BaseModel):
    """Behavioural AI layer on top of DLP + UEBA (src/dual/behavioral_ai.py)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    context: ContextIngestConfig = Field(default_factory=ContextIngestConfig)
    peers: PeerAnalyticsConfig = Field(default_factory=PeerAnalyticsConfig)
    casb: CasbConfig = Field(default_factory=CasbConfig)
    risk: RiskAdaptiveConfig = Field(default_factory=RiskAdaptiveConfig)
    justification: JustificationConfig = Field(default_factory=JustificationConfig)
    copilot: CopilotConfig = Field(default_factory=CopilotConfig)
    tuning: TuningConfig = Field(default_factory=TuningConfig)
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    models: ModelGovernanceConfig = Field(default_factory=ModelGovernanceConfig)
    evasion: EvasionConfig = Field(default_factory=EvasionConfig)
    graph: KnowledgeGraphConfig = Field(default_factory=KnowledgeGraphConfig)
    lineage: LineageConfig = Field(default_factory=LineageConfig)
    microactions: MicroActionsConfig = Field(default_factory=MicroActionsConfig)
    predictive: PredictiveConfig = Field(default_factory=PredictiveConfig)
    # Dashboard roles for the behavioural pages: username -> admin |
    # soc_analyst | auditor. Unlisted users are admins (single-admin installs).
    roles: Dict[str, Literal["admin", "soc_analyst", "auditor"]] = Field(default_factory=dict)


class DualConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # rules: the rules engine (built-in + Presidio + custom_rules + terms) and policy, no model.
    # dual_strict: the same rules engine AND Gemma must both succeed, then correlation + policy.
    # The dashboard can switch it at runtime. The old "dlp_only" is read as "rules".
    mode: Literal["rules", "dual_strict"] = "rules"
    # Detect, log and alert, but forward everything unchanged (no mask/block).
    monitor_only: bool = False
    dashboard_enabled: bool = True
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8081
    data_dir: str = "data"
    event_buffer_size: int = 5000
    use_presidio: bool = True
    presidio_ignore: List[str] = Field(default_factory=lambda: ["DATE_TIME", "NRP", "URL"])
    # Deterministic check of upstream responses: mask, block or off.
    response_policy: Literal["mask", "block", "off"] = "mask"
    # Which responses get that check. genai: GenAI apps and file downloads
    # (ordinary web pages are full of public API keys, tokens and long ids).
    # all: every response.
    response_scope: Literal["genai", "all"] = "genai"
    gemma: GemmaConfig = Field(default_factory=GemmaConfig)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    intelligence: IntelligenceConfig = Field(default_factory=IntelligenceConfig)
    sync: SyncConfig = Field(default_factory=SyncConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    labels: LabelsConfig = Field(default_factory=LabelsConfig)
    custom_rules: List[CustomRule] = Field(default_factory=list)
    # What happens when an inspection engine fails or times out, or the
    # inspection pipeline itself raises. fail_closed: block (ENGINE_FAILURE).
    # fail_open: forward and raise an alert (FAIL_OPEN). policy.on_engine_failure,
    # when set, overrides this for engine failures.
    failure_mode: Literal["fail_closed", "fail_open"] = "fail_closed"
    genai: GenAIConfig = Field(default_factory=GenAIConfig)
    # Per app category, per activity: inspect (normal DLP), allow (waive
    # alert/warn outcomes; findings that mask or block are still enforced,
    # since the activity is derived from the client's request), alert
    # (inspect and alert at least) or
    # block (ACTIVITY_<NAME>_BLOCKED). Category "*" applies to every category.
    # e.g. {cloud_storage: {upload: inspect, share: alert}, file_sharing: {upload: block}}
    activity_policy: Dict[str, Dict[str, str]] = Field(default_factory=dict)
    # Extra app catalogue entries, checked before the built-in ones.
    apps: List[AppRule] = Field(default_factory=list)
    # Content inspection of files. OCR reads text in images and screenshots.
    ocr_enabled: bool = True
    ocr_max_image_bytes: int = 20 * 1024 * 1024
    ocr_max_pixels: int = 40_000_000
    ocr_timeout: float = 20.0
    ocr_max_images: int = 10
    # Archive and nested document limits (zip bomb protection).
    max_archive_depth: int = 5
    max_archive_members: int = 1000
    max_expanded_bytes: int = 50 * 1024 * 1024
    # Images kept per request for the AI engine (vision), each at most this size.
    ai_image_max_bytes: int = 4 * 1024 * 1024
    # Content disarm: strip author, comments and other metadata from uploaded files.
    cdr_enabled: bool = True
    cdr_uploads: bool = True
    # Reassembly of resumable / chunked uploads (tus, Google, S3 multipart).
    upload_reassembly_bytes: int = 32 * 1024 * 1024
    upload_reassembly_total_bytes: int = 128 * 1024 * 1024
    upload_reassembly_ttl: float = 900.0

    @field_validator("activity_policy")
    @classmethod
    def _activity_policy(cls, v: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
        out: Dict[str, Dict[str, str]] = {}
        for category, rules in v.items():
            clean = {}
            for activity, action in (rules or {}).items():
                activity, action = str(activity).lower(), str(action).lower()
                if activity not in _ACTIVITY_NAMES and activity != "*":
                    raise ValueError(f"activity_policy.{category}: unknown activity {activity!r}")
                if action not in _ACTIVITY_ACTIONS:
                    raise ValueError(f"activity_policy.{category}.{activity}: must be inspect, allow, alert or block")
                clean[activity] = action
            out[str(category).lower()] = clean
        return out

    def engine_failure_action(self) -> str:
        """policy.on_engine_failure if set, else what failure_mode implies."""
        if self.policy.on_engine_failure:
            return self.policy.on_engine_failure
        return "alert" if self.failure_mode == "fail_open" else "block"
    smtp: SmtpConfig = Field(default_factory=SmtpConfig)
    at_rest: AtRestConfig = Field(default_factory=AtRestConfig)
    identity: IdentityConfig = Field(default_factory=IdentityConfig)
    ueba: UebaConfig = Field(default_factory=UebaConfig)
    behavioral_ai: BehavioralAIConfig = Field(default_factory=BehavioralAIConfig)

    @field_validator("mode", mode="before")
    @classmethod
    def _legacy_mode(cls, v):
        return "rules" if isinstance(v, str) and v.lower() == "dlp_only" else v


class AppConfig(BaseSettings):
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    dlp: DLPConfig = Field(default_factory=DLPConfig)
    dual: DualConfig = Field(default_factory=DualConfig)

    model_config = SettingsConfigDict(
        env_nested_delimiter="__", env_prefix="BMDLP_", extra="ignore"
    )

    @model_validator(mode="after")
    def _no_cleartext_directory_passwords(self):
        """Turn off password sign-in that would cross the network unencrypted
        (identity.allow_cleartext_credentials opts out)."""
        ident = self.dual.identity
        if not ident.enabled or ident.allow_cleartext_credentials or _is_loopback(self.proxy.host):
            return self
        dropped = [m for m in ident.portal_login if m in ("local", "ldap")]
        if ident.proxy_auth == "off" and not dropped:
            return self
        logger.critical(
            "dual.identity: the proxy (%s) and portal are plain HTTP, so directory passwords would cross the "
            "network in clear text. Disabled proxy_auth=%s and portal password sign-in %s. Use "
            "portal_login: [oidc], bind to loopback, or set identity.allow_cleartext_credentials: true.",
            self.proxy.host, ident.proxy_auth, dropped or "[]")
        ident.proxy_auth = "off"
        ident.portal_login = [m for m in ident.portal_login if m not in dropped]
        return self


def _is_loopback(host: str) -> bool:
    import ipaddress
    host = (host or "").strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _MappingSource(PydanticBaseSettingsSource):
    """Feed an already-parsed mapping in as an ordinary settings source.

    The YAML file used to be passed as init keyword arguments, and in
    pydantic-settings those outrank every other source. So config.yaml
    silently beat the BMDLP_* environment variables that the README
    promised would win -- quietly undoing, among other things, an
    BMDLP_PROXY__UPSTREAM_INSECURE=false meant to harden a deployment.
    """

    def __init__(self, settings_cls, data: dict):
        super().__init__(settings_cls)
        self._data = data

    def get_field_value(self, field, field_name):
        return self._data.get(field_name), field_name, False

    def __call__(self) -> dict:
        return self._data


def _read_yaml(config_path: str) -> dict:
    if not os.path.exists(config_path):
        logger.warning(f"Config file {config_path} not found. Using defaults/env vars.")
        return {}

    try:
        with open(config_path, "r") as f:
            data = yaml.safe_load(f)
    except Exception as e:
        logger.critical(f"Failed to load yaml config: {e}")
        raise

    if data is None:  # empty file
        return {}

    if not isinstance(data, dict):
        # A top-level list or scalar would otherwise reach the settings
        # source and fail somewhere far less informative.
        message = (
            f"Config file {config_path} must contain a mapping at the top "
            f"level, got {type(data).__name__}."
        )
        logger.critical(message)
        raise TypeError(message)

    return data


def find_env_shadowed_keys(raw_config: dict, environ=None) -> list[str]:
    """List config.yaml keys that an BMDLP_* variable takes precedence over.

    Silently winning is how this went unnoticed for so long, in both
    directions. Name the conflicts instead.
    """
    environ = os.environ if environ is None else environ
    shadowed: list[str] = []

    def walk(node, path):
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            here = path + [str(key)]
            if isinstance(value, dict):
                walk(value, here)
                continue
            var = "BMDLP_" + "__".join(p.upper() for p in here)
            if var in environ:
                shadowed.append(f"{'.'.join(here)} (overridden by {var})")

    walk(raw_config, [])
    return sorted(shadowed)


def _nested_model(annotation):
    """Return the BaseModel behind a field annotation, unwrapping Optional."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return annotation
    for arg in get_args(annotation) or ():
        if isinstance(arg, type) and issubclass(arg, BaseModel):
            return arg
    return None


def find_unknown_config_keys(raw_config: dict, model=None, path=()) -> list[str]:
    """List config.yaml keys that map to no field on the model.

    AppConfig keeps extra="ignore" so a stray BMDLP_* variable cannot crash
    startup, but that also means a renamed or misspelled top-level section is
    dropped without a word. Name them instead.
    """
    model = model or AppConfig
    fields = model.model_fields
    unknown: list[str] = []

    for key, value in (raw_config or {}).items():
        here = path + (str(key),)
        if key not in fields:
            unknown.append(".".join(here))
            continue
        sub = _nested_model(fields[key].annotation)
        if sub is not None and isinstance(value, dict):
            unknown.extend(find_unknown_config_keys(value, sub, here))

    return sorted(unknown)


def load_config(config_path: str = "config.yaml") -> AppConfig:
    raw_config = _read_yaml(config_path)

    unknown = find_unknown_config_keys(raw_config)
    if unknown:
        logger.warning(
            f"Unrecognised keys in {config_path}, which will not take effect: "
            + ", ".join(unknown)
        )

    shadowed = find_env_shadowed_keys(raw_config)
    if shadowed:
        logger.warning(
            "Environment variables override these config.yaml keys: "
            + "; ".join(shadowed)
        )

    class _AppConfig(AppConfig):
        @classmethod
        def settings_customise_sources(
            cls,
            settings_cls,
            init_settings,
            env_settings,
            dotenv_settings,
            file_secret_settings,
        ):
            # First source wins. Environment beats the YAML file, which
            # beats the field defaults -- the order the README always
            # documented and docker-compose.yml always assumed.
            #
            # init_settings is deliberately absent: load_config passes no
            # keyword arguments, and leaving it in would keep a silent tier
            # above the environment. That extra tier is exactly what caused
            # this bug in the first place.
            return (
                env_settings,
                dotenv_settings,
                _MappingSource(settings_cls, raw_config),
                file_secret_settings,
            )

    try:
        return _AppConfig()
    except ValidationError as e:
        logger.critical(f"Configuration validation failed: {e}")
        raise


# Global instance
config = load_config()
