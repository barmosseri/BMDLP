# BMDLP Proxy

![CI](https://github.com/fabriziosalmi/aidlp/actions/workflows/ci.yml/badge.svg)
![Docker](https://github.com/fabriziosalmi/aidlp/actions/workflows/docker-publish.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)

A fast, enterprise-grade HTTP/HTTPS Data Loss Prevention (DLP) proxy. It scrubs sensitive information out of requests before they reach external LLM endpoints.

> 📘 **Documentation**
>
> The full docs live at [https://fabriziosalmi.github.io/aidlp/](https://fabriziosalmi.github.io/aidlp/). You can also run them locally with `npm run docs:dev`.

> ⚠️ **Breaking change in 3.0.0: the proxy no longer relays for anonymous callers**
>
> `bmdlp` doesn't do any authorisation of its own. Anyone who could open a
> connection could make it fetch whatever upstream a request named, and read its
> unauthenticated Prometheus endpoint. The default bind was `0.0.0.0`, so that
> meant anyone on the network.
>
> As of 3.0.0, `proxy.host` and `proxy.metrics_host` default to `127.0.0.1`. Bind
> a routable interface **without** `proxy.auth_token` and the process refuses to
> start instead of running as an open proxy. With a token set, callers send
> `Proxy-Authorization: Bearer <token>` (or `Basic base64(anyuser:<token>)`). The
> proxy strips that header before forwarding, so the secret never reaches the
> upstream. `/_health` stays open for container health checks.
>
> `docker-compose.yml` now publishes to loopback only and requires
> `BMDLP_PROXY_AUTH_TOKEN` and `GF_SECURITY_ADMIN_PASSWORD` (see `.env.example`).
> Grafana's default `admin` password is gone.

> ⚠️ **Breaking change in 2.0.0: upstream TLS certificates are now verified**
>
> Through 1.x, `proxy.ssl_bump` defaulted to `true`, and all it did was pass
> `--ssl-insecure` to mitmproxy. That **turned off verification of the upstream
> server's certificate**. The name promised TLS interception and delivered the
> opposite. Every stock deployment accepted whatever certificate the upstream
> presented, so the very prompts this proxy is meant to protect could be
> intercepted in transit.
>
> **Since 2.0.0, verification is on by default.** `ssl_bump` is deprecated and
> does nothing; setting it just prints a warning. If you really need to reach an
> upstream with an untrusted certificate (a private CA, a test endpoint), opt in
> explicitly with `proxy.upstream_insecure: true` or `--upstream-insecure`. The
> proxy then warns on every startup for as long as it's on.
>
> **If you use a private CA upstream and change nothing, connections will now
> fail** with a certificate error. That's intended. The migration notes are in
> [#47](https://github.com/fabriziosalmi/aidlp/issues/47). HTTPS interception
> towards *clients* is unaffected.

## Table of Contents

- [BMDLP](#bmdlp)
- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Observability](#observability)
- [License](#license)

## BMDLP

`bmdlp start` now runs **BMDLP**. It's a single Python process: no database,
no Prometheus, no Redis, and you don't need Docker. Two independent engines inspect every
request, and nothing gets forwarded until a deterministic policy says so.

```
client -> mitmproxy -> normalize -> [Engine A: rules/validators/Presidio] -+
                                    [Engine B: Gemma (OpenAI-compatible)] -+-> correlate -> policy
policy -> ALLOW | MASK (verified) | REVIEW (blocked + analyst case) | BLOCK -> destination
```

### Quickstart

```powershell
# one-time setup: poetry install   (this repo's .venv is already set up)
$env:BMDLP_ADMIN_PASSWORD = "choose-a-strong-password"      # otherwise one is generated and printed once
.\start.bat                                                 # proxy :8080, dashboard http://127.0.0.1:8081/
```

`start.bat` always uses `.venv\Scripts\python.exe`. Plain `python -m src.cli start`
picks up the system Python, which doesn't have the dependencies (`No module named 'typer'`).

Point clients at the proxy (`HTTPS_PROXY=http://127.0.0.1:8080`) and trust the mitmproxy CA
so HTTPS traffic can be inspected. Log in to the dashboard as `admin`.

### Modes

| Mode | Behaviour |
|---|---|
| `rules` (default in `config.yaml`) | DLP engine (built-in detectors, Presidio, `terms.txt`) plus your custom patterns, then the policy. No AI model. |
| `dual_strict` | DLP engine plus your custom patterns plus Gemma AI. Both engines have to succeed. If an engine fails, Gemma is disabled, the content isn't supported, or the masking can't be verified, the request is **blocked**. There's no silent fallback. |

Switch modes in **Settings** (it takes effect right away) or with `dual.mode` / `BMDLP_DUAL__MODE`.
The old `dlp_only` mode is gone; a stored `dlp_only` is treated as `rules`.

**Monitor only** (Settings, or `dual.monitor_only`): everything gets inspected, logged and alerted on,
but nothing is masked or blocked. Events show `(monitor)`. Use it for a trial period.

### Actions: allow, alert, warn, mask, review, block

You set these per category or per pattern on the **DLP patterns** page.
`alert` forwards the request unchanged and just alerts the security team. `warn` tells the user. With
`warn_style: confirm` (the default) the request is held (403, code `dlp_confirmation_required`) until the user
opens the link, confirms with a justification, and resends. With `notify` it's forwarded with
`X-DLP-Warning: event=<id>; types=...` and web pages get a banner. `block` and `review` return 403
(an HTML block page for browsers, JSON for API clients) with a `details_url` where the user can ask for
an exception.

### User notifications

`setup.ps1` also installs a small tray agent (`%APPDATA%\DualDLP\agent.ps1`, started at logon). It shows a
Windows notification for every block, review, warn or mask decision on that PC, and clicking one opens the details
page `http://<proxy>:8082/n/<token>`. Links and notices are only served to the IP the request came from.
They expire after 24 h and are kept in memory.

### AI & Learning

**AI provider:** Settings has a dropdown of local providers (Ollama, LM Studio, vLLM, llama.cpp) and cloud ones
(OpenAI, Anthropic, Gemini, OpenRouter, Azure OpenAI, Groq, Mistral, DeepSeek, xAI), plus any
OpenAI-compatible URL. **Load models** fills in the model list. Cloud providers receive the inspected content.

**AI & Learning page:**
- *Policy-aware AI*: the AI gets your organisation context, the configured rules, past analyst-labelled (redacted)
  examples and the client's behaviour summary. It returns findings plus an intent and risk assessment. Above
  `ai_min_risk` it can escalate the decision, up to `ai_max_action`.
- *Behaviour analytics*: each computer gets a score (bursts, new destinations, repeated blocks, off-hours, volume)
  that raises an ALERT, or a BLOCK if `behavior_block_score` is set.
- *Exceptions*: approve one from a review case, scoped to a destination, a client or everything, with an expiry.
  That exact value (kept as a keyed fingerprint, never stored in clear) stops being flagged. You can revoke it.
- *Rule health*: precision per detector, based on analysts' labels. **Ask the AI to review the rules** proposes
  action and regex changes, which an admin applies or dismisses.
- *Train your own model*: download a fine-tuning JSONL or an Ollama Modelfile built from labelled examples.

The AI and behaviour scoring can only make a decision stricter. They never allow something a rule stops. Nothing
retrains the model weights automatically. Here, "learning" means exceptions, labelled examples in the prompt,
rule-health hints and rule changes an admin approved.

### Alerts

The **Alerts** page sets up e-mail (SMTP), Microsoft Teams (workflow/incoming webhook), a generic JSON
webhook, syslog/SIEM (UDP/TCP, CEF or JSON) and the Windows Event Log (Application log, source
`DualIntelligenceDLP`, IDs 101 block / 102 review / 103 warn / 104 mask; the first write needs Administrator).
Every channel has its own on/off switch, its own choice of which actions trigger it, and a **Send test alert** button.
Alerts go out in the background, capped at 60 a minute per channel. They carry metadata only
(action, entity types, reasons, client IP, destination, event link), never the detected values.

### Users & computers (IP, host name, whoami)

The dashboard's **Users** page lists every client IP with its **host name** and signed-in **user** (`DOMAIN\\user`, the way
`whoami` prints it). Events, review cases, alerts and SIEM events (`usrName`, `identHostName` / CEF `suser`, `shost`) carry
them too. The names come from the tray agent that `setup.ps1` installs, which runs as the signed-in user, so rerun the
verified setup command (Settings page) on computers you set up earlier. Without the agent, the host name falls back to
reverse DNS and the user is blank. The IP is what the proxy actually sees. The names are **self-reported and unverified**:
any process on the PC can claim any name. Alerts, SIEM events (`identSource`) and the Users page label them
"self-reported", and when an IP reports a different user than before, the previous name stays visible for 24 h. On shared
terminal servers, whoever reported last wins.

### Verified identity and user behaviour analytics

For names you can trust, turn on the identity resolver (`dual.identity`). It supports two kinds of sign-in:

- **Proxy sign-in** (`proxy_auth: local` or `ldap`): Basic credentials, checked against local accounts or Active Directory/LDAP.
- **Portal sign-in** (`portal_login`): at `http://<proxy>:8082/signin`, with local, LDAP, or single sign-on through Entra ID or another OIDC provider.

Every event then carries the verified user, user ID, email, department, job title, groups, device, session and sign-in
method. Identity headers sent by clients are ignored and flagged, so nobody can pose as someone else.

Each user also gets their own behaviour profile (`dual.ueba`). It learns the person's working hours, apps, sites,
uploads, downloads, email, GenAI use and the sensitive data they usually handle. New activity is compared only with
that person's own baseline. Anomalies feed a 0 to 100 risk score, and every score comes with an explanation that links
to the events behind it. You'll find it under **Users > User intelligence**, where analysts can accept, suppress or
reset anomalies. Opening a profile needs a stated reason and is sent to the SIEM. See
[Identity & Behaviour Analytics](docs/concepts/identity-ueba.md).

### Behavioral AI

`dual.behavioral_ai` adds the context around each transfer and decides according to the rollout phase. It starts in
`monitor`, which records and silently alerts. Then comes `coach`, which notifies users and asks for justifications.
Last is `enforce`. It covers:

- **Context ingestion.** HR, IAM and EDR events arrive at `/api/context/{hr|iam|edr}`, for example offboarding,
  role changes, or archive creation followed by an upload.
- **Peer groups.** Users are compared with their department and job function.
- **Tenant-aware CASB.** Corporate, personal and external Google, Microsoft, GitHub, Slack, Dropbox and Box
  accounts are told apart, with per-activity rules.
- **Explainable risk.** One score with a written explanation, versioned by the model that produced it.
- **Justification analysis.** "testing" doesn't release a warning.
- **Under Behavioral AI in the dashboard:**
  - an AI Security Copilot that separates facts, conclusions and hypotheses, each linked to events
  - policy tuning proposals
  - shadow data discovery
  - governed model calibration with rollback

Anything that weakens a policy, adds a classification or changes the model needs an administrator's approval. See
[Behavioral AI](docs/concepts/behavioral-ai.md).

### Security intelligence

Extensions of Behavioral AI, shown on the Intelligence, Micro-actions and Predictive dashboard tabs:

- **Adversarial evasion detection:**
  - low-and-slow exfiltration added up across sessions, channels and destinations
  - entropy, encoding and obfuscation analysis
  - steganography indicators in images
  - GenAI prompt intent
- **Organisational knowledge graph:**
  - relationships learned from allowed traffic, plus CRM, email, collaboration and identity feeds
  - approval-gated partner verification
- **Data lineage:** provenance of documents from CRM, HR, finance, source control and document repositories, kept
  across renames, edits and format changes.
- **Autonomous micro-actions:**
  - dynamic redaction of prompts to GenAI services
  - document watermarking with an opaque reference, and tracing of leaked files
  - restricted sessions and remote browser isolation that restore themselves
  - rate limits, a circuit breaker, and human approval for anything high impact
- **Predictive risk:**
  - forecasts of emerging exposure, with evidence and confidence
  - what-if simulation of up to three policies against history
  - shadow policies

See [Security intelligence](docs/concepts/security-intelligence.md).

Edit any `.py` file or dashboard template under `src/` while the proxy runs and it restarts on its own within a few seconds (`start.bat` / `bmdlp start` relaunches it). Set `BMDLP_WATCH_SOURCES=0` to turn that off.

### SIEM integration

The **SIEM** page streams the system's logs to as many SIEM destinations as you like (up to 20). That's all of the
logs, not just alerts, and there's no rate limit. Each destination has its own platform, filters, format and queue,
so one slow or dead SIEM never holds up the others. Built-in connectors:

| Platform | How it's delivered |
|---|---|
| Splunk | HTTP Event Collector (`/services/collector/event`, `Authorization: Splunk <token>`) |
| Microsoft Sentinel | Logs Ingestion API (Entra app + DCE/DCR stream, custom table schema shown on the page) |
| Elastic / OpenSearch | `_bulk` API, ECS fields plus `dlp.*` (API key, or `user:password` for basic auth) |
| IBM QRadar | LEEF 2.0 (or CEF) over syslog (UDP/TCP/TLS) or the HTTP Receiver |
| ArcSight | CEF over syslog |
| LogRhythm | CEF / LEEF / JSON over syslog |
| Wazuh | JSON lines over syslog (no syslog header, so the JSON decoder picks them up) |
| Graylog | GELF over HTTP (GELF HTTP input) |
| Datadog | Logs intake API v2 (`DD-API-KEY`, any Datadog site) |
| Sumo Logic | Hosted collector HTTP source URL |
| Google SecOps (Chronicle) | Webhook feed (`X-goog-api-key`, `X-Webhook-Access-Key`) |
| Generic | Any syslog server or HTTP(S) webhook, in LEEF, CEF or JSON |

What each destination can receive:

- **DLP decisions**: pick which actions (allow / alert / warn / mask / review / block). Clean "allow" traffic only goes
  out if you tick it.
- **Audit trail**: dashboard logins (success, failure, lock-out), every config change (path, user, IP, result),
  end-user warning confirmations and exception requests (with their justification), and proxy start.
- **System log**: the app's own warnings and errors (engine failures, invalid rules), from whatever level you pick.

Syslog is RFC 5424, newline framed, over UDP, TCP or **TLS** (optional CA file and certificate check). Event IDs
(`DLP_BLOCK`, `DLP_ALLOW`, `AUDIT_LOGIN`, `AUDIT_ADMIN_CHANGE`, `AUDIT_USER_WARNING_CONFIRMED`,
`AUDIT_USER_EXCEPTION_REQUEST`, `SYSTEM_ERROR`, `TEST`, ...) are the same on every platform. Records carry `src`, `dst`,
`dhost`, user, host, severity, action, entity types, categories, reasons, case ID and event ID. Only metadata is sent,
never detected values or passwords. Tokens, client secrets and collector URLs are stored encrypted, and the page never
shows them again. The LEEF/CEF vendor fields stay `DualIntelligence|DLP`, so existing parsers keep working.

Every platform's form has its own setup steps and a live preview of what will be sent. Add a destination, press
**Send test**, and look for event ID `TEST`. Each destination gets its own in-memory queue (10,000 events). A background
thread sends them in batches and reconnects by itself, and the page counts failures and drops. An event that still
fails after one retry isn't re-sent. Settings from older versions (a single SIEM target) are migrated automatically.

### Using it as a network proxy

**Shortcut:** run `start.bat` once (it creates the CA), then run `setup-network.bat` as Administrator. It does
steps 1-3 below on the proxy machine (token, `0.0.0.0` bind, firewall, trusts the CA locally; `-NewToken` replaces
the token) and prints the token. It also trusts this machine's subnet (`proxy.trusted_networks`), so PCs there
get no proxy password prompt; set other subnets with `-TrustedNetwork "10.1.0.0/16,10.2.0.0/16"`, or
`-TrustedNetwork none` to require the token from every PC. It also creates a `client-setup` folder: copy it to each PC and run
`install-cert.bat` there as Administrator, then `use-proxy.bat` as the normal user (it points Windows at the
PAC file). Then close the proxy window and run `start.bat` again (it reads the new settings). `-ProxyIp A.B.C.D`
picks the address written into `use-proxy.bat`; `-ClientSetupOnly` only rebuilds the folder (no Administrator).
The certificate lets PCs trust the proxy for HTTPS inspection; it doesn't tell the proxy which PCs may use it,
which is what the trusted subnet or the token is for.

### Many users (worker processes)

One proxy process inspects on a single CPU core (about 50 requests/s). For hundreds of users, run several:
`start.bat --workers 8`, `setup-network.bat -Workers 8`, or `proxy.workers` in `config.yaml` (0 = automatic).
A coordinator process keeps the shared state (events, reviews, UEBA, identities, dashboard, PAC) and N mitmdump
workers inspect traffic in parallel. Worker 0 uses `proxy.port`; the rest use `proxy.worker_base_port` (8090) and up.
The PAC file gives each PC its own worker, so clients must use the PAC file (`use-proxy.bat`), not a typed-in
`ip:8080`. Plan about one worker per 100 busy users, one per physical core at most and about 0.5 GB RAM each. It
runs on one machine only. Worker logs are written to `data\logs\worker-N.log`. Measured results and limits:
[docs/load_testing_report.md](docs/load_testing_report.md); rerun with
`scripts\run_load_test.ps1 -Workers 8 -Users 1000`.

1. On the proxy machine, set `$env:BMDLP_PROXY__AUTH_TOKEN = "<long random token>"` and `proxy.host: 0.0.0.0`
   (or `$env:BMDLP_PROXY__HOST = "0.0.0.0"`), then run `start.bat`. Keep the dashboard on `127.0.0.1`.
2. Open the port: `New-NetFirewallRule -DisplayName "DLP Proxy" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow`.
3. On every client, trust the CA `%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.cer` from the proxy machine
   (Trusted Root Certification Authorities, through GPO or `certutil -addstore root mitmproxy-ca-cert.cer`).
4. Point clients at `<proxy-ip>:8080` (Windows Settings -> Proxy, GPO, or a PAC file). Browsers ask for
   credentials: any username works, and the token is the password.
5. **Automatic setup for all PCs** (no per-PC proxy settings or passwords):
   - Set `proxy.trusted_networks: ["192.168.1.0/24"]` to your office subnets. PCs there use the proxy without a
     password, and the token becomes optional (it's for other clients).
   - The proxy also serves `http://<proxy-ip>:8082/proxy.pac` (plus `/wpad.dat`, `/ca.cer`, `/setup.ps1`).
     The PAC sends all Internet traffic to the proxy. Local names and private addresses go direct.
   - **Group Policy (domain):** *User Configuration > Preferences > Control Panel Settings > Internet Settings*
     (or *Policies > Administrative Templates > Windows Components > Internet Explorer > Disable changing
     Automatic Configuration settings* + registry `AutoConfigURL`) = `http://<proxy-ip>:8082/proxy.pac`. Then
     *Computer Configuration > Windows Settings > Security Settings > Public Key Policies > Trusted Root
     Certification Authorities* > Import `ca.cer`.
   - **No domain:** on each PC, open PowerShell as Administrator and run the **verified setup command** from the
     dashboard's Settings page. It downloads `setup.ps1` and runs it only if the SHA-256 matches. `setup.ps1` then
     checks the hashes of `ca.cer` and `agent.ps1` before installing them. The port is plain HTTP, so never use
     `irm .../setup.ps1 | iex`: anyone on the network path could swap the CA. Set `proxy.public_host` so the
     command contains the address clients actually use. If it doesn't, the hash differs and the command refuses to
     run. Undo it all with `remove.ps1`.
   - **WPAD (zero touch):** DHCP option 252 = `http://<proxy-ip>:8082/wpad.dat`, or set `pac_port: 80` and add a DNS
     record `wpad.<your-domain>` pointing at the proxy. Clients with *Automatically detect settings* pick it up.
   - The PAC fails closed: if the proxy is down, there's no Internet. Set `pac_fallback_direct: true` to go direct instead.
   - Apps that ignore the system proxy (some services, games, Firefox with its own settings) go around it.
     To enforce it, block direct outbound 80/443 at the firewall for everything except the proxy.
6. Internal (intranet) destinations are refused unless they're listed in `proxy.allowed_upstreams` or
   `proxy.allow_internal_upstreams` is on. WebSockets and raw TCP/UDP aren't inspected. They're dropped.

### Gemma setup

Any OpenAI-compatible `/v1/chat/completions` endpoint works. Ollama is one
(`ollama pull gemma4` -> base URL `http://127.0.0.1:11434/v1`); vLLM and LM Studio work too.
Set the endpoint, model and API key in **Settings**, then press **Test connection**.
The API key is write-only and stored encrypted in `data/settings.enc`. The encryption key is `data/settings.key`.
On Windows it's restricted to the current user, SYSTEM and Administrators; on POSIX a warning is logged if it's
group- or world-readable. Set `BMDLP_SETTINGS_KEY_FILE` to keep it on a different volume or secrets mount from the
data, and never back the two up together.
Non-local endpoints are refused unless you explicitly turn on *Allow external AI runtime*,
because that sends the full, unredacted request to a third party.

### Policy

`dual.policy` in `config.yaml` drives the decisions. Findings below `min_severity` are ignored.
`category_actions` maps categories (`PII`, `CREDENTIAL`, `FINANCIAL`, ...) to `allow|warn|mask|review|block`.
`on_dlp_only` / `on_gemma_only` / `on_gemma_unlocated` settle disagreements between the engines (default `review`).
`on_engine_failure` and `on_unsupported_content` default to `block`. Credentials and secrets block by default.
`dual.custom_rules` adds your organisation's own regex rules. Rules run on the `regex` engine with a 0.25 s time limit
per scan. Going over counts as an engine failure, so `on_engine_failure` applies. Rules that backtrack
catastrophically (e.g. `(a+)+$`) are rejected when you save them. Responses get a deterministic check too
(`response_policy: mask|block|off`). By default (`response_scope: genai`) that check covers GenAI apps and file
downloads only, since ordinary web pages carry public API keys, signed URLs and long ids; `all` checks every response.

### Dashboard

Overview stats, the event list and event detail (finding types, spans, engine agreement, but never the
sensitive values), review cases with resolve/feedback, `feedback.jsonl` export, and settings.
Blocked clients get a 403 JSON error with an `event_id` (plus a `case_id` for reviews)
that analysts can look up.

Logging out revokes the session on the server, and a restart logs everyone out. A request whose `Host` header isn't an
IP address, `localhost`, this machine's name, the bind address or `proxy.public_host` gets a 400. That's the
DNS-rebinding guard. To allow more names, list them comma separated in `BMDLP_ALLOWED_HOSTS`.

### What it inspects and how

The full write-up with every config key is in `docs/concepts/capabilities.md`. Short version:

- **Two engines that talk to each other.** Both look at the original request on their own. If only the rules
  engine found something, the AI gets a second, targeted look with hints and confirms or refutes it. Values only
  the AI keeps finding are tracked by fingerprint, and once an analyst approves them the rules engine catches them
  too (`dual.sync`).
- **Detection methods.** Regex and validators, keyword lists (`terms.txt`), Exact Data Matching against hashed
  datasets you load (`EDM_MATCH`), document fingerprinting for partial copies of registered files
  (`DOC_FINGERPRINT`), intellectual property markers and source code, and the AI engine. Nothing in an EDM
  dataset is stored in clear text.
- **Images and screenshots.** Text is pulled out of images with RapidOCR on the server and fed to the rules engine.
  The AI engine gets the image itself when the provider supports vision (`dual.gemma.vision`).
- **Labels.** Files get Public, Internal, Confidential or Highly Confidential. A label the file already carries is
  kept. Unlabelled files are labelled automatically from what was found. The label policy then decides per
  destination type (`dual.labels`). The at-rest scanner can write labels into Office and PDF files.
- **Data in transit, at rest and on endpoints.** Web traffic goes through the proxy, mail through the built-in SMTP
  relay, and file shares through the at-rest scanner (`dual.at_rest`). There's no endpoint agent; endpoints are
  covered by sending their traffic through the proxy.
- **Email.** The relay (`dual.smtp`, off by default) scans the body and every attachment. Sensitive mail is
  blocked, or sent on as an AES-encrypted ZIP, with the password going only to the sender.
- **GenAI.** Prompts to ChatGPT, Gemini, Claude, Copilot and the AI APIs are pulled out of the request and checked.
  Sensitive prompts are blocked and unsanctioned AI apps can be blocked outright (`dual.genai`).
- **Selective TLS decryption.** Decrypt everything, or only the app categories you choose, with a bypass list for
  banking, health and pinned apps (`proxy.tls_decrypt`).
- **Parsing.** Multipart forms, JSON, GraphQL, NDJSON, chunked and resumable uploads (tus, Google, S3 multipart)
  and WebSocket messages. A bad WebSocket message is dropped without closing the connection.
- **Archives and nested files.** ZIP, 7z, RAR (needs `unrar` or `7z` on the PATH), Office and PDF, down to
  `max_archive_depth` levels. Password-protected files are flagged.
- **True file type.** Files are identified by magic bytes, so an `.xlsx` renamed to `.txt` is still read as a
  spreadsheet and flagged with `FILE_TYPE_MISMATCH`.
- **Activity control.** Every request is classed as view, download, upload, edit, share, send, prompt or login,
  per app. `dual.activity_policy` can, say, allow viewing Dropbox but block uploads to it.
- **Surgical blocking.** Only the offending request is stopped. Page loads get a block page, and fetch or XHR calls
  get a JSON 403 with CORS headers so the rest of the site keeps working.
- **Masking.** ID numbers, card numbers and API keys are replaced before the request leaves, and the result is
  checked before it's forwarded.
- **CDR.** Author and company names, comments, tracked changes and custom properties come out of outgoing
  Office files. PDFs lose their JavaScript and attached files, and images their EXIF, XMP and GPS data
  (`dual.cdr_enabled`).
- **Obfuscation.** Base64, URL encoding, escapes, zero-width characters, nested encodings and values split into
  fragments are decoded before scanning (`OBFUSCATION_DETECTED`).
- **Files it can't scan.** Encrypted, oversized and corrupted files each get their own action
  (`dual.policy.unscannable`: block, alert or allow).
- **Fail open or fail closed.** `dual.failure_mode: fail_closed` (the default) blocks when inspection breaks.
  `fail_open` lets the traffic through, records it with `FAIL_OPEN` and alerts.

### Limitations

- Decision events are kept in an encrypted journal (`events.enc`, the newest `event_buffer_size`, default 5000)
  and survive restarts. Cases, notices and pending confirmations live in memory and are lost on restart.
  Exceptions, labelled examples and behaviour profiles persist, encrypted, in `data/`.
- Users are identified by client IP, so NAT and shared terminals share one identity.
- The response check is deterministic only. Gemma isn't called for responses.
- WebSocket messages are checked client to server only. Binary WebSocket messages can't be read, so
  `on_unsupported_content` applies to them.
- RAR archives need `unrar` or `7z` on the PATH. Without them they count as unscannable.
- Image OCR needs `rapidocr-onnxruntime`, which has no Python 3.13+ wheels. On 3.13+ images get
  the `ocr_unavailable` reason and `on_unsupported_content` decides what happens.
- Detection quality depends on your Gemma model and prompt. Measure it on your own data
  before you rely on it. The tests use a fake Gemma transport.

## Overview

The **BMDLP Proxy** is a secure gateway in front of LLM providers (like OpenAI, Anthropic). It intercepts the traffic and redacts sensitive data in real time. A parallel processing engine combines static rules with NLP models for 100% contextual accuracy, and it never blocks the asynchronous proxy loop while doing it.

## Features

- **Parallel Redaction Engine**: static analysis (FlashText) and ML analysis (Presidio/SpaCy) run concurrently on the original text. Offsets get merged before any redaction is applied, which keeps the NLP context window intact.
- **Asynchronous Worker Queue**: heavy ML inference goes to a bounded `asyncio.Queue` served by dedicated persistent workers, so high concurrency doesn't cause OOM or thread-thrashing.
- **Multi-process scaling**: with `proxy.workers` > 1, several inspection processes share one coordinator, so capacity grows with CPU cores (measured: 1,000 HTTPS users on 8 workers, 0 leaks; see the [load testing report](docs/load_testing_report.md)).
- **Atomic Hot-Reload**: polls HashiCorp Vault (or files) every 60 seconds and swaps the redaction terms atomically. Secret rotation needs zero downtime.
- **Validated Configuration**: `pydantic-settings` validates it in depth, with full support for `BMDLP_`-prefixed environment variables. Unknown keys *inside* a section are rejected outright. Unknown top-level sections are ignored, so a stray `BMDLP_*` variable can't stop startup, but a startup warning names them instead of dropping them silently.
- **Smart Body Routing & JSON Parsing**: binary files are left alone. For `application/json` it walks the AST recursively and redacts only string values, so the exact JSON structure and the NLP context survive.
- **Enterprise Observability**: native Prometheus metrics (`/metrics`) and structured JSON logging.
- **Fail Closed Security**: when something fails, the hardened safety loop returns a clean JSON 500 error `{"error": {"message": "DLP Policy Violation"}}`, so downstream parsers don't crash. Trust boundaries, threats and controls are in the [threat model](docs/concepts/threat-model.md).

## Architecture

The proxy intercepts requests with `mitmproxy` and hands text analysis to the `DLPEngine`.
Sequential replacement would corrupt the ML context, and flattening payloads would break JSON. So the engine does this instead:
1. **Recursive Traversal**: parses JSON safely and goes after strings without corrupting keys.
2. **Parallel Extraction**: static terms and ML entities are extracted at the same time.
3. **Overlap Resolution**: offsets are merged and deduplicated in `O(N log N)`.
4. **Atomic Replacement**: `[REDACTED]` tokens are applied from the end backwards, so index offsets stay valid.

## Installation

### Local Setup
```bash
git clone https://github.com/fabriziosalmi/aidlp.git
cd bmdlp
python3 -m venv venv && source venv/bin/activate
pip install poetry
poetry install
poetry run python -m spacy download en_core_web_sm
poetry run python src/cli.py start --port 8080
```

### Docker Deployment
```bash
cp .env.example .env          # then fill in both secrets
docker-compose up --build -d
curl -x http://localhost:8080 \
     --proxy-header "Proxy-Authorization: Bearer $BMDLP_PROXY_AUTH_TOKEN" \
     http://httpbin.org/ip
```
Compose publishes to `127.0.0.1` only and won't start until
`BMDLP_PROXY_AUTH_TOKEN` and `GF_SECURITY_ADMIN_PASSWORD` are set. Neither has
a fallback, so nothing ships with a credential everybody already knows.

## Configuration

The proxy uses `pydantic-settings`. Configure it through `config.yaml` or environment variables (prefix: `BMDLP_`).

**Precedence, highest first:** environment variables → `config.yaml` → built-in defaults.

> ⚠️ Before **2.1.0** it was the other way round: `config.yaml` silently beat the environment, even though this page always said otherwise. If you set both, check which values actually apply after upgrading. The proxy now logs a warning naming every `config.yaml` key that an environment variable overrides.

### `config.yaml`
```yaml
proxy:
  port: 8080
  # Loopback by default; widening it requires an auth_token (see below).
  host: 127.0.0.1
  metrics_port: 9090
  metrics_host: 127.0.0.1
  # Shared secret for Proxy-Authorization. Prefer BMDLP_PROXY__AUTH_TOKEN.
  # auth_token: null
  # Skip upstream certificate verification. Leave false; see the note below.
  upstream_insecure: false

dlp:
  static_terms_file: "terms.txt"
  ml_enabled: true
  nlp_model: "en_core_web_sm"
  # Forward with static-only redaction when the ML stage times out, instead of
  # failing the request closed. Off by default: partial redaction is a real
  # reduction in coverage, so it has to be a deliberate choice.
  degrade_to_static_on_ml_timeout: false
  secrets_provider:
    type: "vault"
    vault:
      url: "http://localhost:8200"
      path: "bmdlp/terms"
```

### Environment Variables
You can override any nested setting. For example:
```bash
export BMDLP_PROXY__PORT=8080
export BMDLP_DLP__SECRETS_PROVIDER__TYPE="vault"
export BMDLP_DLP__SECRETS_PROVIDER__VAULT__TOKEN="hvs.your_token"
```

## Usage

**Example (cURL)**:
```bash
curl -x http://localhost:8080 \
     -H "Content-Type: application/json" \
     -X POST http://httpbin.org/post \
     -d '{"prompt": "My password is super_secret_token and my name is John Doe"}'
```

**Output**:
```json
{
  "data": "{\"prompt\": \"My password is [REDACTED] and my name is [REDACTED]\"}"
}
```

## Observability

Prometheus metrics are at `http://localhost:9090/metrics` (loopback by default; see `proxy.metrics_host`).
The single process serves them; with `proxy.workers` > 1 the coordinator does, with counters
aggregated across every worker.

### Health endpoint

`GET /_health` through the proxy returns JSON. It's exempt from
`Proxy-Authorization`, so container health checks work without credentials:

```json
{"status": "ok", "version": "4.0.3", "details": {"terms_loaded": true, "ml_workers_alive": 4}}
```

You get `200` when it's healthy and `503` when a subsystem is degraded: terms failed to
load or went stale, the Vault circuit breaker is open, the ML worker pool is dead,
or the term poller stopped. The same compatibility policy as the CLI flags covers it.

### Metrics

Traffic (`bmdlp start`):

- `bmdlp_requests_total`: decisions made.
- `bmdlp_decisions_total{action}`: decisions by action (`allow`, `mask`, `block`, `review`).
- `bmdlp_entities_detected_total{type}`: sensitive entities found, by type (e.g. `EMAIL_ADDRESS`).
- `bmdlp_engine_results_total{engine,status}`: per-engine outcomes (for example a Gemma timeout).
- `bmdlp_not_enforced_total`: non-allow decisions that monitor mode let through.
- `bmdlp_latency_ms{quantile}`: decision latency p50/p95/p99 over the recent sample window.
- `bmdlp_uptime_seconds`: seconds since the pipeline started.
- `dlp_flows_seen_total`: every request the proxy saw, inspected or not (single process only;
  in cluster mode the workers see the flows).

Traffic (legacy `proxy_core` script mode only):

- `dlp_requests_total`: requests that reached DLP processing.
- `dlp_redacted_total`: requests where something got redacted.
- `dlp_pii_detected_total{type}`: PII entities found, by type (e.g. `PERSON`).
- `dlp_active_connections`: requests in flight right now.
- `dlp_latency_seconds`: histogram of time spent in DLP processing.
- `dlp_token_usage_total{direction}`: estimated tokens in and out.

Term-source health. Build any "redaction terms have gone stale" alert from
these:

- `dlp_term_reload_failures_total{source}`: failed term refreshes.
- `dlp_terms_last_reload_success_timestamp_seconds`: Unix time of the last
  successful load. Alert on its age.
- `dlp_term_poller_alive`: `1` while the refresh poller is running.

ML pool health:

- `dlp_ml_workers_alive`: live ML worker tasks.
- `dlp_ml_worker_restarts_total`: workers replaced after going over the hard
  analysis ceiling.
- `dlp_ml_degraded_total`: requests forwarded with static-only redaction after
  an ML timeout. It's only non-zero if `dlp.degrade_to_static_on_ml_timeout` is on.

`bmdlp stats` shows a summary: from the dashboard when `BMDLP_ADMIN_PASSWORD`
is set, otherwise from the metrics port. It exits with code 1 when neither is
reachable. The full set is on the metrics port.

Logs go to stdout as structured JSON. They carry the `X-Request-ID` correlation
ID, which also gets threaded into the DLP engine, so an ML failure names the
request that caused it.

## License

This project is under the MIT License. See the [LICENSE](LICENSE) file for details.
