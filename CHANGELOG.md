# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed
- **The platform is renamed from AIDLP to BMDLP.**
  - Package and CLI: `bmdlp`.
  - Environment variables: `BMDLP_*`, which replace `AIDLP_*` and `DIDLP_*`.
  - Headers: `X-BMDLP-Redacted-Header`, `X-BMDLP-Signature` and `X-BMDLP-Timestamp`, plus the `X-BMDLP` mail header.
  - Health host: `bmdlp.health`.
  - SIEM source and index: `bmdlp` and `logs-bmdlp-default`.
  - Dashboard cookie: `bmdlp_session`. Everyone signs in once more after upgrading.
  - Compatibility:
    - Variables still set under the old `AIDLP_*` / `DIDLP_*` names apply when the `BMDLP_*` name is unset, and `bmdlp start` warns about them.
    - `setup-network.bat` moves its own machine-wide variables over.
    - Context-API senders may keep signing with `X-AIDLP-Signature` / `X-AIDLP-Timestamp`.
  - SIEM searches, dashboards or index templates that match on the old source or index names need updating.
  - The default Splunk sourcetype is now `bmdlp`, and the Microsoft Sentinel custom table and stream are now
    `BMDLP_CL` and `Custom-BMDLP_CL`. Saved Sentinel destinations keep the stream they were set up with. A saved
    Splunk destination with a blank sourcetype switches to `bmdlp`, so update searches that match the old one.

### Added
- **Security intelligence** (`dual.intelligence`, dashboard **Intelligence**, **Micro-actions** and **Predictive**). See
  [docs/concepts/security-intelligence.md](docs/concepts/security-intelligence.md).
  - Adversarial evasion detection: low-and-slow aggregation, entropy and obfuscation, steganography indicators,
    GenAI prompt intent.
  - Organisational knowledge graph with collaboration mapping and approval-gated partner verification.
  - Data lineage and provenance across renames, edits and format changes.
  - Autonomous micro-actions: dynamic redaction, watermarking and trace, restricted sessions and browser
    isolation, with rate limits, a circuit breaker and human approval for high-impact actions.
  - Predictive forecasts, what-if policy simulation and comparison, and shadow policies.
- **Behavioral AI** (`dual.behavioral_ai`, dashboard **Behavioral AI**). See
  [docs/concepts/behavioral-ai.md](docs/concepts/behavioral-ai.md).
  - **Context ingestion.** HR, IAM and EDR events (Workday, SAP, Entra, Okta, Defender, CrowdStrike, SentinelOne or
    a generic format) arrive through an authenticated API, with validation and replay protection.
    - Lifecycle events add bounded, expiring, revocable risk adjustments.
    - EDR file preparation followed by an external transfer is scored as one correlated sequence.
  - **Peer groups.** Users are compared with their department and job function.
  - **Tenant-aware CASB.** Corporate, personal and external accounts are distinguished, with per-activity rules and
    optional tenant restriction headers.
  - **Explainable risk.** A risk-adaptive model with a monitor → coach → enforce rollout. It needs a behavioural
    gate and multiple indicators before it blocks.
  - **Justification analysis.** Insufficient justifications go to SOC review instead of releasing a warning.
  - **AI Security Copilot.** Incidents separate facts, conclusions and hypotheses, with event references. LLM
    narratives are validated before they are shown.
  - **Policy tuning proposals.** Proposals need approval and can be revoked.
  - **Shadow data discovery.** Candidate classifications need approval before they are added.
  - **Governed model calibration.** Includes metrics, a bias check, provenance and rollback.
  - **Access control.** Dashboard roles are auditor, SOC analyst and admin.
- **Verified user identity.** Users can sign in to the proxy with Basic credentials, checked against local accounts or
  Active Directory/LDAP. They can also sign in on the portal with local, LDAP or OIDC single sign-on (Entra ID, Okta, ADFS,
  Keycloak). Events carry the verified whoami, user ID, email, department, job title, groups, device, session and sign-in
  method. Identity headers from clients are ignored, removed and flagged. Repeated failed sign-ins lead to a lockout, and
  `require_identity` refuses anyone who isn't signed in.
- **Per-user behaviour analytics (UEBA).**
  - Each user has their own baseline of working hours, apps, sites, transfer volumes, email, GenAI use and sensitive
    data.
  - New activity is checked for anomalies against that baseline. Weekly behaviour change is detected with the
    Jensen-Shannon distance.
  - A per-user isolation forest flags days that are unusual as a whole, sequence analysis flags exfiltration chains
    (sensitive access, mass download or archive, then an external upload or GenAI submission), and an optional
    department peer comparison adds context.
  - A real-time 0 to 100 risk score comes with an explanation and the events behind each factor. Levels: low 0-29,
    medium 30-49, high 50-74, critical 75-100, each with a recommended response (allow & monitor, enhanced
    monitoring, alert & review, security investigation).
  - Strong anomalies raise requests to Alert. Blocking and review on behaviour are available, but off by default.
  - Analysts can accept, suppress or reset anomalies.
  - Profile views require a stated reason and are audited.
  - There's a retention limit, and profiles are stored encrypted.
- **Users > User intelligence** dashboard pages, with filters by user, user ID, device, IP, destination, app, sensitive
  data type, engine and action.

### Security
- **Every compressed member is read.** gzip, bzip2 and xz files (and gzip/deflate `Content-Encoding` bodies)
  are decompressed member by member; only the first used to be read while all of it went upstream. Bytes left
  over after the compressed data block the file (`unscannable.corrupted`) or the request (415). A multi-member
  gzip body is forwarded as the single member that was inspected.
- **Zip bytes outside its entries are read.** The archive comment, extra fields and bytes between or after
  entries are checked, for whole files and for upload chunks.
- **A re-sent upload chunk is read from the start.** Rewriting the start of a resumable upload (offset 0 or a
  repeated part number) used to keep the old read position, so the new content's beginning was skipped.
- **Multipart edge cases.** A `Content-Type` with two `boundary=` parameters is refused (`invalid_multipart`),
  and a file sent before the first or after the closing boundary is extracted like any other file.
 A chunk of a resumable upload whose end never came (an
  open-ended or inflated `Content-Range` total, tus `Upload-Offset` with no length, an S3 part) was held back
  for later and let through unread. What has arrived so far is now read with every chunk; partial 7z, rar and
  bzip2 files, which can't be read before their end, are blocked as unscannable.
- **Multipart preamble and epilogue are inspected.** Text before the first boundary, after the closing one,
  and parts placed after an early close were forwarded without being checked.
- **Too many encoded values fail closed.** Once the decoding budget (500 derived segments) was spent, the
  remaining base64 and similar values were silently left undecoded. The request is now unscannable (oversized).
- **Cluster RPC can't be stalled by a silent connection.** The key handshake
  now runs per connection with a 10-second deadline, instead of on the single
  accept thread, so a local process that connects and sends nothing no longer
  blocks every worker's calls to the coordinator.
- **Dashboard login with a non-ASCII username** shows "Invalid username or
  password" instead of a server error.
- **TLS bypass follows the CONNECT target.** A bypass host listed in the SNI no
  longer exempts a tunnel to a different host; mismatched tunnels are inspected.
- **Host header must match the target.** On the forward proxy, a request whose
  `Host` header names a different host than the connection is refused (400
  `host_mismatch`), and policy, logs and AI context use the real target host.
  The destination given to the AI engine is stripped to hostname characters.
- **SSRF guard covers more internal ranges.** Shared address space
  (100.64.0.0/10, including cloud metadata at 100.100.100.200), IPv6 site-local
  (fec0::/10), any non-global address, and IPv4 addresses embedded in IPv6
  (mapped, 6to4, Teredo) are treated as internal.
- **SMTP senders are checked.** With `dual.smtp.internal_senders_only` (default
  on) and `internal_domains` set, MAIL FROM and the `From` header must be in an
  internal domain (553 / 550 otherwise).
- **Mail headers are inspected.** Free-text headers and address display names in
  every MIME part are scanned; a sensitive header blocks the message, since
  masking and encryption keep headers unchanged.
- **Disguised text on mail and REST.** Confidential terms written backwards or
  in ROT13 are detected (keyword terms only, to avoid false positives), and
  uuencoded blocks inside plain text are decoded and scanned.
- **Older settings keys are locked down on start.** A `settings.key` created
  before the Windows ACL fix kept its folder's inherited ACL; it is now limited
  to the service account, SYSTEM and Administrators every time it is loaded.
- **Docs workflow actions pinned to commit SHAs**, like the other workflows.
- **filelock 4.4.2** in `poetry.lock` (local lock-race CVEs fixed in 4.3.0).
- **Requests that could not be inspected are blocked instead of forwarded.**
  An unsupported `Content-Encoding` (`x-gzip`, `gzip, identity`, ...), a
  charset other than UTF-8 / ASCII / ISO-8859-1, UTF-16/32 JSON carrying
  sensitive data, and any unexpected error in the request hook now return
  415 or 500 instead of reaching the upstream unredacted.
- Keyword offsets no longer drift after characters whose lowercase form is
  longer (`İ`), which left the matched term in the clear.
- Redaction now also covers JSON keys and numbers, query-string keys, URL path
  segments, header names and values (keyword stage only), and percent-encoded
  multipart `name` / `filename` / `filename*` parameters. A header whose name
  matches a term is renamed to `X-AIDLP-Redacted-Header`.
- A body declared as binary (`image/*`, ...) is only skipped when its bytes
  are binary too.
- WebSocket, raw TCP and UDP flows are refused, streamed bodies are disabled,
  and the proxy refuses to relay when `stream_large_bodies`, `ignore_hosts`,
  `allow_hosts`, `tcp_hosts` or `udp_hosts` is set.
- `/_health` is answered only on loopback or the `aidlp` / `aidlp.health`
  hosts; version and details are returned to authenticated callers only.
- Logged URLs no longer include the query string.
- `aidlp add-term` with no argument prompts without echo, keeping the term out
  of shell history.
- The image and CI install tornado 6.6.1 (GHSA-pcg2-g6cj-q92c,
  GHSA-pw9p-v7r6-gx4p, GHSA-r4j5-9xpp-3985, GHSA-5cjw-f85j-cv6r) from the
  hash-pinned `requirements-overrides.txt`, overriding mitmproxy 12.3.1's
  `tornado<=6.5.10` cap; the build asserts the version.
- The CI spaCy model download is hash-pinned; the docs build uses Node 22.
- **Upstreams are default-deny for internal addresses (SSRF).** Loopback,
  private, link-local (cloud metadata), CGNAT, multicast and reserved targets,
  including IPv4-mapped IPv6 and names resolving to them, are refused (502).
  New options `proxy.allowed_upstreams` and `proxy.allow_internal_upstreams`.
  A CONNECT host or `Host` matching a term is refused (403
  `sensitive_hostname`). The connection is pinned to the vetted IP (every
  resolved address must pass), so DNS rebinding between check and connect
  no longer reaches an internal address; the hostname is restored after
  connect for SNI and certificate verification.
- JSON bodies that do not parse cleanly (trailing data) are refused with 400
  `invalid_json`; a UTF-8 BOM is stripped before parsing. Escaped JSON inside
  other media types is decoded and redacted.
- A residual check (`inspect_metadata`) refuses with 403
  `unredactable_sensitive_data` when a term survives in percent-encoded,
  HTML-entity, full-width or zero-width-split form, in base64, in gzip / zip /
  PDF content, in binary-declared bodies, in multipart parts with another
  charset or transfer encoding, in protocol headers, or in HTTP/2 trailers.
  Expansion is capped (50 MB → 413); encrypted archives give 415.
- Multipart bodies are redacted part by part: part headers get the keyword
  stage only, so ML no longer corrupts `Content-Disposition`.
- All non-credential headers are now scanned (`Accept-*`, custom headers);
  an invalid or sensitive `X-Request-ID` is replaced.
- `Authorization`, `x-api-key` and `api-key` are checked but never rewritten
  (upstream logins keep working): a term in the raw, decoded or Basic
  `user:pass` value is refused with 403 `unredactable_sensitive_data`. Opt
  out with `proxy.scan_credential_headers: false`. `Proxy-Authorization` is
  stripped before forwarding.
- ML entity detection also runs on deobfuscated (percent-, entity-, width-
  encoded) and base64-decoded text; a person or other entity hidden that way
  is refused.
- Client-side TLS: only ECDHE with AES-GCM / ChaCha20 is offered (static-RSA
  and CBC-SHA1 suites refused) unless `ciphers_client` is set, and a
  `tls_version_client_min` / `tls_version_server_min` below TLS 1.2 is refused
  at startup.
- CONNECT authentication compares bytes, so a non-ASCII token no longer
  raises and opens the tunnel; any error in the CONNECT hook answers 403.
- `aidlp` CLI metrics request has a 10 s timeout.
- The residual check also catches terms written with Cyrillic/Greek
  look-alike letters, spaced or punctuated letter by letter, hex-encoded,
  reversed or ROT13 (keyword stage), and short base64 in query values and
  path segments. The hostname pin is restored on open connections again.
- Dual mode: e-mail, JWT and connection-string patterns are linear-time;
  custom rules run on `regex` with a 0.25 s limit (timeout = engine failure)
  and catastrophic patterns are rejected when saved.
- Dual mode: onboarding is a hash-verified one-liner (Settings page);
  `setup.ps1` pins the CA and agent hashes, and the agent only opens this
  server's notice URLs. The PAC port has a 15 s idle timeout and serves at
  most 64 connections at once.
- Dual mode dashboard: logout revokes the session server-side, unknown
  `Host` names get 400 (`DIDLP_ALLOWED_HOSTS` adds names), and responses carry
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Dual mode: `data/settings.key` is ACL-restricted on Windows and can live
  elsewhere (`DIDLP_SETTINGS_KEY_FILE`); agent-reported user names are
  labelled self-reported and a changed user on the same IP is flagged.
- `poetry.lock` regenerated to match `pyproject.toml` (adds `regex`).
- `docker-compose.yml`: Prometheus 3.16.0 and Grafana 13.3.2, digest-pinned;
  `host.docker.internal` mapping removed; obsolete `version:` key dropped.
  Verified: image build, non-root container, `promtool check config`, scrape
  target `up`, Grafana datasource and query.

### Fixed
- HTTPS through an authenticated proxy: requests inside a CONNECT tunnel that
  was authorised no longer get 407.
- Dashboard: signing in now survives a restart (e.g. the automatic restart after
  a source change), so admins are no longer sent back to the login page.
  Session ids are kept hashed in the encrypted settings; logout still revokes.
- Prometheus metrics: `bmdlp start` never opened the metrics port, so the bundled
  Prometheus/Grafana stack collected nothing. The single process (or, with
  several workers, the coordinator) now serves `bmdlp_*` decision metrics
  aggregated across workers on `proxy.metrics_port`. Legacy request counters that
  the dual pipeline never updated are no longer exported there.
- `bmdlp stats` exits with code 1 when neither the dashboard nor the metrics port
  answers, and reads the new `bmdlp_*` metrics.
- `poetry.lock` was missing seven runtime dependencies, so `poetry export` (and
  the Docker build) failed. `rapidocr-onnxruntime` is limited to Python < 3.13,
  the versions it publishes wheels for.
- Dashboard uploads (EDM datasets, fingerprints) are closed after reading
  instead of being left to the garbage collector.

## [4.0.3] - 2026-10-31

### Fixed
- **The Docker image starts again.** The build installed the exported
  requirements with `pip install --prefix=/install` into the same interpreter
  that holds Poetry, and pip skipped every pin that one of Poetry's own
  dependencies already satisfied at the same version, so those packages never
  reached the image. 4.0.1 shipped without `shellingham` (`aidlp` failed with
  `ModuleNotFoundError` at startup) and 4.0.2 without `cryptography`,
  `certifi`, `cffi`, `typing-extensions` and others (`mitmdump` could not
  start). The install now uses `--ignore-installed`.
- The image build now runs `pip check`, `mitmdump --version` and imports the
  proxy and DLP engines, so an image that cannot start fails the build
  instead of being published.

## [4.0.2] - 2026-10-31

### Security
- Dependencies with published advisories are updated in the image:
  brotli 1.2.1, certifi 2026.10.23, cryptography 50.0.2 (with pyOpenSSL
  26.4.0 and presidio-anonymizer 2.2.366), filelock 4.2.5, h2 4.4.1,
  msgpack 1.2.4, pyasn1 0.6.5, setuptools 84.2.1, tornado 6.5.10, urllib3
  2.8.0 and werkzeug 3.1.9. mitmproxy moves to 12.3.1, whose dependency caps
  had held most of them back in 12.2.3.
- Three tornado advisories fixed only in tornado 6.6 stay acknowledged in
  `osv-scanner.toml`, until 2026-12-06: mitmproxy 12.3.1 still caps tornado
  at 6.5.10, and aidlp never loads the vulnerable modules (`tornado.httputil`,
  `tornado.http1connection`, `tornado.web`), measured with a running proxy.
  The 35 entries that no longer matched anything are removed.

### Fixed
- `proxy_core.py` imports `JsonFormatter` from `pythonjsonlogger.json`, where
  python-json-logger 3.1 and later keep it; the old module is a deprecated
  shim. The dependency floor rises to python-json-logger 3.1.0.
- The documentation site deploys again (mermaid stays on 11, which the
  VitePress mermaid plugin supports).

### Changed
- The supported Python range is `>=3.12,<3.15`, which presidio-anonymizer
  declares; with an open upper bound Poetry resolved an older presidio that
  capped cryptography below the fixed release.

## [4.0.1] - 2026-09-07

### Fixed
- `proxy_core.py` puts its own repo root on `sys.path`. It resolved
  `from src...` only because `cli.py` exported `PYTHONPATH` before exec'ing
  mitmdump; driving mitmdump directly — which the deployment guide does —
  bypassed that and the import failed before the addon was constructed.
- `aidlp stats` reports PII entities detected. `dlp_pii_detected_total` is
  emitted per type, so the command's unlabelled pattern could never match it.
- The Vault HTTP call is bounded by the new `vault.timeout` (default 10s). The
  circuit breaker counts failures, so a Vault that was slow but not yet
  erroring could stall a fetch without incrementing the count that opens it.
- A duplicate `dlp:` key in README's `config.yaml` example made it invalid
  YAML.

### Added
- `dlp.degrade_to_static_on_ml_timeout` (default **false**). When an ML timeout
  is the only failure, the request can be forwarded with the static-keyword
  redaction that already completed instead of failing closed. Off by default:
  reducing detection coverage is a deliberate choice, not a default. While on,
  each occurrence is recorded in the request stats, counted on
  `dlp_ml_degraded_total`, and logged with the request id.
- README's Observability section documents every exposed metric, grouped by
  purpose, and states that `aidlp stats` surfaces only a subset.

## [4.0.0] - 2026-09-07

Sweep of the remaining audit findings. Two changes alter an existing contract,
hence the major.

### ⚠️ BREAKING
- **Unknown keys inside a config section are now rejected.** `ProxyConfig`,
  `DLPConfig`, `SecretsProviderConfig` and `VaultConfig` set `extra="forbid"`,
  so a misspelled nested key fails at startup instead of being dropped while
  the default silently applied. Unknown *top-level* sections are still ignored
  (a stray `AIDLP_*` variable must not stop the proxy) but are now named in a
  startup warning.
- **`GET /_health` returns JSON, not plain text.** The body is
  `{"status", "version", "details"}`. A probe matching on the literal `OK`
  needs updating; one checking the status code does not.

### Fixed
- `secrets_provider.type` is a `Literal["file","vault"]`, and `type: vault`
  without a `vault:` section is rejected. `"Vault"`, `"VAULT"` or a typo used
  to fall through to the file provider silently.
- `ml_threshold` is constrained to `[0, 1]`. Above 1.0 every score comparison
  was false, so ML redaction stopped flagging anything while stats looked
  normal.
- `DLPAddon.done()` now shuts the engine down; it previously only logged, so
  the worker tasks and the poller outlived the addon.
- `shutdown()` resets `workers`/`poller_task`, so a later `start_workers()`
  actually respawns. It used to see the cancelled-but-non-empty lists as live
  and spawn nothing, leaving an engine with no workers at all. `aclose()` is
  the awaiting variant; `done()` cannot be async because mitmproxy triggers
  DoneHook through `invoke_addon_sync`, which rejects coroutine hooks.
- Enqueueing for ML analysis is bounded by `ml_timeout`. With a full queue the
  `put()` blocked forever, hanging the request instead of failing closed.
- A stuck ML worker is recycled by a watchdog. `asyncio.to_thread` cannot be
  cancelled, so one pathological input used to occupy a worker indefinitely
  and drain a fixed pool to zero capacity.
- A missing terms file is announced. Seeding three placeholder words looked
  exactly like a successful load.
- The 413 response uses the documented `{"error": {...}}` JSON shape.
- Every flow is counted before the inspection gate; requests with neither body
  nor query string passed through completely untelemetered.
- Redaction substitutes in one pass instead of repeated slice-assignment, so
  cost no longer grows with spans x text length.
- `docker-compose.yml` mounts `terms.txt` and `config.yaml`, and the CA volume
  points at `/home/appuser/.mitmproxy` — the image runs as `appuser`, so the
  documented `/root/.mitmproxy` persisted nothing and the CA was regenerated
  on every recreate.
- Both Dockerfile stages are pinned by digest, and the build backend is
  constrained, so the same commit rebuilds to the same artefact.
- CLI failures exit with distinct codes (3 mitmdump missing, 4 empty term,
  5 Vault-managed terms) instead of all returning 1.

### Added
- `--version` and a `version` command; the running version also appears in the
  `/_health` body. A test asserts it never drifts from `pyproject.toml`.
- `dlp.ml_workers` and `dlp.ml_queue_maxsize`: the pool size and queue depth
  were literals in the source.
- Metrics for the quiet failures: `dlp_term_reload_failures_total`,
  `dlp_terms_last_reload_success_timestamp_seconds`, `dlp_term_poller_alive`,
  `dlp_ml_workers_alive`, `dlp_ml_worker_restarts_total`, `dlp_flows_seen_total`.
- `/_health` consults real state: terms loaded and fresh, circuit breaker,
  worker liveness, poller liveness.
- The request correlation id reaches the engine, so an ML failure names the
  request that caused it.
- `DLPEngine(dlp_config=...)` takes its configuration by parameter instead of
  reading the global singleton, and metrics startup moved out of the addon
  constructor into `build_addon()`.

### Documentation
- `architecture.md` no longer claims the two extraction passes run in
  parallel; they are sequential within a request, and it says why that does
  not cost accuracy.
- The published image bundles only `en_core_web_sm`; the config reference now
  says so next to the `nlp_model` options.
- `/_health` is documented, and the availability consequences of the
  single-instance reference deployment are stated.

## [3.1.0] - 2026-09-07

### Fixed
- **`terms.txt` is now written atomically.** `aidlp add-term` appended in place,
  so a kill between `open()` and the buffered write reaching disk could leave
  anything from no change at all to a truncated trailing line — which the next
  start loaded as a redaction keyword. The CLI now snapshots the current file to
  `terms.txt.bak`, writes the full contents to a temp file in the same
  directory, `fsync`s it, and renames it into place, `fsync`ing the directory so
  the rename itself is durable. It also no longer writes a leading blank line.
- **The file provider is polled too.** `start_workers()` created the reload task
  only when the secrets provider was `vault`, so after `aidlp add-term` a
  running proxy kept redacting from its original in-memory keyword set
  indefinitely — while the CLI told the operator to "wait for hot-reload". Every
  provider now gets a poller. The file provider is checked by mtime and size, so
  an untouched file costs a `stat` rather than a rebuilt keyword set.
- **Loaded terms are validated.** Every non-blank line became a keyword
  verbatim, so a corrupted entry surfaced later as wrong redaction behaviour
  instead of a load-time error. Entries over 512 characters, or containing
  control characters, are now skipped with a warning naming the position and
  reason — never the term itself, since these are secrets. A `terms.txt` that is
  not valid UTF-8 is treated as a failed fetch, so the engine keeps its last
  known-good keywords.

### Added
- `terms.txt.bak`, written before every mutating write, with the restore
  procedure documented in the configuration reference and the deployment guide
  and covered by a test. There was previously no way, coded or documented, to
  recover a damaged terms file.
- `dlp.reload_interval` (default `60.0`): how often the poller re-reads the term
  source. Previously hardcoded to 60 seconds inside the Vault-only poller.
## [3.0.0] - 2026-09-07

### ⚠️ BREAKING: the proxy no longer relays for anonymous callers

`DLPAddon.request` forwarded every request once DLP redaction had run, with
nothing establishing who the caller was. Combined with a default bind of
`0.0.0.0`, any host that could reach the port could use the proxy to fetch
whatever upstream a request named, and could read the unauthenticated
Prometheus endpoint. An open relay is a poor thing for a data-loss-prevention
appliance to be.

- Added `proxy.auth_token`. When set, callers must present
  `Proxy-Authorization: Bearer <token>` or `Basic base64(anyuser:<token>)`;
  anything else gets `407` with a `Proxy-Authenticate` challenge. The
  comparison is constant-time, and the header is **stripped before the request
  is forwarded** so the secret never reaches the upstream.
- `CONNECT` is authorised in `http_connect`, before the tunnel exists —
  checking only in `request()` would let an unauthenticated caller open it
  first.
- `proxy.host` now defaults to **`127.0.0.1`** instead of `0.0.0.0`.
- Binding a routable interface with no `auth_token` is **refused**. The refusal
  is logged at CRITICAL, which mitmproxy treats as fatal during startup, so the
  process exits rather than listening at all; verified end to end. If the addon
  is driven some other way, every request is answered `403` instead of relayed.
  On loopback without a token it runs normally, with a warning.
- Added `proxy.metrics_host` (default `127.0.0.1`). The Prometheus listener had
  no `addr` at all, so it bound every interface; it is deliberately a separate
  knob, so exposing the proxy does not silently expose its metrics.
- `/_health` remains reachable without credentials, for container health checks.

`docker-compose.yml` published `8080:8080`, `9090:9090`, `9091:9090` and
`3000:3000` to every host interface, which bypassed `proxy.host` entirely.
All four are now bound to `127.0.0.1`. Inside the container the proxy still
binds `0.0.0.0` — it has to, both for port publishing and for Prometheus to
scrape `dlp-proxy:9090` — which is why the loopback publishing is what actually
contains it.

The bundled Grafana shipped `GF_SECURITY_ADMIN_PASSWORD=admin`. That default is
gone; both it and `AIDLP_PROXY_AUTH_TOKEN` are now declared with `:?` so compose
refuses to start rather than fall back to a credential committed in the repo.
See the new `.env.example`.

### Migration
- Running on loopback for local development: nothing to do, beyond a warning.
- Exposing the proxy to anything else: set `proxy.auth_token`
  (`AIDLP_PROXY__AUTH_TOKEN`, e.g. `openssl rand -hex 32`) and have callers send
  the `Proxy-Authorization` header. Without it the proxy will refuse to relay.
- Using `docker compose`: copy `.env.example` to `.env` and fill in both
  secrets. `docker compose up` now fails fast if either is missing.
- A shared secret is a floor, not per-caller identity. Beyond a single trusted
  host, put an authenticating reverse proxy in front.

## [2.1.0] - 2026-08-13

### Changed: environment variables now take precedence over `config.yaml`

They always should have. Both the README and `docs/reference/config.md` stated
it plainly. But `config.yaml` was loaded via `AppConfig(**raw_config)`, and in
`pydantic-settings` constructor arguments outrank every other source — so the
file quietly beat the environment.

The consequences were exactly the kind that go unnoticed:

- `AIDLP_PROXY__UPSTREAM_INSECURE=false`, set to harden a deployment, could be
  undone by a stale `upstream_insecure: true` in a file — re-disabling the
  upstream certificate verification that 2.0.0 had just made the default.
- `AIDLP_DLP__ML_ENABLED=true` could be overridden into disabling ML redaction
  entirely, leaving static term matching as the only protection, with nothing
  announcing the downgrade.
- `docker-compose.yml` ships `AIDLP_*` variables and assumes they win. They only
  did because the image happens not to contain a `config.yaml`.

Precedence is now, highest first: **environment → `config.yaml` → defaults**.
Sources merge key by key, so setting one variable no longer discards the rest of
a section.

### Added
- Startup logs a warning naming every `config.yaml` key an environment variable
  overrides, so the conflict is stated rather than silent.

### Migration
If you run with both a `config.yaml` and `AIDLP_*` variables covering the same
keys, your effective configuration changes with this release. The new startup
warning names precisely which keys are affected; confirm the resulting values
are the ones you want, especially `proxy.upstream_insecure` and `dlp.ml_enabled`.

## [2.0.0] - 2026-08-13

### ⚠️ BREAKING: upstream TLS certificates are now verified

Through 1.x, `proxy.ssl_bump` defaulted to `true`, and its only effect was to
pass `--ssl-insecure` to mitmproxy — **disabling verification of the upstream
server's certificate**. The name promised TLS interception and the documentation
described it as "Enables HTTPS interception", but neither was true. The practical
result: every stock deployment accepted any certificate the upstream presented,
so the prompts this proxy exists to protect could be intercepted and altered in
transit by anything that could answer for the endpoint.

**Verification is now on by default.**

- Added `proxy.upstream_insecure` (default `false`), and the matching
  `--upstream-insecure` flag, as the explicit and only way to skip verification.
- Enabling it logs a warning on every startup, from both the CLI and the
  mitmproxy addon, so the state is visible even when `mitmdump` is driven
  directly.
- `proxy.ssl_bump` and `--ssl-bump` are **deprecated and inert**. Setting either
  prints a deprecation notice and changes nothing.

**Migration.** If you talk to an upstream with a private CA or a self-signed
certificate and change nothing, connections will now fail with a certificate
error. That is intended. Either trust the CA on the host, or opt back in with:

```yaml
proxy:
  upstream_insecure: true   # accepts ANY upstream certificate
```

HTTPS interception towards *clients* is unaffected — that was always mitmproxy's
own behaviour and never depended on this setting.

### Fixed
- `aidlp start` could not start at all: it passed `--ssl-version-client` and
  `--ssl-version-server`, removed from mitmproxy years ago, and mitmdump exited
  with "unrecognized arguments".
- DLP was fail-open in three ways despite the fail-closed claim: a Vault outage
  silently emptied the static term list; `Content-Type: application/octet-stream`
  (or no header) bypassed body inspection entirely; query strings were never
  inspected.
- A disconnecting client could kill the ML workers permanently, after which every
  request hung forever rather than failing closed.
- The Docker image could not build (it copied a `poetry.lock` that was never
  committed) and CI resolved dependencies that contradicted `pyproject.toml`.

### Changed
- Removed `upstream.default_scheme`, which no code ever read.
- `proxy.port` and `proxy.host` are now actually honoured by `start`.
- The image is built on every pull request, not only on tags.

## [1.9.7] - 2025-12-04

### Added
- **Local Docker Setup**: Added `docker-compose.yml` configuration for running the DLP Proxy, Prometheus, and Grafana locally.
- **Observability**: Added `prometheus.yml` and configured Grafana for real-time metrics visualization.
- **Verification Script**: Added `test_local_setup.py` to verify the proxy and DLP functionality with LM Studio.
- **Documentation**: Updated `docs/guide/architecture.md` with a new Observability section and updated sequence diagram.

### Fixed
- **Docker Build**: Resolved `apt-get` hash mismatch errors in the Dockerfile by cleaning apt lists.
- **Linting**: Fixed flake8 errors in `test_local_setup.py`.
