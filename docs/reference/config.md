# Configuration Reference

IAI ITC DLP reads its settings from `config.yaml` in the root directory.

## Structure

```yaml
proxy:
  # ... network and access settings ...
dlp:
  # ... engine settings ...
```

## Proxy Settings

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `port` | `int` | `8080` | TCP port the proxy listens on for incoming connections. |
| `host` | `string` | `127.0.0.1` | Interface to bind. Loopback by default; see the warning below before widening it. |
| `metrics_port` | `int` | `9090` | Port for the Prometheus metrics server. |
| `metrics_host` | `string` | `127.0.0.1` | Interface for the metrics server. Separate from `host` so exposing the proxy does not silently expose its metrics. |
| `auth_token` | `string` | `null` | Shared secret callers present in `Proxy-Authorization`. Required to bind anything but loopback. |
| `allowed_upstreams` | `list[string]` | `null` | If set, only these hosts may be reached: exact names or `*.example.com` suffixes. Others get `403 upstream_not_allowed`. Listed hosts may also be internal. |
| `allow_internal_upstreams` | `bool` | `false` | Allow loopback, private, link-local and other internal upstream addresses. Off by default to prevent SSRF (e.g. cloud metadata at `169.254.169.254`). |
| `scan_credential_headers` | `bool` | `true` | Check `Authorization`, `x-api-key` and `api-key` for terms (raw, decoded, Basic `user:pass`) and refuse with 403 on a hit. Values are never rewritten. Turn off only if your terms include your own API keys. |
| `upstream_insecure` | `bool` | `false` | Skip verification of the upstream server's TLS certificate. **Leave this off.** See the warning below. |
| `ssl_bump` | `bool` | - | **Deprecated in 2.0.0 and inert.** Setting it only prints a warning. |

::: danger upstream_insecure disables a security control
Turning `upstream_insecure` on makes the proxy accept **any** certificate the
upstream presents, so the prompts it forwards can be intercepted and altered in
transit. Redaction won't protect you from that.

Only use it against a known upstream with a private CA, never on the open
internet. While it's on, the proxy logs a warning at every startup.
:::

::: warning Renamed from `ssl_bump` in 2.0.0
Despite the name, and despite what this page used to say, `ssl_bump` never
enabled TLS interception. Its one real effect was turning off upstream
certificate verification. And it defaulted to `true`, so every stock
deployment accepted any upstream certificate.

Verification is now on by default. If you relied on the old behaviour, set
`upstream_insecure: true` explicitly. HTTPS interception itself hasn't changed
and still needs the CA certificate on clients. mitmproxy always handled that,
not this setting.
:::

::: danger The proxy authorises nobody without `auth_token`
`aidlp` doesn't identify its callers. Anything that can reach the port can use
it to relay requests to whatever upstream they name, and can read the
unauthenticated Prometheus endpoint.

So since **3.0.0**:

- `host` and `metrics_host` default to `127.0.0.1` instead of `0.0.0.0`.
- Binding a routable interface without an `auth_token` is **refused**. The
  refusal is logged at CRITICAL, which mitmproxy treats as fatal during
  startup, so the process exits instead of listening. If the addon runs
  anyway, every request gets a `403` instead of being relayed.
- With a token set, callers send `Proxy-Authorization: Bearer <token>` or
  `Basic base64(anyuser:<token>)`. The header is stripped before the request is
  forwarded, so the secret never reaches the upstream.
- `/_health` stays reachable without credentials, for container health checks.

Generate a token with `openssl rand -hex 32` and pass it in through
`AIDLP_PROXY__AUTH_TOKEN`. Don't commit it to `config.yaml`.
:::

::: warning Internal upstreams are refused by default
Requests name their own destination, so the proxy refuses upstreams that
resolve to loopback, private, link-local, CGNAT or reserved addresses (502).
If your LLM endpoint is internal, list it in `allowed_upstreams` instead of
setting `allow_internal_upstreams: true`. Connections are pinned to the IP
address that was checked, so a DNS answer that changes after the check is ignored.
:::

::: info Client TLS policy
Clients need TLS 1.2 or newer with ECDHE and AES-GCM or ChaCha20. To override
the cipher list, set mitmproxy's `ciphers_client`. A TLS minimum below 1.2 is
refused at startup.
:::

## DLP Settings

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `static_terms_file` | `string` | `terms.txt` | Path to the file containing static keywords. Ignored if provider is `vault`. |
| `ml_enabled` | `bool` | `true` | Enables the ML-based PII detection engine (Presidio). |
| `reload_interval` | `float` | `60.0` | How often the background poller re-reads the term source, in seconds. Applies to the file provider as well as Vault. |
| `ml_threshold` | `float` | `0.5` | Confidence threshold (0.0-1.0). Higher values reduce false positives but may miss some PII. |
| `nlp_model` | `string` | `en_core_web_sm` | SpaCy model to use. Options: `en_core_web_lg` (accurate), `en_core_web_sm` (fast). **The published Docker image bundles only `en_core_web_sm`**; see the note below. |
| `entities` | `list` | `null` | List of entities to detect (e.g., `["PERSON", "EMAIL_ADDRESS"]`). `null` detects all supported types. |
| `replacement_token` | `string` | `[REDACTED]` | The string used to replace sensitive data. |
| `secrets_provider.type` | `string` | `file` | Source of static terms. Options: `file`, `vault`. |
| `secrets_provider.vault.url` | `string` | - | URL of the Vault server (e.g., `http://localhost:8200`). |
| `secrets_provider.vault.path` | `string` | - | Path to the KV secret (e.g., `aidlp/terms`). |
| `secrets_provider.vault.token` | `string` | - | Vault token. **Recommended:** Use `VAULT_TOKEN` env var instead. |

### The terms file

`terms.txt` is rewritten atomically. `aidlp add-term` copies the current file to
`terms.txt.bak`, writes the full new contents to a temporary file in the same
directory, `fsync`s it, and renames it into place. If a run gets interrupted, you're left
with the old file or the new one, never a truncated trailing line.

**To restore** the previous known-good state:

```bash
cp terms.txt.bak terms.txt
```

A running proxy picks that up within `reload_interval` seconds. No restart
needed. `terms.txt.bak` only holds the state from just before the last
`add-term`. It's a recovery point, not a history. If you need more than that,
put `terms.txt` under version control or in your normal backup schedule.

Entries are validated on load. Blank lines are ignored. Entries longer than 512
characters, or containing control characters, are skipped with a warning that
names the position and reason (never the term itself, since these are secrets).
If `terms.txt` isn't valid UTF-8, it counts as a failed fetch: the proxy keeps
its last known-good keywords instead of redacting from a mangled file.

::: warning `en_core_web_lg` needs a custom image
The Dockerfile installs only `en_core_web_sm`, which saves roughly 800MB of
image size. So if you set `nlp_model: en_core_web_lg` and deploy with
`docker-compose`, startup fails with a "model not found" error. The fix the
troubleshooting guide suggests (`python -m spacy download en_core_web_lg`)
can't run inside the shipped container either. The final stage has no pip, no
poetry and no build tools.

To use the large model, build your own image with the extra
`pip install --no-deps <en_core_web_lg wheel>` line, or run outside Docker.
:::

## Environment Variables

Any setting can come from an `AIDLP_`-prefixed variable, with `__` to step into
nested keys. For example, `AIDLP_DLP__SECRETS_PROVIDER__TYPE` maps to
`dlp.secrets_provider.type`.

### Precedence

Highest first:

1. Environment variables (`AIDLP_*`)
2. `config.yaml`
3. Built-in defaults

Sources merge key by key, so setting one variable doesn't throw away the rest
of a `config.yaml` section.

::: warning Reversed in 2.1.0
Before 2.1.0, `config.yaml` was loaded as constructor arguments, and those
outrank every other source in `pydantic-settings`. So the file **beat** the
environment. That's the opposite of what this page and the README described,
and the opposite of what `docker-compose.yml` assumed.

It went wrong quietly. An `AIDLP_PROXY__UPSTREAM_INSECURE=false` meant to
harden a deployment could be undone by a stale `upstream_insecure: true` in a
file. An `AIDLP_DLP__ML_ENABLED=true` could be silently overridden, switching
ML redaction off altogether.

Since 2.1.0 the order above holds. Startup also logs a warning naming every
`config.yaml` key that an environment variable overrides.
:::

Other variables:

- `VAULT_TOKEN`: Authentication token for HashiCorp Vault.

## Full Configuration Example

```yaml
# config.yaml
proxy:
  # The port the proxy listens on for incoming traffic
  port: 8080
  # Interface to bind. Loopback unless you have set an auth_token.
  host: 127.0.0.1
  # The port for Prometheus metrics
  metrics_port: 9090
  # The metrics endpoint is unauthenticated; keep it off the network.
  metrics_host: 127.0.0.1
  # Shared secret for Proxy-Authorization. Prefer AIDLP_PROXY__AUTH_TOKEN.
  # auth_token: null
  # Skip verification of the upstream certificate. Leave this false.
  upstream_insecure: false

dlp:
  # Path to file containing static sensitive terms (one per line)
  static_terms_file: "terms.txt"

  # Enable Machine Learning based detection
  ml_enabled: true

  # Confidence threshold (0.0 - 1.0)
  # Higher = fewer false positives, potentially more missed PII
  ml_threshold: 0.8

  # NLP Model to use
  # "en_core_web_lg" (Accurate, Slower)
  # "en_core_web_sm" (Fast, Less Accurate)
  nlp_model: "en_core_web_sm"

  # Specific entities to detect. If null, detects all.
  # See Presidio docs for full list.
  entities:
    - "PERSON"
    - "PHONE_NUMBER"
    - "EMAIL_ADDRESS"
    - "CREDIT_CARD"

  # String to replace sensitive data with
  replacement_token: "[REDACTED]"

  # Secrets Provider Configuration
  secrets_provider:
    # "file" or "vault"
    type: "vault"
    vault:
      url: "http://localhost:8200"
      path: "aidlp/terms"
      # Token can also be set via VAULT_TOKEN env var
      # token: "hvs.xxx"
```
