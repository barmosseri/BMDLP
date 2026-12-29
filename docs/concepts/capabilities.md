# Inspection capabilities

This page covers what BMDLP inspects, how it does it, and the config keys that control each part.
Every key lives in `config.yaml` and can also be set with an `BMDLP_` environment variable
(for example `BMDLP_DUAL__FAILURE_MODE=fail_open`).

## Two engines that keep each other current

The rules engine (regex, validators, Presidio, keyword lists) and the AI engine look at the same original request
on their own, at the same time. Their findings are then correlated. On top of that they sync in both directions:

- **Rules to AI.** When only the rules engine found something, the AI gets a second, targeted call with the rule
  hits as hints and answers confirm or refute. Confirmed hits count as agreement.
- **AI to rules.** Values only the AI keeps finding are tracked by a keyed fingerprint, never the raw value. After
  `min_occurrences` confident sightings, or one analyst confirmation, they wait for approval on the AI & Learning
  page. Once approved, the rules engine detects them too (detector `learned`). An analyst marking one as a false
  positive rejects it.
- **False positives** confirmed by analysts are shown to the AI as negative examples.

```yaml
dual:
  sync:
    reconcile: true
    auto_learn: true
    min_occurrences: 3
    min_confidence: 0.8
    requires_analyst_confirmation: true
```

## Detection methods

| Method | What it catches | Entity type |
|---|---|---|
| Regex and validators | Cards (Luhn), IBAN, national IDs, keys, tokens, passwords | `CREDIT_CARD`, `AWS_KEY`, ... |
| Keywords | Your terms in `terms.txt` or Vault | `CONFIDENTIAL_TERM` |
| Exact Data Matching | Records from a dataset you load, when `edm_min_fields` fields of one record show up close together | `EDM_MATCH` |
| Document fingerprinting | Partial copies of registered documents (winnowing over word shingles) | `DOC_FINGERPRINT` |
| Intellectual property | Confidentiality markings, patent markers, source code, project code names | `CONFIDENTIALITY_MARKING`, `PATENT_MARKER`, `SOURCE_CODE`, `PROJECT_CODENAME` |
| AI | Anything the model recognises from context | whatever the model reports |

EDM datasets and fingerprinted documents are stored as hashes only. EDM compares digits exactly after stripping
formatting, so `+972 54...` and `054...` don't match each other. Load both forms if you need both.

## Source code

`SOURCE_CODE` doesn't fire on a single keyword. Each text gets two independent scores: **code confidence** (how
sure it is that this is source code) and **data sensitivity** (how much it matters if the code is the
organisation's own or carries secrets). Not all code is sensitive, and not all sensitive data is code.

Code confidence is built from distinct syntax signatures, each counted once:

| Signature | Points |
|---|---|
| Function declaration (Python `def`/`async def`, JavaScript, Java/C#, Go `func` incl. methods, PowerShell, shell) | 3 |
| Class, interface or struct declaration | 3 |
| Import statement (`import`, `from ... import`, `require`, `using`, `#include`, `Import-Module`) | 2 |
| Two or more variable declarations | 2 |
| Exception handling (`try`, `except`, `catch`, `finally`) | 2 |
| Call or signature opening a block (`name(args) {`) | 2 |
| Language marker: Python decorator, Java annotation, C# attribute, JavaScript/TypeScript `export` | 2 |
| Language construct: SQL statement, PowerShell cmdlet, shell shebang, HTML `<script>`/doctype, Terraform block | 2 |
| Infrastructure as code: Kubernetes (`apiVersion` + `kind`), Dockerfile (`FROM` + `RUN`/`COPY`/...), Ansible (`hosts` + `tasks`) | 2 |
| Three or more lines that look like code | 3 |
| Uploaded file name is a code type (`.py`, `.java`, `.cs`, `.js`, `.ts`, `.sql`, `.ps1`, `.sh`, `.tf`, `.yaml`, `Dockerfile`, ...) | 3 |

Points are capped at 9, and a block of at least `source_code_min_lines` code lines that makes up 40% of the text
scores at least 7. Code confidence is points x 10, plus 10 when Python code also parses with Python's `ast`
module (shown as `parsed` in the finding). The AST check is Python-only; other languages rely on the signatures.
The file name only adds to evidence from the content, because files can be renamed and code can be pasted into a
document or an email.

Data sensitivity is only scored once the text counts as code (a secret in plain prose is reported by the credential
patterns instead):

| Signal in the code | Points |
|---|---|
| Private key | 60 |
| Password, API key or connection string | 50 |
| High-entropy string literal (likely token or key; hex digests and UUIDs are ignored) | 30 |
| Internal repository (`internal_repositories`) | 30 |
| Internal namespace or package (`internal_namespaces`) | 25 |
| Internal project code name (`code_names`) | 25 |
| Internal host in a string or URL: `internal_domains`, or `*.internal`/`.corp`/`.local`/`.lan`/`.intranet` | 20 |
| Private (RFC 1918) IP address | 15 |

Sensitivity is capped at 100. The two scores set the tier:

| Code points | Data sensitivity | Tier | Severity |
|---|---|---|---|
| 0–3 | any | Not source code | no finding |
| 4–6 | under 25 | Monitor | `LOW` (recorded; below the default `min_severity`, so no action) |
| 7–9 | under 25 | Alert | `MEDIUM` |
| 4+ | 25–49 | Alert | `MEDIUM` |
| 4+ | 50+ | Review / block | `HIGH`, or `CRITICAL` with a private key |

The finding reads, for example, `looks like python source code, parsed (code confidence 100/100, data
sensitivity 80/100, review: function, import, ..., internal_repository, internal_host)`. The action comes from
`SOURCE_CODE` in `category_actions` (default `review`), or from `pattern_actions`.

```yaml
dual:
  detection:
    source_code: true
    source_code_min_lines: 8
    source_code_min_score: 4   # raise to 7 to stop recording monitor-tier snippets
    code_names: ["Project Falcon"]
    internal_domains: ["acme.com"]
    internal_namespaces: ["com.acme", "Acme.Payments", "@acme/"]
    internal_repositories: ["acme/payments-api", "git.acme.com"]
```

Code is also found when it's hidden or moved: text inside JSON strings, base64 or data-URL payloads, HTML, files in
ZIP and other archives, and files whose extension doesn't match their content (`FILE_TYPE_MISMATCH`) are all
unpacked and scored the same way. To recognise the organisation's own code even after it's renamed, stripped of
its extension or partly pasted, register source files under **Rules > Document fingerprints** with the
`SOURCE_CODE` category; partial copies match by shingle similarity.

The points, weights and tiers are starting values to tune against your own traffic. They haven't been validated as
a detection model.

## Images and screenshots

Text in images (uploads, pasted screenshots, images inside documents and archives) is read with RapidOCR on this
server and goes to the rules engine like any other text. When the AI provider supports vision, the AI engine gets
the image too. Findings inside an image have no location you can mask, so they go to review or block.

```yaml
dual:
  ocr_enabled: true
  ocr_max_images: 10
  gemma:
    vision: true
```

## Sensitivity labels

Four levels by default: Public, Internal, Confidential, Highly Confidential. A label a file already carries
(Microsoft Purview / MIP metadata, PDF metadata or a visible marking) is kept. If the content calls for a higher
label, the higher one is enforced and the file is counted as under-labelled. Unlabelled files get a label from
what was found in them.

The label policy then decides per destination type. The defaults block Highly Confidential files anywhere except
internal and sanctioned apps, and block Confidential files going to GenAI, cloud storage, email, file sharing and
social media. Events carry the label, and the reason looks like `LABEL_CONFIDENTIAL:cloud_storage->block`.

The at-rest scanner can also write labels into Office and PDF files (`dual.at_rest.apply_labels`).

## Data in transit, at rest and on endpoints

- **In transit:** web traffic through the proxy, and mail through the built-in SMTP relay.
- **At rest:** the scanner walks local folders and UNC shares reachable from this server, on a schedule or on
  demand. It only rescans files that changed. It can report findings or move files to quarantine.
- **Endpoints:** there's no agent. Endpoints are covered by routing their traffic through the proxy (the PAC
  portal and `setup.ps1` do this).

```yaml
dual:
  at_rest:
    enabled: true
    targets: ['D:\Finance', '\\fileserver\share']
    interval_minutes: 1440
    action: report        # or quarantine
```

## Email

The SMTP relay is off by default. Point Outlook, scanners, application servers or an Exchange send connector at it.
It scans the body and every attachment. When it finds something sensitive it can:

- `encrypt`: send the mail on as an AES-256 ZIP. The password goes to the sender only, and the sender passes it on.
- `block`: reject it with `550 5.7.1`.
- `mask`: replace the values and send it.
- `alert`: send it and alert.

Credentials and secrets are rejected even in encrypt mode while `respect_block` is on. Mail held for review stays
encrypted in `data\mail_quarantine` until an analyst releases or discards it. The relay refuses to start in any
setup that would make it an open relay. Once `internal_domains` is set, the sender (MAIL FROM and the `From`
header) must be in one of those domains unless `internal_senders_only` is off. Free-text headers are scanned
too, and a sensitive header blocks the message.

```yaml
dual:
  smtp:
    enabled: true
    on_sensitive: encrypt
    next_hop:
      mode: smarthost
      host: smtp.office365.com
      port: 587
```

## GenAI prompts

ChatGPT, Gemini, Claude, Copilot, Perplexity, DeepSeek, Mistral and the main AI APIs are in the built-in app
catalogue. The prompt is pulled out of the request body and checked. A prompt with sensitive data is blocked
(`GENAI_SENSITIVE_PROMPT`), even if the content policy would only mask it. Set `block_sensitive_prompts: false`
to mask instead. Leave `allowed_apps` empty to sanction every AI tool, or list the ones you allow. Anything else
then gets `unsanctioned_action` (`GENAI_UNSANCTIONED_APP`).

The API hosts are separate apps ("OpenAI API", "Gemini API", "Anthropic API"), so allowing "ChatGPT" doesn't
cover `api.openai.com`.

## Selective TLS decryption

```yaml
proxy:
  tls_decrypt:
    mode: selective          # or all
    bypass_hosts: ["*.mybank.com", "*.push.apple.com"]
    decrypt_categories: [genai, cloud_storage, email, file_sharing, code_hosting, collaboration, unknown]
```

Bypassed connections are relayed untouched, without inspection. Each one is logged and counted.

## Parsing

Multipart forms, JSON, GraphQL (query and variables), NDJSON, form posts and plain text are split into segments
that keep their location, so masked values go back exactly where they came from. Text before the first and after
the closing multipart boundary is inspected too, including any file sent there; a `Content-Type` with two
`boundary=` parameters is refused. Chunked and resumable uploads
(tus, Google resumable, S3 multipart, `Content-Range`) are put back together in memory within
`upload_reassembly_bytes` and checked as a whole file. Each chunk is also checked as it passes: what has
arrived so far is read (gzip and xz are decompressed, zip and tar entries walked, PDF streams inflated), so an
upload that never finishes can't slip data through. Partial 7z, rar and bzip2 files can't be read before their
end and fall under `unscannable.unsupported`; images are read with OCR once complete. A chunk that rewrites
the start of an upload resets the reading.

Compressed data (gzip, bzip2, xz, and gzip/deflate `Content-Encoding`) is read member by member, and bytes left
after it fail closed. Zip comments, extra fields and bytes outside the entries are read too.

When a request holds more decodable values (base64 and similar) than the decoding budget allows, the rest
can't be checked and the request is treated as `unscannable.oversized`.

WebSocket messages from client to server are inspected one by one (`proxy.websocket_mode: inspect`). A bad
message is dropped and the connection stays up. Binary messages that aren't UTF-8 text fall under
`on_unsupported_content`.

## Archives, nested files and true file type

ZIP, 7z, RAR, Office (OOXML and legacy OLE) and PDF are opened down to `max_archive_depth` levels, within
`max_archive_members` and `max_expanded_bytes` (zip bomb protection). RAR needs `unrar` or `7z` on the PATH.

Files are identified by their magic bytes, not their extension. An `.xlsx` renamed to `.txt` is still read as a
spreadsheet, and the event gets `FILE_TYPE_MISMATCH` (`policy.on_file_type_mismatch`, `alert` by default).

## Files it can't scan

```yaml
dual:
  policy:
    unscannable:
      encrypted: block     # password-protected archives, PDFs, Office files
      oversized: block     # over the depth, member or size limits
      corrupted: block     # damaged files
      unsupported: ""      # empty = follow on_unsupported_content
```

Each one can be `allow`, `alert`, `review` or `block`. Reasons look like `UNSCANNABLE_ENCRYPTED:<where>:<code>`.

## Activity control and surgical blocking

Every request is classed as view, download, upload, edit, share, send_message, prompt, login or other, for the app
it goes to. The policy is per app category and activity:

```yaml
dual:
  activity_policy:
    cloud_storage: {upload: inspect, share: alert}
    file_sharing: {upload: block}
```

Only the offending request is stopped. A page load gets the HTML block page. A fetch or XHR call gets a JSON 403
with CORS headers that match the page, so the site keeps working and just that upload or form fails.

## Masking and CDR

ID numbers, card numbers and API keys are replaced before the request leaves. The masked body is checked again
before it's forwarded, and if that check fails the request is blocked.

Content disarm (`cdr_enabled`) strips author and company names, comments, tracked changes and custom properties
from Office files, JavaScript and attached files from PDFs, and EXIF, XMP and GPS data from images. The event's
`cdr` field lists what was removed. A file it can't parse goes through unchanged.

## Encoding and obfuscation

Base64, percent-encoding, escapes, zero-width characters, nested encodings and values split into fragments are
decoded into extra segments, so the engines see what the recipient would see. When a sensitive value only shows
up after decoding, the event gets `OBFUSCATION_DETECTED:<method>:<types>`.

## Fail open or fail closed

```yaml
dual:
  failure_mode: fail_closed   # or fail_open
```

`fail_closed` blocks the request when inspection breaks (`ENGINE_FAILURE`). `fail_open` forwards it, records
`FAIL_OPEN` and alerts. It only covers inspection. Authentication and destination checks still block either way.
`policy.on_engine_failure`, when set, overrides it for engine failures.
