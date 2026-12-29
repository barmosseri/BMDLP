# Security intelligence

The security-intelligence layer extends Behavioral AI (`dual.behavioral_ai`). It turns the DLP proxy from a per-request
inspector into a system that adds up activity over time, understands who the organisation works with, follows documents
through their lifecycle, chooses proportionate interventions and anticipates emerging exposure.

Everything here feeds one place: the explainable risk model. Each signal adds bounded points to a named component
(sensitivity, destination, user, deviation or context) with a written reason. No signal alone is a verdict, and none of
them can loosen a decision the content rules made.

| Capability | Module | Dashboard |
|---|---|---|
| Adversarial evasion detection | `src/dual/evasion.py` | Behavioral AI > Intelligence |
| Organisational knowledge graph | `src/dual/knowledge_graph.py` | Behavioral AI > Intelligence |
| Data lineage and provenance | `src/dual/lineage.py` | Behavioral AI > Intelligence |
| Autonomous micro-actions | `src/dual/microactions.py`, `src/dual/watermark.py` | Behavioral AI > Micro-actions |
| Predictive risk and policy simulation | `src/dual/predictive.py` | Behavioral AI > Predictive |
| Orchestration | `src/dual/intelligence.py` | |

Configuration lives under `dual.behavioral_ai.{evasion, graph, lineage, microactions, predictive}`. Every section has
`enabled`.

## Adversarial evasion detection

### Low-and-slow exfiltration

Each user's transfers of sensitive records are kept in a rolling window (`evasion.window_days`, default 30). This covers
every destination, channel and application, including GenAI prompts, web forms, cloud uploads and email. Records are
identified by salted fingerprints of the detected values, so repeating the same value does not count twice.

A transfer is "small" when it carries at most `per_request_threshold` records. Once the cumulative number of distinct
records reaches `min_records` across at least `min_transfers` transfers, the deviation component rises, capped at
`max_points`. The explanation names the window, the record count and the destinations.

Transfers to an established relationship (see the knowledge graph) count as trusted and are left out. This is what
separates a finance analyst's daily report to the bank from a dataset leaving in pieces. Trust is never applied when
evasion indicators are present.

### Entropy and obfuscation

The following content signals are evaluated:

- Shannon entropy.
- Base64, hex and URL-encoded runs that decode to readable text. A run only counts when it decodes to text; random
  tokens are not flagged.
- Unusual serialisation and nested encodings.
- Invisible or zero-width characters and character substitution.
- Data chunked into many short fields.

Images are checked for steganographic indicators:

- data after the end-of-image marker;
- embedded archives;
- oversized metadata;
- unusually uniform least-significant bits.

These signals add to the context component, up to `max_context_points`, and only add a full score when they come with
sensitive content, lineage or a GenAI destination. High entropy on its own is common (compressed files, keys in
configuration) and adds nothing.

### Prompt intent

Prompts to GenAI services are analysed for their purpose:

- requests to reveal or reconstruct confidential or proprietary material, such as rewriting a source file "from memory"
  or reproducing a contract;
- requests to bypass security controls;
- bulk extraction of records.

The intent only adds risk together with sensitive content or restricted data classes. Ordinary security questions and
AI-assisted development are not treated as suspicious. Only the intent label and its reasons are stored, never the
prompt.

## Organisational knowledge graph

A bounded graph contains users, departments, external organisations (registrable domains), apps and CRM accounts. Its
sources are:

- **Proxy traffic:** only transfers that were allowed. Blocked activity never builds a relationship.
- **Authorised feeds** posted to `/api/context/{source}` with the same bearer token or HMAC as the HR, IAM and EDR feeds:

| Source | Record | Builds |
|---|---|---|
| `crm` | `{domain, account, kind, owner, team}` | verified customer, supplier or partner; account owner; serving team |
| `email` | `{user, domain, count, department}` | user (and department) corresponds with the organisation |
| `collaboration` | `{user, domain or external, count, department}` | shared spaces with the organisation |
| `identity` | `{user, department}` | department membership |

The body is a JSON list, or `{"records": [...]}`.

### Legitimate collaboration mapping

For each outbound transfer, the graph reports how the user, their department and the organisation relate to the
destination:

- **Established relationship:** lowers the destination component by up to `max_credit`. Authoritative sources (CRM,
  email security, collaboration, an approved proposal) earn the full credit. A relationship seen only in traffic needs
  `min_interactions` allowed transfers spread over `min_days` and earns `observed_credit_factor` of it. This stops a
  burst of harmless traffic just before an exfiltration from creating trust.
- **No established relationship:** sensitive data to an organisation never seen before adds `new_destination_points`.
  This does not apply to catalogued SaaS apps, which the CASB already scores.
- **Rejected relationship:** adds `rejected_points`.

Credit never removes a sensitivity finding, and it is ignored whenever evasion indicators are present.

New business relationships are not learned silently into trust. Organisations that several people use repeatedly
appear as candidates under "Organisations to verify". An analyst proposes a relationship and records how it was
verified, for example a contract or ticket. An administrator then approves or rejects it. With
`graph.require_distinct_approver`, the approver must be a different person. Every step is audited.

## Data lineage and provenance

A provenance record starts when:

- a document is downloaded through the proxy from a configured origin system (`lineage.origins`: CRM, HR, finance,
  source control, document repositories); or
- repository audit events are posted to `/api/context/repository`. Each event has the form
  `{system, repository, document, action, user, name, new_name, sha256, labels, owner, ts}`.

The record keeps:

- the origin system;
- names, including renames;
- classification labels and the owner;
- SHA-256 hashes;
- a MinHash similarity signature;
- a time-ordered chain of events: created, accessed, downloaded, renamed, modified, uploaded, transferred.

When a file is uploaded, it is matched to a record by exact hash, or by similarity of at least `lineage.similarity`.
Similarity matching catches edited, renamed or converted copies. A match raises the sensitivity component by the
origin's `origin_points`, plus `transformed_points` when the file changed after leaving the origin. The transfer is
added to the chain. A CRM export that is renamed, edited and then uploaded to a personal cloud keeps its full history.

Only hashes and signatures are stored, never document text. Records expire after `retention_days`.

## Autonomous micro-actions

The platform chooses the smallest effective intervention rather than only allow or block. Each action has a fixed
impact level and reversibility. The platform performs only low- or medium-impact, reversible actions on its own, and
only those listed in `microactions.auto_allowed`.

| Action | Impact | Automatic by default |
|---|---|---|
| Notify, redact, watermark, request justification | low | yes |
| Restricted session | medium | yes |
| Remote browser isolation | medium | no (needs approval) |
| Block a destination organisation-wide, suspend access, change policy | high, irreversible | never |

Every action record carries:

- an explanation;
- the evidence;
- a policy reference (`BMDLP-MA-01` to `-05`);
- its impact and reversibility;
- the triggering event;
- the actor.

The record goes to the SIEM audit trail. In the monitor phase, every action is recorded as "would" only. In the coach
phase, session restrictions and isolation are still recorded as "would" only.

### Dynamic redaction

When a prompt or form to an app category in `redact_categories` (default `genai`) contains sensitive values whose policy
outcome is below MASK, the values are replaced with typed placeholders such as `[EMAIL]` or `[CREDENTIAL]`. The rest of
the request is sent, and the user receives the standard notification explaining the change.

Redaction only happens where the request format can be safely rewritten, such as JSON, form fields or plain text. When
it cannot, `redaction_fallback` applies instead (`warn`, which asks for a justification; `review`; or `block`). Values
the policy already blocks, such as credentials by default, stay blocked.

### Dynamic watermarking

Watermarks are applied to:

- documents downloaded from a tracked origin, or with sensitivity of at least `watermark_min_sensitivity`, when
  `watermark_downloads` is on;
- uploaded documents, when `watermark_uploads` is on.

Each one gets an opaque reference (`WM-` followed by 16 hex characters, an HMAC with a platform secret). The reference
carries no personal data. The link from reference to transaction, user, document and policy decision is kept only in the
platform's encrypted state.

| Format | Invisible | `watermark_visible` |
|---|---|---|
| DOCX, XLSX, PPTX | custom document property | |
| PDF | Info dictionary entry | margin annotation |
| Plain text | zero-width encoded trailer | footer line |

Encrypted or signed PDFs, macro-enabled documents and unknown formats pass through unchanged. Watermarking never
corrupts a document or blocks a transfer.

Analysts trace a reference, or upload a leaked file to extract one, under Micro-actions > Trace a watermark. Lookups are
audited.

### Restricted sessions and browser isolation

A session is restricted only when all of these hold:

- the risk score reaches `restrict_score`;
- at least `min_indicator_families` independent indicator families are present;
- one of those families is behavioural (user, deviation or context).

Sensitive content alone never restricts a person. Restrictions (`restrictions`: upload, download, clipboard, or
unapproved destinations) apply only to external destinations outside `approved_destinations`, so business
applications stay reachable. The user is not disconnected.

At `isolate_score`, an approved isolation sends navigation to unapproved sites through `rbi_url`, where `{url}` is
replaced with the original URL.

Restrictions expire after `restrict_minutes`. At expiry the platform reassesses: it extends once, automatically, only if
the risk is still above the threshold, and never beyond `max_restrict_minutes`. Otherwise it restores normal access. An
administrator can lift or extend a restriction at any time, with a stated reason.

### Safeguards

- **Scope:** only allow-listed, reversible actions run automatically. High-impact actions always go to the approval
  queue. With `require_distinct_approver`, the person who approves cannot be the person who requested.
- **Rate limits:** at most `max_actions_per_user_hour` actions per user. The circuit breaker opens at
  `max_new_restrictions_per_hour` new restrictions; while it is open, new restrictions are recorded as "would" and the
  dashboard shows a warning. A misbehaving rule or a drifting model cannot cascade across the organisation.
- **Manipulation resistance:** relationship credit is ignored when evasion is present, and traffic-learned trust needs
  time. Blocked activity never trains baselines or the graph. AI signals can only make decisions stricter.

## Predictive risk intelligence

### Forecasts

The engine keeps weekly counts, without user names, per department and dimension:

- apps and categories;
- service kinds (`predictive.service_kinds`: translation, file conversion, paste sites, personal storage);
- data classes sent externally;
- elevated-risk and blocked activity.

A linear trend is fitted to each series. A forecast is shown when all of these hold:

- the series has at least `min_weeks` of history;
- it has at least `min_events` recent events;
- it projects at least `min_growth` growth over `horizon_weeks`.

Each forecast is labelled as a forecast, not an incident, and includes:

- the weekly history;
- the trend and fit (R²);
- the baseline, recent and projected rates;
- the number of users involved;
- related sensitive data classes, for example contract documents sent to translation services;
- the potential business impact;
- recommendations, such as providing an approved enterprise translation service;
- a confidence level combining the fit, the length of the history and the volume;
- explicit caveats.

### Policy impact simulation

Under Predictive > Simulate, an analyst describes up to three alternative rules. A rule can combine any of these
conditions:

- data classes;
- app categories, service kinds, apps and destinations;
- departments, or exclusions of departments;
- activities;
- tenant kinds;
- behavioural indicators;
- minimum risk score, bytes or severity;
- external destinations only.

Each rule is replayed against the recorded decision history, using SOC outcome labels where available. The report
covers:

- matches, and decisions that would change;
- known incidents (true positives) prevented, and coverage;
- labelled legitimate work disrupted, plus an estimate for unlabelled matches;
- a false-positive rate with a 95% Wilson interval;
- affected users by department;
- breakdowns by department, app, destination, data class and risk level;
- condition sensitivity, meaning which conditions keep the rule narrow;
- a clearly labelled per-week projection.

Each simulation also lists its limitations. For example, clean allowed traffic is summarised rather than stored, and
users adapt to new rules.

Comparing rules gives a recommendation, for example:

- narrow a rule that would prevent no known incident;
- use warn instead of block when many matches were legitimate;
- add a department-specific exception.

The best-balanced rule is identified, with the suggested staged rollout: shadow, then coach, then enforce.

### Shadow policies

An administrator can run a simulated rule in shadow mode. It is evaluated on every new decision but never enforced, and
its statistics accumulate per department. This is the controlled testing step between simulation and production. At
most `max_shadow_policies` can be active.

## Governance and data protection

- **Approvals:** every change that affects enforcement or trust is human-approved and audited. This covers partner
  relationships, high-impact actions, isolation and shadow policies.
- **Data kept:** only pseudonymous or aggregate data. That means salted record fingerprints, document hashes and
  signatures, weekly counts and opaque watermark references. Prompt text and document content are never kept.
- **Roles:** auditors read; SOC analysts propose relationships, request actions, run simulations and trace watermarks;
  administrators approve, restore and run shadow policies.
- **Explainability:** every risk point has a reason in the event's behavioural explanation. Every automated action has
  an explanation, evidence and a policy reference.
