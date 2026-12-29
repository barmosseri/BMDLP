# Behavioral AI

`dual.behavioral_ai` turns the proxy DLP into a context-aware, continuously learning platform. It sits next to
content inspection and per-user UEBA ([Identity & Behaviour Analytics](identity-ueba.md)). It adds the context
around a transfer, compares the user with their peers, combines everything into one explainable risk score and
answers it according to the rollout phase. It also produces insights for the SOC: incident narratives, tuning
proposals and newly discovered sensitive data.

Everything here is advisory unless a rule says otherwise. It can only make a decision stricter. The one exception
is an approved, scoped and expiring tuning exception (see below). Nothing that weakens a policy, adds a
classification or changes the risk model happens without an authorised person approving it.

```mermaid
flowchart LR
  HR[HR: Workday / SAP] --> CTX
  IAM[IAM / IdP: Entra, Okta] --> CTX
  EDR[EDR: Defender, CrowdStrike, SentinelOne] --> CTX
  CTX[Context hub] --> RISK
  PROXY[Proxy event: content, tenant, activity] --> RISK
  UEBA[Per-user baseline] --> RISK
  PEERS[Peer groups] --> RISK
  JUST[Justification NLP] --> RISK
  RISK[Explainable risk model] --> PHASE{Rollout phase}
  PHASE --> ACT[silent alert / coach / justify / block]
  RISK --> COP[Security Copilot]
  SOC[SOC labels] --> GOV[Model registry] --> RISK
  SOC --> TUNE[Tuning proposals] -->|approved| RISK
  PROXY --> DISC[Shadow data discovery] -->|approved| DET[Detection]
```

## Rollout phases

`behavioral_ai.risk.phase` starts at `monitor`. Change it on the **Behavioral AI** page; every change needs a reason
and is audited.

| Phase | What happens |
|---|---|
| `monitor` | Everything is scored and recorded. The strongest response is a silent alert. The page shows what each event *would* have received. Run this for two to four weeks while baselines form and false positives are tuned out. |
| `coach` | Users get a notice with the reason, or must give a business justification. Only high-confidence cases are blocked. |
| `enforce` | The full ladder applies, including blocks for high-confidence, multi-indicator cases. |

Coaching effectiveness is the share of coached users who did not repeat the same kind of transfer within
`coaching_followup_days`. It is shown on the page.

## Context ingestion (HR, IAM, EDR)

POST batches to `/api/context/{hr|iam|edr}?vendor=...` on the dashboard port. Supported vendors are `workday`,
`sap`/`successfactors`, `entra`/`azuread`, `okta`, `defender`/`mde`, `crowdstrike`, `sentinelone` and `generic`.
The generic format is a list of:

```json
{"type": "hr", "kind": "offboarding", "user": "bob@acme.com", "ts": "2026-05-01T09:00:00Z",
 "attrs": {"department": "Engineering", "job_title": "Developer"}, "source_id": "WD-123"}
```

- **Authentication.** Use either `Authorization: Bearer <token>` (`context.api_tokens`) or
  `X-BMDLP-Timestamp` with `X-BMDLP-Signature: sha256=HMAC(hmac_secret, timestamp + "." + body)`. Signed requests
  are checked for clock skew, and replayed signatures are refused.
- **Validation.** Every record is checked before use. Unknown kinds, unparseable or future timestamps, stale
  records, records with no identity and duplicates are rejected and listed in the response.
- **EDR attribution.** EDR events that name only an IP are attributed to the verified proxy user last seen at that
  IP. The event is marked `attributed_by: ip`.
- **Lifecycle adjustments.** Recorded lifecycle events add bounded, expiring risk points, for example offboarding
  20 points for 45 days. They are capped at `max_context_points` and set in `context.lifecycle_adjustments`.
  - Each adjustment says it is context, not a finding.
  - Each one is audited to the SIEM.
  - An administrator can revoke one with a reason.
- **EDR sequences.** File preparation (archive, mass copy, removable media, staging, encryption tools) followed
  within `edr_window_minutes` by an *external* transfer is scored as one correlated sequence, not as separate
  alerts.

## Peer groups

Users are grouped by department and normalised job function. Groups below `min_group_size` give no peer signal. A
feature is rare if fewer than `rarity_threshold` of the user's peers used it in the last `window_days`. Features
include destinations, app activities, personal or external tenants, and data class to destination flows. Each rare
feature adds `rare_points` to the deviation component. An example is a developer pasting source code into an
unapproved AI service when nobody else in the team does.

## Tenant-aware CASB

The proxy detects the account or tenant behind cloud traffic:

- Google: `authuser`, `/a/<domain>`
- Microsoft: `*.sharepoint.com`, consumer OneDrive and Outlook
- GitHub: organisation, gist, user repositories
- Slack, Dropbox and Box
- Any custom header in `casb.tenant_headers`

List your tenants in `casb.corporate_tenants`. Each tenant is classified as corporate, personal, external or
unknown. Activities are decided per tenant kind in `casb.policy`, for example: download from corporate Drive is
allowed, upload to personal Drive is blocked. Optional `casb.restrictions` inject the vendors' tenant restriction
headers (`Restrict-Access-To-Tenants`, `X-GoogApps-Allowed-Domains`, Slack, Dropbox).

## Explainable risk

Six components, each 0 to 100, are combined with versioned weights:

- user (UEBA)
- sensitivity
- destination (tenant and app trust)
- activity
- deviation (individual and peer)
- context (HR, IAM, EDR and justification)

The result maps to `silent_alert`, `coach`, `justify` and `block` thresholds. Safeguards:

- **Behavioural gate.** Content alone is left to the DLP policy. The model only acts when a behavioural or context
  component reaches `min_behavioral_component`.
- **Block requirement.** A block needs at least `min_indicators_to_block` independent components at 50 or more.
  Otherwise it becomes a justification request.
- **Explanation.** Every score carries its contributions in plain words and the model version that produced it.

## Justification analysis

When a warning asks for a justification, the text is scored for:

- substance
- specificity (ticket, approval or customer references)
- consistency with the data and destination
- reuse of the same wording

The verdict is `sufficient`, `needs_verification` or `insufficient`. "testing", keyboard mashing and copy-pasted
reasons are insufficient. With `insufficient_action: review`, they don't release the request. The user sees
"More detail needed" and the case goes to the SOC. The verdict is a bounded risk signal (`max_risk_delta`,
`max_credit`) and is never treated as proof of intent.

## AI Security Copilot

**Behavioral AI > Incidents** groups each user's recent events and context into one incident. It contains:

- a timeline in which every row is a reference (`evt:<id>` or `ctx:<id>`)
- **verified facts**, each with the references that support it
- **analytical conclusions** (for example, volume against the user's baseline, or CRM access followed by GenAI
  submission)
- **hypotheses**, which always include a benign explanation

An LLM narrative can be generated on request. It is rejected unless every reference it cites exists in the
incident. Analysts label incidents as true positive, false positive, benign or inconclusive. Labels feed tuning
and model calibration.

## Policy tuning recommendations

**Behavioral AI > Governance** shows proposals built from SOC labels and sufficient user justifications, grouped by
rule, app, department and activity. An example is the PII rule, on Canva, for Marketing, on upload.

- **What a proposal contains.** Counts, the Wilson lower bound of the benign share, the affected users, security
  implications, the expected benefit and a confidence value.
- **Exceptions.**
  - An exception relaxes only WARN or lower to a logged silent alert, and only for that scope.
  - It expires after `exception_days`.
  - It is never proposed when critical or exact-match findings are involved.
- **Approval.** Nothing applies until an administrator approves it. Set `require_distinct_approver` for four-eyes
  approval. Approvals can be revoked.

## Shadow data discovery

Outbound content to external destinations is scanned for candidate project names, confidentiality-marked terms
and near-duplicate document collections (MinHash). Only terms, counts and signatures are kept, never raw content.
A candidate becomes an insight after `min_occurrences` across `min_users`. The insight shows the users,
destinations, exposure and a proposed rule. Approving a code-name insight adds it to detection. Nothing is added
without that approval.

## Model governance

The risk weights and thresholds are a versioned model. **Calibrate** fits a candidate from SOC labels once there are
at least `min_labels`. The candidate shows:

- before and after precision and recall
- a per-department false positive bias check
- provenance (label count and range, source version)
- a step limit of `max_step` against the current model

A candidate is activated only by an administrator, with optional four-eyes approval. Any retired version can be
reactivated (rollback), and every change is audited.

## Access control and privacy

`behavioral_ai.roles` maps dashboard users to roles:

- `auditor`: read-only
- `soc_analyst`: labels, narratives, tuning refresh
- `admin`: phase, approvals, models, revocations

Users not listed get `admin` for backwards compatibility, so list everyone once more than one person uses the
dashboard. Denials, ingests, phase changes, approvals and narratives are audited to the SIEM.

Context data is kept only for its retention windows, stores identifiers and attributes rather than content, and is
used only for risk assessment.
