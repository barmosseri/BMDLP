# User Identity and Behaviour Analytics

BMDLP works out who is behind every request and learns how each person normally works. Something unusual for that person shows up as an anomaly and adds to their risk score, which runs from 0 to 100. Both the DLP engine and the AI engine see this context.

## Verified identity

The proxy only trusts identities it has checked itself. There are two ways to get one.

1. **Proxy sign-in.** Set `identity.proxy_auth` to `local` or `ldap`. Clients get a `407` challenge and sign in with Basic credentials, which the proxy checks against the local accounts or against Active Directory/LDAP (`ldaps://` or `start_tls` is required). The identity is tied to that connection.
2. **Portal sign-in.** Add `local`, `ldap` or `oidc` to `identity.portal_login`. Users sign in at `http://<proxy>:8082/signin`. With `oidc` that's single sign-on through Microsoft Entra ID, Okta, ADFS or Keycloak (PKCE, and the ID token signature is checked against the provider's keys). A sign-in ties the computer's IP to the user for `session_ttl_minutes`. Users can check who they are at `/whoami` and sign out at `/signout`.

The proxy listener and the portal are plain HTTP, so Basic proxy sign-in and the portal password form would send directory passwords across the network unencrypted. When the proxy binds to anything other than loopback, `proxy_auth` and the `local`/`ldap` portal methods are turned off at startup with a critical log entry. Use `oidc` sign-in instead, or set `identity.allow_cleartext_credentials: true` only if the network path is already encrypted.

Every event then carries the verified details: whoami (`DOMAIN\user`), username, user ID, email, domain, department, job title, groups, source IP, host name, device ID, session ID and sign-in method. `identity.event_fields` controls which of these get stored, and `max_groups` caps the group list.

Some things are never trusted:

- **Headers sent by the client**, such as `X-Forwarded-User` or `X-Remote-User`. They're ignored, removed before forwarding, and flagged on the event, so nobody can pose as someone else by adding a header.
- **The tray agent's computer name, user name and device ID.** They're self-reported, so they're kept as context only.

Set `require_identity: true` to refuse traffic from anyone who hasn't signed in. Failed sign-ins lock out the IP and the username after `max_failures` attempts. Good directory checks are cached as a salted hash for `credential_cache_seconds`.

Make a password hash for a local account with:

```powershell
.\.venv\Scripts\python -m src.dual.identity hash-password
```

## Personal baselines

Each user has their own profile, keyed by their verified identity. Computers nobody has signed in on are profiled by IP (`profile_unverified`). A profile only ever learns from its own user's traffic, and new activity is only compared with that user's history, never with other people's.

The baseline covers:

- working hours, as a 7 x 24 grid of when this person is usually active;
- apps, websites and external destinations they use;
- uploads, downloads and data volumes per day;
- file access, email and GenAI prompts;
- which kinds of sensitive data they normally handle;
- how often they get blocked, alerted or masked.

New profiles start in a **learning** period. Until a profile has `min_baseline_days` active days and `min_baseline_events` requests, its anomalies are shown but add no risk points and never change a decision. That keeps false alarms down for new starters.

## Anomalies

Each request is compared with the user's own baseline before the policy decides. The checks are:

- **Unusual hours** for this person.
- **First-time destination, app or app type.** These count for more when the request is sensitive, an upload, or external.
- **Unusual data volume.** Uploads, downloads or bytes sent are compared with the person's own median using a robust z-score (`anomaly_threshold`), with a minimum size so tiny numbers don't trigger it.
- **Request bursts.**
- **Sensitive data the user has never handled before**, or much more of it than usual.
- **Suspicious GenAI use**, such as a first-time AI tool, a prompt spike, sensitive data in a prompt, or an unapproved AI tool.
- **Email spikes**, and sensitive data mailed outside the company.
- **Repeated DLP violations** within an hour.
- **Matching engine detections.** A behaviour anomaly scores higher when the DLP engine or the AI engine flagged the same request.
- **Days unlike the user's history.** Once a user has 10 or more active days, a small isolation forest is trained each day on that user's own daily totals (requests, volumes, uploads, downloads, files, email, GenAI, sensitive and external events, destinations). It flags a day whose overall mix is isolated, even when no single number crosses its own limit (`isolation_forest`, `iforest_threshold`).
- **Exfiltration sequences.** Steps that are harmless on their own are tracked per user: touching sensitive or confidential data, an unusually large number of downloads, and handling an archive (zip, 7z, rar...). If at least two of these happen within `sequence_window_hours` and the user then uploads to an external destination or submits data to a GenAI tool, the chain is flagged with its timeline.
- **Peer comparison** (secondary). When the department has at least `peer_min_size` profiled, verified users, today's totals are also compared with their usual daily totals. A user at `peer_factor` times the peer median or more gets a `peer_outlier` anomaly. The personal baseline stays the primary reference.

**Behaviour change** is checked once a day. The last 7 days of apps, sites, hours and activities are compared with the baseline using the Jensen-Shannon distance. When it passes `drift_threshold`, the profile shows what changed most.

When a request's anomaly score reaches `alert_score`, the request is raised to **Alert** (reason `UEBA_ANOMALY:score=<n>:<types>`). Anomalies can also block or hold requests, but both are off by default:

- `block_score` blocks a request once its anomaly score reaches it.
- `review_risk` holds sensitive external requests from users whose risk score is at or above it (`UEBA_HIGH_RISK_USER`).

Behaviour can only make a decision stricter, never looser.

## Risk score

Each user's risk score (0 to 100) is updated in real time and combines six components:

| Component | What feeds it |
|---|---|
| Behavioural anomalies | volume spikes, anomalies that match engine detections |
| Sensitive data access | sensitive data handled, new kinds of sensitive data |
| External transfers | sensitive data sent to outside sites or mail recipients |
| GenAI | sensitive prompts, new or unapproved AI tools |
| Unusual activity | off-hours, first-time sites and apps, new devices, behaviour change |
| DLP violations | blocks, reviews, warnings, masks and alerts |

Contributions fade with time: one counts half after `risk_half_life_hours`, and nothing older than `risk_window_days` counts at all. `weights` sets how much each component matters.

| Score | Level | Recommended response |
|---|---|---|
| 0-29 | Low | Allow & monitor |
| 30-49 | Medium | Enhanced monitoring |
| 50-74 | High | Alert & review |
| 75-100 | Critical | Security investigation |

The response is guidance for analysts, shown on the user's page. A high score never blocks on its own: blocking follows the DLP policy and the `block_score` and `review_risk` settings.

Every score comes with a plain-English explanation and a list of factors. Each factor gives its points and links to the events behind it. When a user moves up into high or critical, the change is sent to the SIEM as `ueba_risk`.

The AI engine sees a short, counts-only summary of the user's baseline and current deviations with each request. Analysts can also ask the AI to review a whole profile. That review only sees counts, department and job title, and a pseudonym. No names, emails or IPs are sent.

## Dashboard

**Users > User intelligence** lists every profile with its risk, level, anomalies, learning state and top factor. You can filter by user, user ID, device, IP, destination, app, sensitive data type, detection engine and action.

A user's page shows:

- verified identity and risk with its explanation;
- the working-hours heatmap and baseline numbers next to today's;
- 30 days of history, and the anomalies;
- GenAI use, sensitive data access and data transfers;
- behaviour change and the AI review.

Every chart links to the events behind it.

To deal with false positives, analysts can:

- **accept** an anomaly type as the user's new normal;
- **suppress** a type for 7 or 30 days;
- **reset** the baseline;
- **delete** the profile.

## Privacy and safeguards

- **Access control:** profiles are only shown to dashboard admins. With `require_justification` on, an analyst has to give a reason before opening a profile. Every view and every analyst action is sent to the SIEM (`ueba_profile_view`, `ueba_suppress`, `ueba_reset_baseline`, ...).
- **Data minimisation:** profiles hold counts, app and site names, and event ids, never content or detected values. `pseudonymize_lists` shows pseudonyms such as `user-3fa9c2` in lists, and real names only on a justified profile view.
- **Retention:** history and profiles inactive for longer than `retention_days` are removed, and `max_profiles` caps the total. Profiles are stored encrypted in `data/ueba.enc`.
- **Poisoning and drift:** blocked requests and highly anomalous requests aren't learned as normal behaviour (`learn_from_blocked: false`). The baseline changes slowly, and behaviour change is reported rather than silently absorbed.

## Limitations

- **No Kerberos or NTLM.** Windows single sign-on to the proxy isn't supported. Use Basic proxy sign-in against AD/LDAP, or portal SSO through Entra ID. Basic credentials travel to the proxy in clear text, so prefer SSO, or keep the proxy on a trusted network.
- **Shared IPs share a portal sign-in.** A portal sign-in covers every user behind the same IP, for example NAT or a terminal server. Proxy sign-in is per connection.
- **Device ID and host name are self-reported** by the tray agent.
- **Baselines need time.** Until the learning period ends, a user gets no behavioural risk points.
- **Working hours use the proxy server's time zone.**
- **At-rest scans have no user**, so they aren't profiled.
