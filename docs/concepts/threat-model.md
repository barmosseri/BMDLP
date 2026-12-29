# Threat model

This page covers what the proxy DLP platform protects, where attackers can reach it, and which controls stop each threat. Read it before you change the request path, authentication or any listener.

## Assets

- **Decrypted traffic.** That's the plaintext the proxy inspects, plus the event store, the quarantine and the evidence journal (encrypted at rest).
- **The TLS interception CA private key** (`~/.mitmproxy`). Whoever holds it can impersonate any site to every managed client.
- **Directory credentials and identities.** That covers the LDAP bind account, the OIDC client secret and users' passwords at sign-in.
- **The admin console** and the policy, exception and model state behind it. It's versioned, and every change is audited.
- **Integration secrets.** That means the SIEM, SMTP, context-feed tokens and the LLM endpoint.
- **Enforcement integrity.** Data must not leave uninspected.

## Trust boundaries and entry points

| Boundary | Entry point | Main threats |
|---|---|---|
| LAN clients → inline proxy (`proxy.port`, workers on `worker_base_port`+) | Plain HTTP proxy; HTTPS is intercepted with the organization's CA | Bypassing inspection, abusing the proxy as an open relay, SSRF into internal hosts |
| LAN → PAC/portal (`pac_port`, plain HTTP) | PAC/WPAD, setup scripts, `/api/notifications`, `/n/<token>`, `/signin`, OIDC callback | Credential capture, CSRF on sign-in, notification spoofing |
| Analyst → dashboard (loopback by default) | FastAPI console | XSS, CSRF, DNS rebinding, session theft, privilege misuse |
| HR, EDR and IdP systems → `/api/context/{source}` | Context feeds | Forged or replayed signals that inflate or deflate risk |
| CRM, email, collaboration and repository systems → `/api/context/{source}` | Graph and lineage feeds | Forged relationships that earn trust credit, poisoned provenance |
| Mail clients → SMTP relay | SMTP | Open relay, cleartext passwords |
| Coordinator ↔ workers (loopback) | Pickled RPC | Code execution through unpickling |
| Proxy → LLM (Gemma, Copilot) | Request text and event metadata | Prompt injection, leaking data to the model |

## Threats and controls

| Threat | Controls |
|---|---|
| Exfiltration through encodings, archives, multipart, streaming or raw TCP/UDP | Deep decoding and deobfuscation (`deep_inspect.py`). Anything it can't scan (unknown encodings, encrypted or oversized archives, streaming bodies, non-HTTP traffic) fails closed. Uploads split across requests are reassembled and inspected. |
| Exfiltration by dressing a request up as a harmless activity | Activity is derived from the client's request, so an `activity_policy` `allow` rule only waives alert and warn outcomes. Findings that mask or block are still enforced (`ACTIVITY_<NAME>_ALLOW_OVERRIDDEN`). |
| Open relay or unauthorised use | No open bind by default. A non-loopback listener with no `auth_token`, no `trusted_networks` and no directory sign-in denies all traffic. Credentials are compared in constant time and stripped before forwarding. |
| SSRF through the proxy | DNS answers are pinned, and private, loopback, link-local (including 169.254.169.254) and IPv4-in-IPv6/NAT64 destinations are refused. |
| Identity spoofing | Only identities the proxy verifies itself count (proxy auth, portal or SSO). Identity headers sent by the client are ignored and stripped. |
| Directory passwords sniffed on the LAN | The proxy and portal are plain HTTP, so off a loopback bind, Basic proxy auth and the portal password form are turned off unless `identity.allow_cleartext_credentials` is set. OIDC is the recommended sign-in. LDAP requires `ldaps://` or StartTLS. |
| Attacks on the console | Templates and SVG are escaped. Every POST checks a CSRF token. The Host header is allow-listed against DNS rebinding. Cookies are strict. Passwords are hashed with scrypt and sign-in is rate-limited. Access is role-based, and every change goes into an audit trail. |
| Forged context feeds | Bearer token or HMAC with a nonce and timestamp. Signals are identity-associated and timestamp-correlated, and they only raise risk inside bounded, policy-controlled adjustments. |
| Malicious RPC data being unpickled | The RPC listens on loopback only and uses a per-run 32-byte HMAC handshake. |
| Prompt injection changing enforcement | AI verdicts and behaviour scores can only make a decision stricter. Copilot sees pseudonymised metadata and its citations are validated. Policy changes recommended by AI need human approval. |
| Model drift or poisoning | Blocked or highly anomalous activity is not learned as normal. Models are versioned with provenance and evaluation metrics, and can be rolled back. |
| Trust poisoning in the knowledge graph (a burst of harmless traffic to a drop domain before exfiltration) | Only allowed transfers are learned. Traffic-learned relationships need repeated interactions spread over days and earn reduced credit. New organisations become trusted only after an analyst proposes and an administrator approves them. Credit is capped and is ignored whenever evasion indicators are present. |
| Evading DLP with encodings, chunking, steganography or low-and-slow transfers | Encodings that decode to text, chunking and image trailers add context risk. Distinct sensitive records are added up per user across every channel over the window. |
| Runaway or manipulated autonomous actions | Only allow-listed, reversible, low or medium impact actions run automatically. High-impact actions always need approval, optionally from a second person. Per-user rate limits and a global circuit breaker apply. Restrictions need two independent indicator families, one of them behavioural, and expire with reassessment. Everything is audited and reversible. |
| Watermarks revealing personal data | References are opaque HMAC tokens. The link to user and transaction lives only in the encrypted state, and lookups need the SOC analyst role and are audited. |
| Simulation or shadow policies used to change enforcement | Simulations are read-only replays. Shadow policies are never enforced and need an administrator. |
| Denial of service on the request path | Bodies, decode depth, archive expansion, upload reassembly and the ML queue all have limits. The PAC server's thread pool is bounded. The failure mode is fail-closed. |

## Residual risks

- Anyone who controls an endpoint can skip the proxy entirely (direct egress, another VPN). Route egress through the proxy at the firewall.
- Destinations bypassed for privacy (banking, healthcare) are not inspected by design.
- The interception CA key is stored on the proxy host, so protect that host with OS-level controls.
- AI classifiers and behaviour analytics are probabilistic. Treat their output as evidence for an analyst, not as proof of intent.
