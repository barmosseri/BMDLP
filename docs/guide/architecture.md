# Architecture

IAI ITC DLP is a high-performance, asynchronous gateway between your users (or applications) and external LLM providers.

## Sequence Diagram

Here's the request flow, including the `asyncio.Queue` workers and the parallel extraction logic.

```mermaid
sequenceDiagram
    participant User
    participant Proxy as IAI ITC DLP
    participant Queue as Asyncio Queue
    participant MLWorker as ML Worker
    participant LLM as Upstream LLM

    User->>Proxy: POST /v1/chat/completions (Sensitive Data)
    Proxy->>Proxy: Content-Type Check (JSON/Text)

    Proxy->>Proxy: Check Static Rules (FlashText)
    Proxy->>Queue: Put (Text, Future)
    Queue->>MLWorker: Process NLP inference
    MLWorker-->>Proxy: Set Future Result

    Proxy->>Proxy: Merge and Deduplicate Offsets (O(N log N))
    Proxy->>Proxy: Apply [REDACTED] tokens

    par Async Operations
        Proxy->>Proxy: Emit Prometheus Metrics
        Proxy->>LLM: Forward Redacted Request
    end

    LLM-->>Proxy: Response
    Proxy->>User: Response
```

## Core Components

### 1. Proxy Core (`mitmproxy`)
Everything is built on `mitmproxy`, an interactive HTTPS proxy. It terminates SSL/TLS, manages connections, and exposes a hook (`DLPAddon`) for intercepting payloads. It now skips binary payloads safely.

### 2. DLP Engine & Queue
The engine runs an asynchronous bounded queue (`maxsize=1000`) and a fixed number of persistent background workers (4 by default).
Bounding the worker pool keeps the proxy from thread-thrashing or running out of memory under heavy concurrency.
- **Static Analysis**: `FlashText` extracts spans instantly.
- **ML Analysis**: The background workers run `Microsoft Presidio` via SpaCy (`en_core_web_sm`), so the main event loop never blocks.

### 3. Smart JSON Payload Processing
Before extraction, the proxy reads the `Content-Type` header. An `application/json` payload is fully deserialized, and the proxy walks the JSON tree with a **recursive asynchronous traversal**.
NLP extraction runs *only* on string values. Keys, integers, and the JSON structure are left alone. That way a blacklisted term can't accidentally censor a JSON key like `"model"`, which would get you a 400 Bad Request from the LLM API.

### 4. Independent Extraction & Offset Merging
Both passes read the **pristine original string**. Static extraction never
rewrites the text before the NLP model sees it, so the contextual window SpaCy
relies on stays intact. That's what preserves accuracy. Concurrency has nothing
to do with it.

Within a request, the two passes run **sequentially**: `redact()` finishes the
FlashText scan, then awaits the ML result. So a single request's redaction
latency is *additive* (static + ML), not the maximum of the two. In practice the
ML pass dominates, since static extraction takes microseconds and ML analysis
takes milliseconds. The worker pool is what gives you concurrency across
*different* requests.

Offsets (e.g. `[(5, 12, "PASSWORD"), (8, 15, "PERSON")]`) from both passes are
collected, merged, deduplicated, and substituted in one left-to-right pass that
copies the gaps between spans and joins once.

### 5. Atomic Secret Reloading
The engine starts a background `_vault_poller` task that connects to HashiCorp Vault. Every 60 seconds it fetches the latest secrets and builds a new `KeywordProcessor` in memory. When that's ready, it does an **atomic reference swap**. Keys rotate with zero downtime, and the request pipeline never takes a lock.

### 6. Fail Closed Security
If any part of the proxy crashes, the exception is caught and the proxy returns a well-formed JSON 500 error (`{"error": {"message": "DLP Policy Violation"}}`). Clients get that instead of an opaque upstream parser failure.
