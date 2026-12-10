# Load Testing Report

## Summary

| Setup | Users | Requests | Throughput | Failed | Leaks | p50 | p95 | p99 |
|---|---|---|---|---|---|---|---|---|
| 1 process (`workers: 1`) | 500 | 2,099 | 52.5 req/s | 0 | 0 | 9.8 s | 12.1 s | 13.0 s |
| 4 workers | 500 | 7,623 | 190.6 req/s | 3 (0.04%) | 0 | 1.5 s | 3.3 s | 4.7 s |
| 8 workers | 1,000 | 18,942 | 315.7 req/s | 14 (0.07%) | 0 | 2.1 s | 3.7 s | 4.6 s |

All runs used HTTPS with full decryption and inspection. Each user sends one
request about every second.

- A single process saturates at about 50 requests/s. With 500 users,
  requests queue for about 10 s.
- Throughput grows almost linearly with the number of worker processes.
- 8 workers served 1,000 users with every request counted, no leaks and a
  0.07% failure rate. The load generator and test web server ran on the same
  machine and used its spare CPU, so the latencies here are an upper bound.

The previous version of this report claimed "1,000 clients at about 20 ms". That
number was not real:

- the old script left failed requests out of the latency figures;
- it tested only plain HTTP, so no HTTPS was decrypted or inspected;
- it sent traffic to the Internet (`httpbin.org`), so it measured the network
  rather than the proxy.

## Method

`load_test.py` (driven by `scripts/run_load_test.ps1`) does the following:

- **Real HTTPS interception.** The script runs its own HTTPS upstream with a
  throw-away certificate. Clients trust the proxy CA and the proxy decrypts,
  inspects and re-encrypts every request.
- **Every request counts.** Timeouts, connection errors, 5xx responses and
  unexpected 403s are failures, and the latency percentiles cover every
  finished request. The run fails if the error rate or a leak exceeds its
  limit.
- **Correctness under load.** Requests with a credit-card number must be
  blocked or masked. If one reaches the upstream intact, it counts as a
  **leak**.
- **Realistic users.** Each virtual user loops through a page view (60%), a
  clean AI prompt (30%) or a sensitive AI prompt (10%), then waits a random
  think time (mean 1 s).
- **Load spread.** The generator runs across several processes, and users are
  spread over all the proxy's worker ports, as the PAC file does for real
  PCs.
- **No effect on a running proxy.** The script starts a separate proxy on
  ports 18080+ with its own data directory.

To run it:

```powershell
# single process, 200 users, 30 s
powershell -ExecutionPolicy Bypass -File scripts\run_load_test.ps1

# 8 workers, 1,000 users, 60 s, save the result
powershell -ExecutionPolicy Bypass -File scripts\run_load_test.ps1 -Workers 8 -Users 1000 -Duration 60 -Json result.json
```

Test machine: Intel Core Ultra 7 265 (20 cores), 15 GB RAM, Windows, Python
3.12, mitmproxy 12.3. All DLP features were enabled, including the spaCy NER
model, custom rules, UEBA and response inspection.

## Architecture under test

With `workers` greater than 1, `aidlp start` runs:

- **One coordinator process.** It owns all shared state:
  - the event log, review cases, statistics, alerts and SIEM;
  - UEBA and behaviour profiles, identities, notices and learning.

  It also serves the dashboard and the PAC file, and restarts any worker that
  dies.
- **N mitmdump worker processes.** Each one decrypts and inspects traffic on
  its own CPU core. Workers reach the coordinator over an authenticated
  localhost RPC and send fire-and-forget updates in batches.
- **Per-PC worker assignment.** The PAC file assigns each client PC a fixed
  worker port, chosen by a hash of its IP, and lists the main port as a
  fallback.

Inside each worker, pattern scans, response inspection and decision recording
run in a thread pool rather than on the event loop. One large request does
not stall the other connections.

## Bottlenecks found

1. **Single process (fixed by workers).** With one process, Python's global
   interpreter lock caps inspection at about one CPU core: 52 req/s with p50
   9.8 s at 500 users.
2. **Coordinator console logging (fixed).** Profiling showed the coordinator
   spending a third of its time waiting on the console log lock, because it
   wrote one INFO line per decision. The coordinator console now shows
   warnings only (set `DIDLP_LOG_LEVEL=INFO` for more), and worker updates
   are batched. Coordinator CPU dropped from about 105% to about 80% of one
   core at 1,000 users.
3. **Inspection CPU (expected limit).** Workers now spend their time on real
   work:
   - about 30% on scanning responses for sensitive data;
   - 15-25% on the NER model;
   - about 10% on RPC.

   Capacity grows with CPU cores.

## Known limitations

- **One machine.** The coordinator and workers must run on the same host,
  because the RPC listens on localhost only. To go beyond one machine, put
  the shared state in an external store such as a database or Redis.
- **Memory.** Each worker loads the NER model and needs about 0.5 GB of RAM.
- **Rare fail-closed blocks under heavy CPU load.** Custom-rule regexes have a
  0.25 s time limit to stop runaway patterns. When every core is saturated, a
  few scans exceed it and the request is blocked (403) instead of being let
  through unchecked. Those requests are part of the failures above.
- **Clients must use the PAC file to spread load.** PCs with a manually
  entered proxy address (`ip:8080`) all go to the first worker. Use
  `client-setup\use-proxy.bat` or Group Policy with the PAC URL.
- **Settings changes take effect in about 2 s.** Workers pick up dashboard
  setting changes within that time.
- **Worker logs.** Worker output is written to `data\logs\worker-N.log`.
- **Sizing guide.** Plan about one worker per 100 busy users, at most one per
  physical core.
