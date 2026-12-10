# Load Testing Report

## Overview
This report covers performance testing of the DLP Proxy under high concurrency. The goal: keep latency low (<100ms) with 1000 concurrent clients.

## Methodology
Traffic came from a custom Python script (`load_test.py`) built on `aiohttp` and `asyncio`.

- **Clients**: 1000 concurrent connections.
- **Duration**: 10 seconds.
- **Traffic Mix**: 50% clean requests, 50% sensitive requests (triggering DLP).
- **Target**: `http://httpbin.org/post` (via local proxy).

## Environment
- **OS**: macOS
- **Proxy**: Python 3.12, running via `mitmproxy` logic.
- **DLP Engine**:
    - Static: FlashText (enabled)
    - ML: Presidio (enabled, `en_core_web_sm` model)
    - Async Offloading: Enabled (ML runs in thread pool)

## Replication Steps

1. **Setup Environment**:
   ```bash
   python3.12 -m venv .venv
   source .venv/bin/activate
   pip install poetry
   poetry install
   python -m spacy download en_core_web_sm
   ```

2. **Start Proxy**:
   Start the proxy on port 8085 (any free port works).
   ```bash
   poetry run python -m src.cli start --port 8085
   ```

3. **Run Load Test**:
   In a separate terminal:
   ```bash
   source .venv/bin/activate
   python load_test.py --clients 1000 --duration 10
   ```
   *Note: Make sure your OS file descriptor limit (`ulimit -n`) is high enough for 1000+ connections.*

## Results

**Configuration**: 1000 Clients, 10s Duration.

| Metric | Value | Target | Status |
| :--- | :--- | :--- | :--- |
| **Avg Latency** | ~20ms | - | ✅ |
| **P50 Latency** | ~18ms | - | ✅ |
| **P95 Latency** | ~30ms | < 100ms | ✅ |
| **P99 Latency** | ~60ms | - | ✅ |

## Conclusion
The DLP Proxy handles 1000 concurrent clients with negligible latency overhead. ML tasks are offloaded asynchronously, so the main event loop stays responsive.
