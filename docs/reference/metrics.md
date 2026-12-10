# Metrics Reference

IAI ITC DLP exposes Prometheus metrics at `/metrics` (port 9090 by default).

## Core Metrics

| Metric Name | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `dlp_requests_total` | Counter | None | Total HTTP requests the DLP engine has processed. |
| `dlp_redacted_total` | Counter | None | Total requests where sensitive data was found and redacted. |
| `dlp_pii_detected_total` | Counter | `type` | Detected PII entities, split by type (e.g., `PERSON`, `EMAIL_ADDRESS`, `PHONE_NUMBER`). |
| `dlp_token_usage_total` | Counter | `direction` | Estimated token usage (characters / 4). Labels: `input` (original), `output` (redacted). |
| `dlp_active_connections` | Gauge | None | Connections currently being processed. |

## Latency

### `dlp_latency_seconds`
A histogram of time spent in the DLP analysis phase (network overhead not included).

**Buckets (seconds)**:
- `.005` (5ms)
- `.01` (10ms)
- `.025` (25ms)
- `.05` (50ms)
- `.1` (100ms)
- `.25` (250ms)
- `.5` (500ms)
- `1.0`+

**Usage**:
For P95 latency, use `histogram_quantile(0.95, rate(dlp_latency_seconds_bucket[5m]))`.

## Alerts

Recommended alert rules:

- **High Latency**: P95 latency > 200ms for 5 minutes.
- **High Error Rate**: The `dlp_redacted_total` rate drops to 0 (while there's traffic) or spikes unexpectedly.
- **Security Incident**: `dlp_pii_detected_total{type="API_KEY"}` > 0 (if you have custom logic for keys).
