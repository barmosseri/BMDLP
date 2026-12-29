"""Prometheus export of the dual pipeline's live counters.

The dual addon records every decision in ``runtime.stats`` (in cluster mode
the coordinator's copy aggregates all workers), so the exporter reads that
instead of keeping a second set of counters in step. It runs in the process
that owns the stats: the single process, or the coordinator -- never a worker.
"""

import contextlib

from prometheus_client.core import REGISTRY, CounterMetricFamily, GaugeMetricFamily

ACTIONS = ("allow", "mask", "block", "review")


class DualStatsCollector:
    def __init__(self, stats):
        self._stats = stats

    def describe(self):
        return []  # collected lazily; nothing to check for name clashes up front

    def collect(self):
        snap = self._stats.snapshot()
        c = snap.get("counters", {})

        yield CounterMetricFamily(
            "bmdlp_requests", "Decisions made by the dual pipeline", value=c.get("requests_total", 0)
        )
        decisions = CounterMetricFamily("bmdlp_decisions", "Decisions by action", labels=["action"])
        for action in ACTIONS:
            decisions.add_metric([action], c.get(f"action_{action}", 0))
        yield decisions

        entities = CounterMetricFamily(
            "bmdlp_entities_detected", "Sensitive entities found, by type", labels=["type"]
        )
        for etype, n in self._stats.entity_counts().items():
            entities.add_metric([etype], n)
        yield entities

        engines = CounterMetricFamily(
            "bmdlp_engine_results", "Engine outcomes per decision", labels=["engine", "status"]
        )
        for key, n in snap.get("engine_status", {}).items():
            engine, _, status = key.partition(":")
            engines.add_metric([engine, status], n)
        yield engines

        yield CounterMetricFamily(
            "bmdlp_not_enforced", "Non-allow decisions not enforced (monitor mode)",
            value=c.get("not_enforced", 0),
        )

        latency = GaugeMetricFamily(
            "bmdlp_latency_ms", "Decision latency over the recent sample window", labels=["quantile"]
        )
        for q, key in (("0.5", "p50"), ("0.95", "p95"), ("0.99", "p99")):
            value = snap.get("latency_ms", {}).get(key)
            if value is not None:
                latency.add_metric([q], value)
        yield latency

        yield GaugeMetricFamily("bmdlp_uptime_seconds", "Seconds since the pipeline started",
                                value=snap.get("uptime_s", 0))


_registered: DualStatsCollector | None = None


def _drop_legacy_request_metrics(cluster: bool) -> None:
    """The dual addon replaces DLPAddon.process_request, the only place these
    move, so exported they would sit at 0 and read as "no traffic". In
    cluster mode flows are seen by the workers, not the coordinator."""
    from src import proxy_core

    stale = [proxy_core.REQUESTS_TOTAL, proxy_core.REDACTED_TOTAL, proxy_core.PII_DETECTED_TOTAL,
             proxy_core.TOKEN_USAGE_TOTAL, proxy_core.LATENCY, proxy_core.ACTIVE_CONNECTIONS]
    if cluster:
        stale.append(proxy_core.FLOWS_SEEN_TOTAL)
    for metric in stale:
        with contextlib.suppress(KeyError):  # already dropped
            REGISTRY.unregister(metric)


def start_metrics(runtime, cluster: bool = False) -> None:
    """Serve ``runtime.stats`` plus the engine health metrics on proxy.metrics_port."""
    global _registered
    from src.proxy_core import start_metrics_server

    _drop_legacy_request_metrics(cluster)
    if _registered is not None:
        REGISTRY.unregister(_registered)
    _registered = DualStatsCollector(runtime.stats)
    REGISTRY.register(_registered)
    start_metrics_server()
