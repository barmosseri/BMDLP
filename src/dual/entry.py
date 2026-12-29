"""mitmdump entry point for BMDLP.

    mitmdump -s src/dual/entry.py      (or: bmdlp start)

Single process (proxy.workers = 1): the proxy, both engines, and the
dashboard and the Prometheus exporter on their own threads. No database,
no Redis.

Proxy worker (started by the cluster coordinator, BMDLP_CLUSTER_ADDR set):
the proxy and the engines only; shared state, the dashboard, the PAC
server and the mail / at-rest channels run in the coordinator.
"""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from src.dual import sourcewatch  # noqa: E402

RESTART_EXIT_CODE = sourcewatch.RESTART_EXIT_CODE


def _restart(runtime, what: str = "Code") -> None:
    print(f"[BMDLP] {what} changed while running. Restarting the proxy...", flush=True)
    sourcewatch.save_state(runtime)
    rpc = getattr(runtime, "rpc", None)
    if rpc is not None:
        rpc.flush(2.0)
    os._exit(RESTART_EXIT_CODE)


# mitmproxy re-runs this script when it changes but keeps every imported
# module: restart the whole process instead (see sourcewatch).
_previous = getattr(sys, "_bmdlp_runtime", None)
if _previous is not None:
    _restart(_previous)


from src.config import config  # noqa: E402
from src.dlp_engine import DLPEngine  # noqa: E402
from src.dual.addon import DualDLPAddon  # noqa: E402
from src.dual.channels import Channels  # noqa: E402
from src.dual.runtime import DualRuntime  # noqa: E402

WORKER = bool(os.environ.get("BMDLP_CLUSTER_ADDR"))


def build() -> DualDLPAddon:
    engine = DLPEngine()
    if WORKER:
        from src.dual.cluster.worker import WorkerRuntime

        runtime = WorkerRuntime(config.dual, engine)
        sys._bmdlp_runtime = runtime
        return DualDLPAddon(engine, runtime)
    runtime = DualRuntime(config.dual, engine)
    sys._bmdlp_runtime = runtime
    runtime.siem.install_log_handler()  # forward warnings/errors to the SIEM when enabled
    runtime.siem.audit("system_start", src="localhost", mode=runtime.mode)
    if config.dual.dashboard_enabled:
        from src.dual.dashboard import start_dashboard

        start_dashboard(runtime, config.dual.dashboard_host, config.dual.dashboard_port)
    from src.dual.metrics import start_metrics

    start_metrics(runtime)
    if sourcewatch.enabled():
        sourcewatch.watch(lambda: _restart(runtime, "Source code"))
    return DualDLPAddon(engine, runtime)


_addon = build()
addons = [_addon] if WORKER else [_addon, Channels(sys._bmdlp_runtime, config.dual)]
