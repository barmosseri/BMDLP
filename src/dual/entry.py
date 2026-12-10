"""mitmdump entry point for IAI ITC DLP.

    mitmdump -s src/dual/entry.py      (or: aidlp start)

One process: the proxy, both engines, and the dashboard on its own thread.
No database, no Prometheus server, no Redis.
"""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

RESTART_EXIT_CODE = 75

# mitmproxy re-runs this script when a file changes, but keeps every module it
# already imported, so a hot reload would mix old and new code (and the old
# dashboard thread still holds its port). Restart the whole process instead:
# `aidlp start` / start.bat relaunches on this exit code.


def _restart(runtime, what: str = "Code") -> None:
    print(f"[IAI ITC DLP] {what} changed while running. Restarting the proxy...", flush=True)
    try:
        runtime.identities.maybe_save(force=True)
        runtime.ueba.save(force=True)
        runtime.siem.flush()
    except Exception:
        pass
    os._exit(RESTART_EXIT_CODE)


_previous = getattr(sys, "_didlp_runtime", None)
if _previous is not None:
    _restart(_previous)


def _source_snapshot() -> dict:
    # mitmproxy only watches this script. Watch every module and template too,
    # so a running proxy never serves new templates with old code (or vice versa).
    src = os.path.join(_ROOT, "src")
    out = {}
    for base, _dirs, files in os.walk(src):
        for name in files:
            if name.endswith((".py", ".html")):
                path = os.path.join(base, name)
                try:
                    out[path] = os.stat(path).st_mtime_ns
                except OSError:
                    pass
    return out


def _watch_sources(runtime, interval: float = 2.0) -> None:
    import threading
    import time

    initial = _source_snapshot()

    def loop() -> None:
        while True:
            time.sleep(interval)
            if _source_snapshot() != initial:
                time.sleep(0.5)  # let an editor finish writing related files
                _restart(runtime, "Source code")

    threading.Thread(target=loop, name="didlp-source-watch", daemon=True).start()


from src.config import config  # noqa: E402
from src.dlp_engine import DLPEngine  # noqa: E402
from src.dual.addon import DualDLPAddon  # noqa: E402
from src.dual.runtime import DualRuntime  # noqa: E402


def build() -> DualDLPAddon:
    engine = DLPEngine()
    runtime = DualRuntime(config.dual, engine)
    sys._didlp_runtime = runtime
    runtime.siem.install_log_handler()  # forward warnings/errors to the SIEM when enabled
    runtime.siem.audit("system_start", src="localhost", mode=runtime.mode)
    if config.dual.dashboard_enabled:
        from src.dual.dashboard import start_dashboard

        start_dashboard(runtime, config.dual.dashboard_host, config.dual.dashboard_port)
    if os.environ.get("DIDLP_WATCH_SOURCES", "1") != "0":
        _watch_sources(runtime)
    return DualDLPAddon(engine, runtime)


class _Channels:
    """Non-HTTP channels: the SMTP relay and the at-rest scanner. Started once
    mitmproxy's event loop runs, because inspection must happen on that loop."""

    def __init__(self, runtime):
        self.runtime = runtime

    def running(self):
        import asyncio
        import logging

        log = logging.getLogger("dual_dlp")
        self.runtime.proxy_loop = asyncio.get_running_loop()
        if config.dual.smtp.enabled and getattr(self.runtime, "mail_relay", None) is None:
            from src.dual.mail import RelayConfigError, start_relay

            try:
                start_relay(self.runtime, config.dual.smtp)
            except (RelayConfigError, OSError) as e:
                log.error("SMTP relay not started: %s", e)
        if config.dual.at_rest.enabled and getattr(self.runtime, "rest_scanner", None) is None:
            from src.dual.rest_scan import start_scanner

            start_scanner(self.runtime, config.dual.at_rest)

    def done(self):
        for name in ("mail_relay", "rest_scanner"):
            channel = getattr(self.runtime, name, None)
            if channel is not None:
                channel.stop()


_addon = build()
addons = [_addon, _Channels(sys._didlp_runtime)]
