"""Restart on code changes.

mitmproxy re-runs its script when the file changes but keeps every module
it already imported, so a hot reload would mix old and new code. Instead,
the process exits with RESTART_EXIT_CODE and `bmdlp start` / start.bat
relaunches it. Every module and template under src/ is watched.
"""

from __future__ import annotations

import logging
import os
import threading
import time

logger = logging.getLogger("dual_dlp")
RESTART_EXIT_CODE = 75
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def enabled() -> bool:
    return os.environ.get("BMDLP_WATCH_SOURCES", "1") != "0"


def snapshot() -> dict:
    out = {}
    for base, _dirs, files in os.walk(os.path.join(ROOT, "src")):
        for name in files:
            if name.endswith((".py", ".html")):
                path = os.path.join(base, name)
                try:
                    out[path] = os.stat(path).st_mtime_ns
                except OSError:
                    pass
    return out


def watch(on_change, interval: float = 2.0) -> None:
    """Call `on_change()` (once) on a daemon thread when a source changes."""
    initial = snapshot()

    def loop() -> None:
        while True:
            time.sleep(interval)
            if snapshot() != initial:
                time.sleep(0.5)  # let an editor finish writing related files
                on_change()
                return

    threading.Thread(target=loop, name="bmdlp-source-watch", daemon=True).start()


def save_state(runtime) -> None:
    """Persist what lives in memory before the process exits."""
    for step in (
        lambda: runtime.identities.maybe_save(force=True),
        lambda: runtime.ueba.save(force=True),
        lambda: runtime.behavior.maybe_save(force=True),
        lambda: runtime.rollup.save(),
        lambda: runtime.events.flush(compact=True),
        lambda: runtime.siem.flush(),
    ):
        try:
            step()
        except Exception:
            logger.warning("Pre-restart flush step failed", exc_info=True)
