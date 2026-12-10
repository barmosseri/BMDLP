"""Non-HTTP channels: the SMTP relay and the at-rest scanner.

Started once an event loop runs, because their inspection must happen on
the loop the engines are bound to (`runtime.proxy_loop`). In a multi-worker
deployment they run in the coordinator.
"""

from __future__ import annotations

import asyncio
import logging

logger = logging.getLogger("dual_dlp")


def start_channels(runtime, dual_config) -> None:
    runtime.proxy_loop = asyncio.get_running_loop()
    if dual_config.smtp.enabled and getattr(runtime, "mail_relay", None) is None:
        from src.dual.mail import RelayConfigError, start_relay

        try:
            start_relay(runtime, dual_config.smtp)
        except (RelayConfigError, OSError) as e:
            logger.error("SMTP relay not started: %s", e)
    if dual_config.at_rest.enabled and getattr(runtime, "rest_scanner", None) is None:
        from src.dual.rest_scan import start_scanner

        start_scanner(runtime, dual_config.at_rest)


def stop_channels(runtime) -> None:
    for name in ("mail_relay", "rest_scanner"):
        channel = getattr(runtime, name, None)
        if channel is not None:
            channel.stop()


class Channels:
    """mitmproxy addon wrapper (single-process mode)."""

    def __init__(self, runtime, dual_config):
        self.runtime, self.cfg = runtime, dual_config

    def running(self):
        start_channels(self.runtime, self.cfg)

    def done(self):
        stop_channels(self.runtime)
