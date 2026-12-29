"""A proxy worker process in a multi-process deployment.

The worker runs mitmproxy and inspects its own traffic (decryption, rules,
Presidio, the AI engine, masking) on its own CPU core. Everything shared by
all users lives in the coordinator and is reached over the cluster RPC:
recording events, review cases, counters, notices, behaviour and UEBA
profiles, identities and sign-in sessions, exceptions.

Read-mostly configuration (settings, rules, EDM, fingerprints, learned
patterns) is read from the encrypted files the coordinator writes, and
re-read when they change. A worker never writes them.
"""

from __future__ import annotations

import logging
import os
import threading
import time

from src.dual.cluster.rpc import RpcClient, Unavailable
from src.dual.detection_admin import DetectionServices
from src.dual.learning import LearningStore
from src.dual.runtime import DualRuntime
from src.dual.store import SecureFile, SettingsStore

logger = logging.getLogger("dual_dlp")

ENV_ADDR = "BMDLP_CLUSTER_ADDR"
ENV_KEY = "BMDLP_CLUSTER_KEY"
ENV_INDEX = "BMDLP_WORKER_INDEX"
ENV_PAC_BASE = "BMDLP_PAC_BASE"

# Files the coordinator writes that change what a worker detects.
DETECTION_FILES = ("edm.enc", "fingerprints.enc", "sync.enc", "learning.enc")


def connect_from_env() -> RpcClient:
    host, _, port = os.environ[ENV_ADDR].rpartition(":")
    return RpcClient((host, int(port)), bytes.fromhex(os.environ[ENV_KEY]))


class ReadOnlyFile(SecureFile):
    """The coordinator owns the file: read it, never write or rename it."""

    def load(self) -> dict:
        try:
            return super().load() if self.path.exists() else {}
        except OSError:
            return {}

    def save(self, data: dict) -> None:
        pass


class WorkerSettings(SettingsStore):
    def file(self, name: str) -> SecureFile:
        return ReadOnlyFile(self.dir / name, self._fernet)

    def update(self, key: str, value) -> None:
        raise RuntimeError("settings are changed on the coordinator (dashboard), not in a proxy worker")


class Remote:
    """Methods of one coordinator object, called by name ("ueba.assess")."""

    def __init__(self, rpc: RpcClient, prefix: str, casts: tuple[str, ...] = ()):
        self._rpc, self._prefix, self._casts = rpc, prefix, set(casts)

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)
        target = f"{self._prefix}.{name}"
        if name in self._casts:
            return lambda *a, **kw: self._rpc.cast(target, *a, **kw)
        return lambda *a, **kw: self._rpc.call(target, *a, **kw)


class WorkerLearning(LearningStore):
    """Fingerprints are computed locally (same secret as the coordinator);
    exceptions and analyst examples are the coordinator's."""

    def __init__(self, file, rpc: RpcClient):
        super().__init__(file)
        if not (file.load() or {}).get("secret"):
            raise RuntimeError("learning.enc has no secret yet: start the coordinator first")
        self._rpc = rpc
        self._cache: dict = {}

    def _cached(self, name: str, *args, ttl: float = 2.0):
        key = (name, args)
        hit = self._cache.get(key)
        now = time.monotonic()
        if hit and now - hit[0] < ttl:
            return hit[1]
        value = self._rpc.call(f"learning.{name}", *args)
        self._cache[key] = (now, value)
        return value

    def match(self, fp: str, destination: str, client: str) -> dict | None:
        return self._rpc.call("learning.match", fp, destination, client)

    def active_exceptions(self) -> list[dict]:
        return self._cached("active_exceptions")

    def recent_examples(self, n: int) -> list[dict]:
        return self._cached("recent_examples", n)

    def false_positive_context(self, n: int = 5) -> str:
        return self._cached("false_positive_context", n)

    def _save(self) -> None:
        pass


class RemoteIdentityResolver:
    """Sign-in state is the coordinator's (a client may reach the portal
    and another worker); configuration checks are local."""

    def __init__(self, cfg, rpc: RpcClient):
        self.cfg, self._rpc = cfg, rpc

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.enabled)

    @property
    def proxy_auth_enabled(self) -> bool:
        return self.enabled and self.cfg.proxy_auth != "off"

    @property
    def require_identity(self) -> bool:
        return self.enabled and bool(self.cfg.require_identity)

    def ignored_headers(self, headers) -> list[str]:
        wanted = {h.lower() for h in self.cfg.client_identity_headers}
        seen: dict[str, str] = {}
        for name in headers.keys():
            if name.lower() in wanted:
                seen.setdefault(name.lower(), name)
        return sorted(seen.values(), key=str.lower)

    def resolve(self, conn_id, ip: str) -> dict:
        return self._rpc.call("identity.resolve", conn_id, ip)

    def authenticate_proxy(self, header: str, conn_id, ip: str):
        return self._rpc.call("identity.authenticate_proxy", header, conn_id, ip)

    def note_request(self, identity: dict | None, ignored: list[str] | None = None) -> None:
        self._rpc.cast("identity.note_request", identity, ignored)

    def release_connection(self, conn_id, reason: str = "disconnected") -> None:
        self._rpc.cast("identity.release_connection", conn_id, reason)


class WorkerRuntime(DualRuntime):
    serves_pac = False  # the coordinator serves the PAC file and the portal

    def __init__(self, dual_config, legacy_engine=None, rpc: RpcClient | None = None,
                 settings: SettingsStore | None = None, gemma_transport=None, refresh: float = 2.0):
        self.rpc = rpc or connect_from_env()
        self.index = int(os.environ.get(ENV_INDEX, "0") or 0)
        super().__init__(dual_config, legacy_engine,
                         settings=settings or WorkerSettings(dual_config.data_dir),
                         gemma_transport=gemma_transport)
        self.pac_base = os.environ.get(ENV_PAC_BASE) or None
        self._file_sigs = self._detection_sigs()
        if refresh:
            threading.Thread(target=self._refresh_loop, args=(refresh,), name="worker-refresh",
                             daemon=True).start()

    def _build_state(self, dual_config) -> None:
        rpc = self.rpc
        self.events = self.cases = self.stats = self.rollup = self.identities = None
        self.alerts = Remote(rpc, "alerts", casts=("notify",))
        self.siem = Remote(rpc, "siem", casts=("audit", "decision"))
        self.behavior = Remote(rpc, "behavior", casts=("observe",))
        self.ueba = Remote(rpc, "ueba")
        self.behavioral = Remote(rpc, "behavioral", casts=("observe_content",))
        self.notices = Remote(rpc, "notices")
        self.learning = WorkerLearning(self.settings.file("learning.enc"), rpc)
        self.identity_resolver = RemoteIdentityResolver(dual_config.identity, rpc)

    # ----------------------------------------------------- shared state

    def record(self, **kwargs) -> dict:
        return self.rpc.call("record", **kwargs)

    def count(self, name: str, n: int = 1) -> None:
        self.rpc.cast("count", name, n)

    def finalize(self, result) -> None:
        # The event as the worker last changed it (enforcement, labels) wins.
        self.rpc.cast("finalize", result.event, result.token)

    def _sync_observe(self, correlated, by_id) -> None:
        used = {c.segment_id for c in correlated}
        self.rpc.cast("sync.observe", correlated, {k: v for k, v in by_id.items() if k in used})

    def _sync_record_reconcile(self, stats) -> None:
        self.rpc.cast("sync.record_reconcile", stats)

    # ------------------------------------------- configuration refresh

    def _detection_sigs(self) -> dict:
        out = {}
        for name in DETECTION_FILES:
            try:
                st = (self.settings.dir / name).stat()
                out[name] = (st.st_mtime_ns, st.st_size)
            except OSError:
                out[name] = None
        return out

    def refresh(self) -> bool:
        """Re-read what the coordinator changed. True when anything did."""
        settings_changed = self.settings.reload_if_changed()
        sigs = self._detection_sigs()
        files_changed = sigs != self._file_sigs
        if not (settings_changed or files_changed):
            return False
        self._file_sigs = sigs
        if settings_changed:
            self.load_rules()
        # EDM, fingerprints, learned patterns, labels and code names.
        self.learning.listeners.clear()
        self.detection = DetectionServices(self.cfg, self.settings, self.learning, self.detector)
        logger.info("worker %d: configuration reloaded", self.index)
        return True

    def _refresh_loop(self, interval: float) -> None:
        down_since = None
        while True:
            time.sleep(interval)
            try:
                self.refresh()
            except Exception:
                logger.exception("worker %d: configuration reload failed", self.index)
            try:
                self.rpc.call("ping")
                down_since = None
            except Unavailable:
                down_since = down_since or time.monotonic()
                if time.monotonic() - down_since > 10:
                    # The coordinator is gone: stop rather than proxy without state.
                    logger.error("worker %d: coordinator unreachable; exiting", self.index)
                    os._exit(3)
            except Exception:
                logger.debug("worker %d: heartbeat failed", self.index, exc_info=True)
