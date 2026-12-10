"""State without a database.

* `SettingsStore`  - runtime settings changed from the dashboard (mode,
  Gemma endpoint/model/API key, users), in one Fernet-encrypted file
  written atomically. The key comes from DIDLP_SETTINGS_KEY, the file named
  by DIDLP_SETTINGS_KEY_FILE, or a key file created next to the settings on
  first use (owner-only access).
* `EventLog`       - bounded in-memory ring of decision events. Events hold
  metadata only (types, locations, hashes, reason codes), never payloads.
* `CaseStore`      - REVIEW cases and analyst labels, in memory, exportable
  as JSONL for the evaluation set.
* `Stats`          - counters and latency samples for the dashboard.
* `SecureFile`     - another JSON document encrypted with the settings key
  (learning data, behaviour profiles).

All of it is thread-safe: the proxy and the dashboard run on different
threads. Everything but the settings file is lost on restart by design.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
import uuid
from collections import Counter, deque
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger("dlp_proxy")


class SettingsStore:
    def __init__(self, data_dir: str | os.PathLike, key: str | None = None):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "settings.enc"
        self._lock = threading.Lock()
        self._fernet = Fernet(self._load_key(key))
        self._data = self._read()
        self.version = 0

    def _load_key(self, key: str | None) -> bytes:
        key = key or os.environ.get("DIDLP_SETTINGS_KEY")
        if key:
            return key.encode()
        # A key file beside the data protects only against copying the
        # encrypted files alone; DIDLP_SETTINGS_KEY_FILE puts it elsewhere
        # (another volume, a secrets mount) so a copy of data/ is not enough.
        key_file = Path(os.environ.get("DIDLP_SETTINGS_KEY_FILE") or self.dir / "settings.key")
        if key_file.exists():
            _warn_if_shared(key_file)
            return key_file.read_bytes().strip()
        key_file.parent.mkdir(parents=True, exist_ok=True)
        new = Fernet.generate_key()
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(new)
        _restrict_windows_acl(key_file)
        return new

    def _read(self) -> dict:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self._fernet.decrypt(self.path.read_bytes()))
        except InvalidToken:
            raise RuntimeError(
                f"{self.path} cannot be decrypted with the configured key "
                "(DIDLP_SETTINGS_KEY / settings.key)"
            )

    def _write(self) -> None:
        _atomic_write(self.path, self._fernet.encrypt(json.dumps(self._data).encode()))

    def file(self, name: str) -> "SecureFile":
        return SecureFile(self.dir / name, self._fernet)

    def get(self, key: str, default=None):
        with self._lock:
            value = self._data.get(key, default)
            return json.loads(json.dumps(value)) if value is not None else default

    def update(self, key: str, value) -> None:
        with self._lock:
            self._data[key] = value
            self._write()
            self.version += 1


def _warn_if_shared(key_file: Path) -> None:
    if os.name != "nt" and key_file.stat().st_mode & 0o077:
        logger.warning(f"{key_file} is readable by other users; run: chmod 600 {key_file}")


def _restrict_windows_acl(key_file: Path) -> None:
    """O_CREAT's mode is ignored on Windows, where the file inherits the
    folder's ACL (often readable by all users): limit it to this account,
    SYSTEM and Administrators. Best effort."""
    if os.name != "nt":
        return
    import subprocess  # nosec B404 - fixed argument list, no shell

    user = os.environ.get("USERNAME", "")
    domain = os.environ.get("USERDOMAIN", "")
    if not user:
        return
    grants = [f"{domain}\\{user}:F" if domain else f"{user}:F", "*S-1-5-18:F", "*S-1-5-32-544:F"]
    args = ["icacls", str(key_file), "/inheritance:r"]
    for g in grants:
        args += ["/grant:r", g]
    try:
        subprocess.run(args, check=True, capture_output=True, timeout=15)  # nosec B603
    except (OSError, subprocess.SubprocessError) as e:
        logger.warning(f"Could not restrict access to {key_file}: {e}")


def _atomic_write(path: Path, blob: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.stem}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class SecureFile:
    """One JSON document, Fernet-encrypted, written atomically."""

    def __init__(self, path: Path, fernet: Fernet):
        self.path, self._fernet = Path(path), fernet

    def load(self) -> dict:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self._fernet.decrypt(self.path.read_bytes()))
        except (InvalidToken, ValueError):
            # Unreadable learning/behaviour data is not worth refusing to start for.
            bad = self.path.with_suffix(self.path.suffix + ".unreadable")
            os.replace(self.path, bad)
            return {}

    def save(self, data: dict) -> None:
        _atomic_write(self.path, self._fernet.encrypt(json.dumps(data).encode()))


class EventLog:
    def __init__(self, maxlen: int = 5000):
        self._events: deque[dict] = deque(maxlen=maxlen)
        self._lock = threading.Lock()

    def add(self, event: dict) -> dict:
        event = {"id": uuid.uuid4().hex[:12], "ts": time.time(), **event}
        with self._lock:
            self._events.appendleft(event)
        return event

    @property
    def capacity(self) -> int:
        return self._events.maxlen or 0

    def recent(self, limit: int = 100, action: str | None = None) -> list[dict]:
        with self._lock:
            items = list(self._events)
        if action:
            items = [e for e in items if e.get("action") == action]
        return items[:limit]

    def get(self, event_id: str) -> dict | None:
        with self._lock:
            return next((e for e in self._events if e["id"] == event_id), None)


LABELS = ("true_positive", "false_positive", "false_negative", "benign")


class CaseStore:
    def __init__(self, maxlen: int = 2000):
        self._cases: dict[str, dict] = {}
        self._order: deque[str] = deque()
        self._maxlen = maxlen
        self._feedback: deque[dict] = deque(maxlen=10000)
        self._lock = threading.Lock()

    def open(self, event: dict, kind: str = "review", justification: str = "") -> dict:
        case = {
            "id": "case-" + uuid.uuid4().hex[:10],
            "event_id": event["id"],
            "created": time.time(),
            "status": "open",
            "kind": kind,  # review | exception_request
            "justification": justification[:1000],
            "client": event.get("client"),
            "host": event.get("host", ""),
            "user": event.get("user", ""),
            "action": event.get("action"),
            "request_id": event.get("request_id"),
            "destination": event.get("destination"),
            "reasons": event.get("reasons", []),
            "findings": event.get("findings", []),
            "label": None,
            "note": "",
            "analyst": None,
        }
        with self._lock:
            self._cases[case["id"]] = case
            self._order.appendleft(case["id"])
            while len(self._order) > self._maxlen:
                self._cases.pop(self._order.pop(), None)
        return case

    def list(self, status: str | None = None) -> list[dict]:
        with self._lock:
            cases = [dict(self._cases[c]) for c in self._order]
        return [c for c in cases if status is None or c["status"] == status]

    def get(self, case_id: str) -> dict | None:
        with self._lock:
            c = self._cases.get(case_id)
            return dict(c) if c else None

    def resolve(self, case_id: str, label: str, note: str, analyst: str) -> dict:
        if label not in LABELS:
            raise ValueError("unknown label")
        with self._lock:
            case = self._cases.get(case_id)
            if case is None:
                raise KeyError(case_id)
            case.update(
                status="closed", label=label, note=note[:1000], analyst=analyst,
                closed=time.time(),
            )
            self._feedback.append(
                {
                    "case_id": case_id,
                    "kind": case.get("kind", "review"),
                    "label": label,
                    "reasons": case["reasons"],
                    "findings": case["findings"],
                    "note": case["note"],
                    "analyst": analyst,
                    "ts": case["closed"],
                }
            )
            return dict(case)

    def export_jsonl(self) -> str:
        with self._lock:
            return "".join(json.dumps(f) + "\n" for f in self._feedback)

    def feedback_count(self) -> int:
        with self._lock:
            return len(self._feedback)


class Stats:
    def __init__(self, samples: int = 2000):
        self._lock = threading.Lock()
        self.counters: Counter = Counter()
        self.entity_types: Counter = Counter()
        self.agreement: Counter = Counter()
        self.engine_status: Counter = Counter()
        self._latency: deque[float] = deque(maxlen=samples)
        self._gemma_latency: deque[float] = deque(maxlen=samples)
        self.started = time.time()

    def record(self, event: dict) -> None:
        with self._lock:
            self.counters["requests_total"] += 1
            self.counters[f"action_{event.get('action')}"] += 1
            self.counters[f"direction_{event.get('direction', 'request')}"] += 1
            if event.get("enforced") is False and event.get("action") != "allow":
                self.counters["not_enforced"] += 1
            for f in event.get("findings", []):
                for t in f.get("types", []):
                    self.entity_types[t] += 1
            for k, v in (event.get("agreement") or {}).items():
                self.agreement[k] += v
            for engine, status in (event.get("engines") or {}).items():
                self.engine_status[f"{engine}:{status}"] += 1
            if event.get("latency_ms") is not None:
                self._latency.append(event["latency_ms"])
            if event.get("gemma_latency_ms") is not None:
                self._gemma_latency.append(event["gemma_latency_ms"])

    @staticmethod
    def _pct(values, p):
        if not values:
            return None
        ordered = sorted(values)
        return round(ordered[min(len(ordered) - 1, int(p / 100 * len(ordered)))], 1)

    def snapshot(self) -> dict:
        with self._lock:
            lat, glat = list(self._latency), list(self._gemma_latency)
            return {
                "uptime_s": round(time.time() - self.started),
                "counters": dict(self.counters),
                "entity_types": dict(self.entity_types.most_common(20)),
                "agreement": dict(self.agreement),
                "engine_status": dict(self.engine_status),
                "latency_ms": {"p50": self._pct(lat, 50), "p95": self._pct(lat, 95), "p99": self._pct(lat, 99)},
                "gemma_latency_ms": {"p50": self._pct(glat, 50), "p95": self._pct(glat, 95)},
            }
