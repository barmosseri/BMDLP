"""Data at rest: scan folders and network shares reachable from this server.

Targets are local folders or UNC shares (\\\\fileserver\\share). Each file is
inspected with the same pipeline as a mail attachment or an uploaded file
(DualRuntime.normalize_content): a cheap rules-only pass first, then a full
inspection (engines, policy, event) for files that look sensitive.

Scanning is incremental: path -> (mtime, size, sha256, result) is kept in a
SQLite database in the data directory, so unchanged files are skipped.
Events are recorded for sensitive files only (record_clean adds the rest);
counters for every run are kept for the dashboard.
"""

from __future__ import annotations

import fnmatch
import hashlib
import logging
import os
import shutil
import sqlite3
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from src.dual.models import Action, Decision, EngineResult, EngineStatus

logger = logging.getLogger("dual_dlp")

try:
    from src.dual import labels as _labels
except ImportError:  # the labels module is optional
    _labels = None

COUNTERS = ("files_seen", "files_scanned", "skipped_unchanged", "skipped_large", "skipped_excluded",
            "unsupported", "sensitive", "clean", "errors", "quarantined")


def _is_unc(path: str) -> bool:
    return path.startswith(("\\\\", "//"))


class RestScanner:
    def __init__(self, runtime, cfg=None):
        self.runtime = runtime
        self.cfg = cfg or runtime.cfg.at_rest
        self.db_path = Path(runtime.settings.dir) / "at_rest.db"
        self.quarantine_dir = Path(self.cfg.quarantine_dir or Path(runtime.settings.dir) / "at_rest_quarantine")
        self._run_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._current: dict = {}
        self._last: dict = {}
        self.next_run: float | None = None
        self._init_db()

    # ------------------------------------------------------------ storage

    def _db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._db() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, target TEXT, mtime REAL, size INTEGER, "
                "sha256 TEXT, result TEXT, action TEXT, types TEXT, label TEXT, event_id TEXT, scanned REAL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS files_result ON files (result, scanned)")

    def _known(self, conn, path: str):
        return conn.execute("SELECT mtime, size, sha256 FROM files WHERE path = ?", (path,)).fetchone()

    @staticmethod
    def _save(conn, row: dict) -> None:
        conn.execute(
            "INSERT OR REPLACE INTO files (path, target, mtime, size, sha256, result, action, types, label, "
            "event_id, scanned) VALUES (:path, :target, :mtime, :size, :sha256, :result, :action, :types, "
            ":label, :event_id, :scanned)", row)

    # ------------------------------------------------------------ lifecycle

    def start(self) -> None:
        """Scheduled scans every interval_minutes (0: manual runs only)."""
        if self.cfg.interval_minutes <= 0 or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="didlp-at-rest", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=30)
            self._thread = None

    def _loop(self) -> None:
        interval = self.cfg.interval_minutes * 60
        self.next_run = time.time() + 30  # let the proxy finish starting first
        while not self._stop.wait(max(0.0, self.next_run - time.time())):
            try:
                self.run_once()
            except Exception:
                logger.exception("at-rest scan failed")
            self.next_run = time.time() + interval

    # ------------------------------------------------------------ scanning

    def run_once(self, target: str | None = None) -> dict:
        """Scan every target (or one). Returns this run's counters; if a scan
        is already running, returns the current status instead."""
        if not self._run_lock.acquire(blocking=False):
            return self.status()
        try:
            targets = [target] if target else list(self.cfg.targets)
            started = time.time()
            with self._state_lock:
                self._current = {"started": started, "targets": targets, **{k: 0 for k in COUNTERS}}
            with self._db() as conn, ThreadPoolExecutor(self.cfg.threads, thread_name_prefix="didlp-scan") as pool:
                for t in targets:
                    if self._stop.is_set():
                        break
                    self._scan_target(conn, pool, t)
            with self._state_lock:
                run = dict(self._current, finished=time.time(), duration_s=round(time.time() - started, 2))
                self._last, self._current = run, {}
            logger.info("at-rest scan finished: %d files, %d sensitive", run["files_scanned"], run["sensitive"])
            return run
        finally:
            self._run_lock.release()

    def _count(self, key: str, n: int = 1) -> None:
        with self._state_lock:
            self._current[key] = self._current.get(key, 0) + n

    def _included(self, name: str, rel: str) -> bool:
        def match(patterns):
            return any(fnmatch.fnmatch(name.lower(), p.lower()) or fnmatch.fnmatch(rel.lower(), p.lower())
                       for p in patterns)

        return match(self.cfg.include or ["*"]) and not match(self.cfg.exclude)

    def _files(self, root: str):
        quarantine = os.path.normcase(os.path.abspath(self.quarantine_dir))
        if os.path.isfile(root):
            yield root, os.path.basename(root)
            return
        if not os.path.isdir(root):
            self._count("errors")
            logger.warning("at-rest target is not reachable: %s", root)
            return
        for base, dirs, names in os.walk(root, followlinks=self.cfg.follow_symlinks,
                                         onerror=lambda e: self._count("errors")):
            if os.path.normcase(os.path.abspath(base)).startswith(quarantine):
                dirs[:] = []
                continue
            for name in names:
                yield os.path.join(base, name), os.path.relpath(os.path.join(base, name), root)

    def _scan_target(self, conn, pool, target: str) -> None:
        inflight = set()
        for path, rel in self._files(target):
            if self._stop.is_set():
                break
            job = self._prepare(conn, path, rel, target)
            if job is None:
                continue
            inflight.add(pool.submit(self._scan_file, *job))
            if len(inflight) >= self.cfg.threads * 4:
                done, inflight = wait(inflight, return_when=FIRST_COMPLETED)
                self._store(conn, done)
        if inflight:
            done, _ = wait(inflight)
            self._store(conn, done)

    def _prepare(self, conn, path: str, rel: str, target: str):
        """Cheap checks in the walking thread; the (path, ...) job to scan, or None."""
        self._count("files_seen")
        name = os.path.basename(path)
        if not self._included(name, rel):
            self._count("skipped_excluded")
            return None
        try:
            if not self.cfg.follow_symlinks and os.path.islink(path):
                self._count("skipped_excluded")
                return None
            st = os.stat(path)
        except OSError:
            self._count("errors")
            return None
        if st.st_size > self.cfg.max_file_size:
            self._count("skipped_large")
            return None
        known = self._known(conn, path)
        if known and known["mtime"] == st.st_mtime and known["size"] == st.st_size:
            self._count("skipped_unchanged")
            return None
        return path, target, st.st_mtime, st.st_size, known["sha256"] if known else None

    def _store(self, conn, futures) -> None:
        for fut in futures:
            try:
                row = fut.result()
            except Exception:
                logger.exception("at-rest file scan failed")
                self._count("errors")
                continue
            if row:
                self._save(conn, row)
        conn.commit()

    def _scan_file(self, path: str, target: str, mtime: float, size: int, old_sha: str | None) -> dict | None:
        try:
            with open(path, "rb") as f:
                data = f.read(self.cfg.max_file_size + 1)
        except OSError:
            self._count("errors")
            return None
        sha = hashlib.sha256(data).hexdigest()
        row = {"path": path, "target": target, "mtime": mtime, "size": size, "sha256": sha, "result": "clean",
               "action": "allow", "types": "", "label": "", "event_id": "", "scanned": time.time()}
        if sha == old_sha:
            # Touched but not changed: keep the earlier result.
            self._count("skipped_unchanged")
            return {**row, **self._previous(path)}
        self._count("files_scanned")
        name = os.path.basename(path)
        norm, _ = self.runtime.normalize_content([], [(name, data)])
        if norm.unsupported:
            self._count("unsupported")
            return {**row, "result": f"unsupported:{norm.unsupported}"}
        decision = self.runtime.run_blocking(self.runtime.dry_run(norm))
        if decision.action == Action.ALLOW:
            self._count("clean")
            if self.cfg.record_clean:
                row["event_id"] = self._record_clean(path, target, size, sha, name)
            return row
        return self._sensitive(row, norm, data, name)

    def _previous(self, path: str) -> dict:
        with self._db() as conn:
            prev = conn.execute("SELECT result, action, types, label, event_id FROM files WHERE path = ?",
                                (path,)).fetchone()
        return dict(prev) if prev else {}

    def _extra(self, path: str, target: str, size: int, sha: str, name: str) -> dict:
        return {
            "channel": "at_rest", "activity": "scan",
            "app": "File share" if _is_unc(target) else "Local disk", "app_category": "storage_at_rest",
            "bytes_in": size, "files": [{"name": name, "size": size, "sha256": sha, "path": path}],
        }

    def _record_clean(self, path, target, size, sha, name) -> str:
        event = self.runtime.record(
            direction="at_rest", request_id="rest-" + uuid.uuid4().hex[:12], destination=path,
            decision=Decision(Action.ALLOW, ["NO_POLICY_RELEVANT_FINDINGS"], []),
            engines={"dlp": EngineResult("dlp", EngineStatus.OK)}, latency_ms=0.0,
            extra=self._extra(path, target, size, sha, name))
        return event["id"]

    def _sensitive(self, row: dict, norm, data: bytes, name: str) -> dict:
        path, target = row["path"], row["target"]
        extra = self._extra(path, target, row["size"], row["sha256"], name)
        result = self.runtime.run_blocking(
            self.runtime.inspect(norm, "rest-" + uuid.uuid4().hex[:12], path, "", extra=extra))
        event = result.event
        types = sorted({t for f in event.get("findings", []) for t in f.get("types", [])})
        label = self._label(name, data, event.get("findings", []))
        if label:
            event["label"] = label
        if result.decision.action == Action.ALLOW:
            self._count("clean")
            return {**row, "event_id": event["id"]}
        self._count("sensitive")
        event["remediation"] = self._remediate(path, target, label)
        self.runtime.alerts.notify(event)
        return {**row, "result": "sensitive", "action": result.decision.action.value, "types": ",".join(types),
                "label": label, "event_id": event["id"]}

    @staticmethod
    def _label(name: str, data: bytes, findings: list) -> str:
        if _labels is None or not hasattr(_labels, "label_file"):
            return ""
        try:
            label = _labels.label_file(name, data, findings)
        except Exception:
            logger.exception("auto-labelling failed")
            return ""
        if isinstance(label, dict):
            label = label.get("name") or label.get("label") or ""
        return str(label or "")

    def _remediate(self, path: str, target: str, label: str) -> str:
        done = []
        if self.cfg.apply_labels and label and _labels is not None and hasattr(_labels, "apply_label"):
            try:
                _labels.apply_label(path, label)
                done.append("labelled")
            except Exception:
                logger.exception("could not apply a label to a scanned file")
        if self.cfg.action == "quarantine":
            try:
                rel = os.path.relpath(path, target) if os.path.isdir(target) else os.path.basename(path)
                tag = "".join(c if c.isalnum() else "_" for c in target)[-60:]
                dest = self.quarantine_dir / tag / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(path, dest)
                self._count("quarantined")
                done.append("quarantined")
            except OSError:
                logger.exception("could not quarantine a scanned file")
                self._count("errors")
        return "+".join(done) or "reported"

    # ------------------------------------------------------------ reporting

    def status(self) -> dict:
        with self._state_lock:
            current, last = dict(self._current), dict(self._last)
        with self._db() as conn:
            totals = conn.execute(
                "SELECT COUNT(*) AS files, SUM(result = 'sensitive') AS sensitive FROM files").fetchone()
        return {
            "enabled": self.cfg.enabled, "running": bool(current), "current": current or None,
            "last_run": last or None, "targets": list(self.cfg.targets),
            "interval_minutes": self.cfg.interval_minutes, "next_run": self.next_run,
            "known_files": totals["files"] or 0, "sensitive_files": totals["sensitive"] or 0,
        }

    def results(self, limit: int = 100) -> list[dict]:
        """Most recent sensitive files."""
        with self._db() as conn:
            rows = conn.execute(
                "SELECT path, target, size, sha256, action, types, label, event_id, scanned FROM files "
                "WHERE result = 'sensitive' ORDER BY scanned DESC LIMIT ?", (int(limit),)).fetchall()
        return [{**dict(r), "types": [t for t in (r["types"] or "").split(",") if t]} for r in rows]

    def forget(self) -> None:
        """Drop the incremental state: the next run rescans every file."""
        with self._db() as conn:
            conn.execute("DELETE FROM files")


def start_scanner(runtime, cfg=None) -> RestScanner:
    scanner = RestScanner(runtime, cfg)
    scanner.start()
    runtime.rest_scanner = scanner
    return scanner
