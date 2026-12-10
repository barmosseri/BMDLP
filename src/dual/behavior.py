"""Per-client behaviour analytics (UEBA-lite).

Each client (source IP) gets a small profile: recent requests with their
action and whether they carried sensitive data, the destinations it has
used, an hour-of-day histogram and a slowly moving daily baseline. A request
with findings is scored 0-100 from:

* burst          - many sensitive requests in the last 10 minutes
* new_destination- sensitive data to a host this client never used before
* repeated_blocks- several blocked / held requests in the last hour
* off_hours      - activity at an hour this client is normally idle
* volume         - far more sensitive requests today than its baseline

The score can only escalate a decision (to ALERT, or to BLOCK when
`behavior_block_score` is set). Profiles hold counts and host names only,
never content, and are persisted encrypted (throttled writes).
"""

from __future__ import annotations

import threading
import time
from collections import deque

WINDOW = 24 * 3600
MAX_EVENTS = 4000
MAX_DESTINATIONS = 500
SAVE_EVERY = 60.0
SENSITIVE = {"alert", "warn", "mask", "review", "block"}


class BehaviorTracker:
    def __init__(self, file=None, clock=time.time):
        self.file = file
        self.clock = clock
        self._lock = threading.Lock()
        self._profiles: dict[str, dict] = {}
        self._dirty = False
        self._saved = 0.0
        if file is not None:
            for client, p in (file.load().get("profiles") or {}).items():
                self._profiles[client] = self._revive(p)

    @staticmethod
    def _new() -> dict:
        return {"events": deque(maxlen=MAX_EVENTS), "destinations": {}, "hours": [0] * 24,
                "baseline": None, "day": None, "day_count": 0, "total": 0}

    def _revive(self, p: dict) -> dict:
        prof = self._new()
        prof.update({k: v for k, v in p.items() if k != "events"})
        prof["events"].extend(tuple(e) for e in p.get("events", []))
        return prof

    def _profile(self, client: str) -> dict:
        prof = self._profiles.get(client)
        if prof is None:
            prof = self._profiles[client] = self._new()
        return prof

    # --------------------------------------------------------------- scoring

    def assess(self, client: str, destination: str, sensitive: bool, burst: int = 5) -> dict:
        """Score this request against the client's history (before it is recorded)."""
        if not client or not sensitive:
            return {"score": 0, "factors": []}
        now = self.clock()
        with self._lock:
            prof = self._profiles.get(client)
            if prof is None:
                return {"score": 0, "factors": []}
            events = [e for e in prof["events"] if now - e[0] <= WINDOW]
            recent = sum(1 for e in events if now - e[0] <= 600 and e[2]) + 1
            blocks = sum(1 for e in events if now - e[0] <= 3600 and e[1] in ("block", "review"))
            today = sum(1 for e in events if e[2]) + 1
            known = destination in prof["destinations"]
            hours = list(prof["hours"])
            baseline = prof["baseline"]
            total = prof["total"]
        factors: list[tuple[str, int]] = []
        if recent >= burst:
            factors.append((f"burst:{recent}_sensitive_in_10min", min(50, 30 + 4 * (recent - burst))))
        if not known and total >= 20:
            factors.append(("new_destination", 25))
        if blocks >= 3:
            factors.append((f"repeated_blocks:{blocks}_in_1h", min(40, 10 * blocks)))
        hour = time.localtime(now).tm_hour
        if sum(hours) >= 50 and hours[hour] <= 0.02 * sum(hours):
            factors.append((f"off_hours:{hour:02d}h", 15))
        if baseline is not None and today >= 10 and today > 3 * max(baseline, 1.0):
            factors.append((f"volume:{today}_today_vs_{baseline:.0f}_usual", 20))
        return {"score": min(100, sum(w for _, w in factors)), "factors": [f for f, _ in factors]}

    def observe(self, client: str, destination: str, action: str, sensitive: bool | None = None) -> None:
        """Record a request. `sensitive`: it carried detected data (default: inferred from the action)."""
        if not client:
            return
        now = self.clock()
        sensitive = action in SENSITIVE if sensitive is None else bool(sensitive or action in SENSITIVE)
        with self._lock:
            prof = self._profile(client)
            prof["events"].append((now, action, sensitive))
            prof["total"] += 1
            prof["hours"][time.localtime(now).tm_hour] += 1
            dests = prof["destinations"]
            dests[destination] = now
            if len(dests) > MAX_DESTINATIONS:
                for old in sorted(dests, key=dests.get)[: len(dests) - MAX_DESTINATIONS]:
                    dests.pop(old, None)
            day = time.strftime("%Y-%m-%d", time.localtime(now))
            if prof["day"] != day:
                if prof["day"] is not None:
                    prev = prof["day_count"]
                    prof["baseline"] = prev if prof["baseline"] is None else 0.8 * prof["baseline"] + 0.2 * prev
                prof["day"], prof["day_count"] = day, 0
            if sensitive:
                prof["day_count"] += 1
            self._dirty = True
        self.maybe_save()

    def summary(self, client: str) -> str:
        """One line for the AI prompt (counts only)."""
        now = self.clock()
        with self._lock:
            prof = self._profiles.get(client)
            if prof is None:
                return "no history for this client"
            events = [e for e in prof["events"] if now - e[0] <= WINDOW]
            sens = sum(1 for e in events if e[2])
            blocks = sum(1 for e in events if e[1] in ("block", "review"))
            n_dest = len(prof["destinations"])
        return (f"{len(events)} requests in the last 24h, {sens} with sensitive data, {blocks} blocked; "
                f"{n_dest} distinct destinations known")

    def top(self, limit: int = 20) -> list[dict]:
        now = self.clock()
        with self._lock:
            rows = []
            for client, prof in self._profiles.items():
                events = [e for e in prof["events"] if now - e[0] <= WINDOW]
                rows.append({
                    "client": client, "requests_24h": len(events),
                    "sensitive_24h": sum(1 for e in events if e[2]),
                    "blocked_24h": sum(1 for e in events if e[1] in ("block", "review")),
                    "destinations": len(prof["destinations"]),
                    "baseline": round(prof["baseline"], 1) if prof["baseline"] is not None else None,
                })
        rows.sort(key=lambda r: (r["blocked_24h"], r["sensitive_24h"]), reverse=True)
        return rows[:limit]

    def maybe_save(self, force: bool = False) -> None:
        if self.file is None:
            return
        now = time.monotonic()
        with self._lock:
            if not self._dirty or (not force and now - self._saved < SAVE_EVERY):
                return
            data = {"profiles": {
                c: {**{k: v for k, v in p.items() if k != "events"}, "events": [list(e) for e in p["events"]]}
                for c, p in self._profiles.items()
            }}
            self._dirty, self._saved = False, now
        self.file.save(data)
