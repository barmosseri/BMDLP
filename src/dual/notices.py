"""End-user notifications and warn-confirmations.

Every enforced decision that affects the user (block, review, warn, mask,
held-for-confirmation) becomes a notice for that client. The client's tray
agent polls the portal (`/api/notifications`) and shows it as a desktop
notification; the block page / JSON error link to `/n/<token>` where the
user sees the details and can confirm a warning with a justification or
request an exception from the security team.

Tokens are random, short-lived, and only usable from the same client IP the
request came from. Kept in memory: a restart only forgets pending notices.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import defaultdict, deque

TOKEN_TTL = 24 * 3600
PER_CLIENT = 50

MESSAGES = {
    "block": "Blocked: the request contained {types} and was not sent.",
    "review": "Held for review: the request contained {types}. The security team will review it.",
    "mask": "Sent with {types} removed (masked) by the DLP policy.",
    "warn": "Sent, with a warning: the request contained {types}. Make sure this is permitted.",
    "held": "Waiting for you: the request contains {types}. Open the details to confirm or cancel.",
}


def types_of(event: dict) -> list[str]:
    out: list[str] = []
    for f in event.get("findings", []):
        out += [t for t in f.get("types", []) if t not in out]
    return out


class NoticeBoard:
    def __init__(self, clock=time.time):
        self.clock = clock
        self._lock = threading.Lock()
        self._notices: dict[str, deque] = defaultdict(lambda: deque(maxlen=PER_CLIENT))
        self._tokens: dict[str, dict] = {}
        self._confirmed: dict[str, float] = {}
        self._seq = 0

    def issue(self, client: str, event: dict, fp_key: str = "", held: bool = False) -> str:
        """Create a token (and later a notice) for this event."""
        token = secrets.token_urlsafe(18)
        now = self.clock()
        with self._lock:
            self._tokens[token] = {"event": event, "client": client, "fp_key": fp_key, "held": held,
                                   "created": now, "status": "pending" if held else "info"}
            if len(self._tokens) > 20000:
                for t in [t for t, v in self._tokens.items() if now - v["created"] > TOKEN_TTL]:
                    self._tokens.pop(t, None)
        return token

    def publish(self, token: str, url: str = "") -> None:
        """Called once the final action is known (after enforcement)."""
        with self._lock:
            t = self._tokens.get(token)
            if t is None:
                return
            ev = t["event"]
            kind = "held" if t["held"] and ev.get("action") == "warn" else ev.get("action")
            if kind not in MESSAGES:
                return
            types = ", ".join(types_of(ev)) or "sensitive data"
            self._seq += 1
            self._notices[t["client"]].append({
                "seq": self._seq, "ts": self.clock(), "kind": kind, "event_id": ev.get("id"),
                "destination": ev.get("destination"), "types": types_of(ev),
                "title": "Data Loss Prevention", "message": MESSAGES[kind].format(types=types),
                "url": url,
            })

    def latest(self) -> int:
        with self._lock:
            return self._seq

    def for_client(self, client: str, since: int = 0) -> list[dict]:
        with self._lock:
            return [dict(n) for n in self._notices.get(client, ()) if n["seq"] > since]

    def get(self, token: str, client: str) -> dict | None:
        with self._lock:
            t = self._tokens.get(token)
            if t is None or t["client"] != client or self.clock() - t["created"] > TOKEN_TTL:
                return None
            return dict(t)

    def confirm(self, token: str, client: str, justification: str, valid_minutes: float) -> dict | None:
        with self._lock:
            t = self._tokens.get(token)
            if t is None or t["client"] != client or not t["held"] or t["status"] != "pending":
                return None
            t["status"] = "confirmed"
            t["justification"] = justification[:1000]
            self._confirmed[t["fp_key"]] = self.clock() + valid_minutes * 60
            t["event"]["user_justification"] = t["justification"]
            t["event"]["outcome"] = "confirmed_by_user"
            return dict(t)

    def mark(self, token: str, status: str) -> None:
        with self._lock:
            if token in self._tokens:
                self._tokens[token]["status"] = status

    def confirmed(self, fp_key: str) -> bool:
        with self._lock:
            exp = self._confirmed.get(fp_key)
            if exp is None:
                return False
            if exp < self.clock():
                self._confirmed.pop(fp_key, None)
                return False
            return True
