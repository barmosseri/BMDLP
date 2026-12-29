"""Recording decisions (part of `DualRuntime`): every decision becomes an
event in the log, the dashboard counters and history, a review case when
needed, the user's behaviour profile and the SIEM. Plus the identity
helpers that decide whose event it is.

`finalize()` is called once the final action of a request is known (after
enforcement): it raises the alert and publishes the end-user notice.
"""

from __future__ import annotations

import ipaddress
import logging

from src.dual.correlation import agreement_stats
from src.dual.models import Action, Decision

logger = logging.getLogger("dual_dlp")


def canonical_client(client: str) -> str:
    """One identity per machine: IPv4-mapped IPv6 and loopback collapse."""
    c = (client or "").strip()
    if c.lower().startswith("::ffff:"):
        c = c[7:]
    try:
        if ipaddress.ip_address(c).is_loopback:
            return "127.0.0.1"
    except ValueError:
        pass
    return c


def identity_display(identity: dict | None) -> str:
    """The name shown for a verified identity: DOMAIN\\user, else username or email."""
    i = identity or {}
    return i.get("whoami") or i.get("username") or i.get("email") or ""


def user_key(identity: dict | None, client: str) -> str:
    """Key of the per-user behaviour profile: the verified principal, else
    the source IP (an unverified, per-machine profile)."""
    i = identity or {}
    if i.get("verified"):
        principal = i.get("user_id") or i.get("whoami") or i.get("username") or i.get("email")
        if principal:
            return "u:" + str(principal).strip().lower()
    return "ip:" + canonical_client(client) if client else ""


def minimize_identity(identity: dict, identity_cfg) -> dict:
    """Only the configured identity fields go into events (data minimisation)."""
    fields = getattr(identity_cfg, "event_fields", None) or []
    max_groups = getattr(identity_cfg, "max_groups", 25)
    out = {}
    for k in fields:
        v = identity.get(k)
        if v in (None, "", []):
            continue
        out[k] = list(v)[:max_groups] if k == "groups" else v
    return out


class Recorder:
    """Mixin: needs `cfg`, `events`, `stats`, `rollup`, `cases`, `identities`,
    `ueba`, `siem`, `alerts`, `notices`, `mode`, `monitor_only` and `pac_base`."""

    def count(self, name: str, n: int = 1) -> None:
        """Bump a dashboard counter that is not tied to an event (e.g. TLS bypass)."""
        self.stats.add(name, n)

    def record(self, *, direction, request_id, destination, decision: Decision, engines, latency_ms, segments=0,
               body_kind="", mode=None, client="", extra: dict | None = None, identity: dict | None = None,
               ueba: dict | None = None) -> dict:
        ident = self.identities.lookup(client)
        verified = bool(identity and identity.get("verified"))
        event = {
            "direction": direction,
            "mode": mode or self.mode,
            "enforced": not self.monitor_only,
            "client": client,
            "host": (identity or {}).get("hostname") or ident["host"],
            "user": identity_display(identity) if verified else ident["user"],
            # "agent" names are self-reported by the client; only the IP is observed.
            # A verified identity comes from proxy authentication or a portal sign-in.
            "identity_source": (identity or {}).get("auth_method", "") if verified else ident.get("source", ""),
            "identity_verified": verified,
            "identity": minimize_identity(identity, self.cfg.identity) if identity else {},
            "user_key": user_key(identity, client),
            "request_id": request_id,
            "destination": destination,
            "action": decision.action.value,
            "reasons": decision.reason_codes,
            "findings": [c.summary() for c in decision.findings],
            "agreement": agreement_stats(decision.findings) if direction == "request" else {},
            "engines": {k: v.status.value for k, v in engines.items()},
            "engine_errors": {k: v.error for k, v in engines.items() if v.error},
            "latency_ms": round(latency_ms, 1),
            "gemma_latency_ms": round(engines["gemma"].latency_ms, 1) if "gemma" in engines and engines["gemma"].latency_ms else None,
            "dlp_latency_ms": round(engines["dlp"].latency_ms, 1) if "dlp" in engines and engines["dlp"].latency_ms else None,
            "segments": segments,
            "body_kind": body_kind,
            # channel, activity, app, bytes, files, labels... set by the caller
            **(extra or {}),
        }
        event = self.events.add(event)
        self.stats.record(event)
        try:
            self.rollup.add(event)
        except Exception:  # the dashboard history must never break enforcement
            logger.exception("analytics rollup update failed")
        if decision.action == Action.REVIEW:
            event["case_id"] = self.cases.open(event)["id"]
        if self.cfg.ueba.enabled and event.get("user_key"):
            self._ueba_observe(event, ueba)
        behavioral = getattr(self, "behavioral", None)
        if behavioral is not None and self.cfg.behavioral_ai.enabled:
            behavioral.observe(event)
            b = event.get("behavioral") or {}
            if b.get("would_level") == "block" or (b.get("casb") or {}).get("action") == "block":
                # High-priority SOC signal, also in monitor/coach phases (what would have been blocked).
                self.siem.audit("behavioral_high_risk", user=event.get("user") or event.get("user_key", ""),
                                src=event.get("client", ""), outcome=event.get("action"), score=b.get("score"),
                                level=b.get("would_level"), phase=b.get("phase"), event_id=event.get("id", ""),
                                destination=destination, factors=" | ".join(b.get("explanation") or [])[:500],
                                model=b.get("model_version"))
        logger.info("dlp_decision", extra={"event": event})
        self.siem.decision(event)
        return event

    def _ueba_observe(self, event: dict, ueba: dict | None) -> None:
        """Learn the recorded event into the user's profile; report a user
        whose risk rises to high or critical (SIEM audit record)."""
        try:
            result = self.ueba.observe(event, ueba)
        except Exception:  # behaviour analytics must never break enforcement
            logger.exception("UEBA update failed")
            return
        if result is None:
            return
        used = result["assessment"]
        if ueba is None and not any(a["points"] or a.get("informational") for a in used["anomalies"]):
            return
        info = event["ueba"] = {
            "score": used["score"], "anomalies": used["anomalies"], "learning": used["learning"],
            "user_risk": result["score"], "user_level": result["level"], "reasons": [],
        }
        if result["changed"] and result["level"] in ("high", "critical"):
            info["reasons"].append(f"UEBA_RISK_LEVEL:{result['level']}")
            self.siem.audit("ueba_risk", user=event.get("user") or event.get("user_key", ""),
                            src=event.get("client", ""), outcome=result["level"], score=result["score"],
                            previous=result["previous_level"], factors=result["factor"],
                            event_id=event.get("id", ""), profile=self.ueba.pseudonym(event.get("user_key", "")))

    def user_url(self, token: str) -> str:
        return f"{self.pac_base}/n/{token}" if self.pac_base and token else ""

    def publish_notice(self, result) -> None:
        if result.token:
            self.notices.publish(result.token, self.user_url(result.token))

    def finalize(self, result) -> None:
        """The final action of an inspection is known: alert and notify the user."""
        self.alerts.notify(result.event)
        self.publish_notice(result)
