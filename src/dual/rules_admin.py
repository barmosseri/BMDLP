"""Rules and settings of the running proxy (part of `DualRuntime`).

Rule changes from the dashboard live in the encrypted settings file and win
over config.yaml. They are applied immediately (no restart). Settings
(mode, monitor-only, AI and behaviour options) are read from the settings
file on every request, so an edit takes effect at once.
"""

from __future__ import annotations

import logging
import re
from dataclasses import replace

import regex

from src.dual.dlp_detector import (
    BUILTIN_PATTERNS,
    IP_DETECTORS,
    PRESIDIO_MAP,
    check_rule_performance,
    compile_custom_rules,
)
from src.dual.gemma import GemmaSettings
from src.dual.models import ACTIONS, Category, Severity
from src.dual.policy import Policy

logger = logging.getLogger("dual_dlp")

MODES = ("rules", "dual_strict")


class RulesAdmin:
    """Mixin: needs `cfg`, `settings`, `policy` and `detector`."""

    def load_rules(self) -> None:
        """Apply the stored rules (or config.yaml's when there are none)."""
        try:
            self._apply_rules(
                self.custom_rules(), self.category_actions(), self.disabled_builtins(), self.pattern_actions()
            )
        except ValueError as e:
            # A bad rule saved from the dashboard must not stop the proxy.
            logger.error("stored rules are invalid, using config.yaml rules: %s", e)
            self._apply_rules(self._config_rules(), dict(self.policy.category_actions), set(), {})

    def _config_rules(self) -> list[dict]:
        return [
            r.model_dump(exclude_defaults=True) if hasattr(r, "model_dump") else dict(r)
            for r in self.cfg.custom_rules
        ]

    def custom_rules(self) -> list[dict]:
        stored = self.settings.get("custom_rules")
        return [dict(r) for r in stored] if stored is not None else self._config_rules()

    def category_actions(self) -> dict[str, str]:
        actions = dict(Policy.from_config(self.cfg.policy).category_actions)
        actions.update(self.settings.get("category_actions") or {})
        return actions

    def pattern_actions(self) -> dict[str, str]:
        stored = self.settings.get("pattern_actions")
        return dict(stored) if stored is not None else dict(Policy.from_config(self.cfg.policy).pattern_actions)

    def disabled_builtins(self) -> set[str]:
        return set(self.settings.get("disabled_builtins") or [])

    @staticmethod
    def builtin_names() -> list[str]:
        return list(dict.fromkeys([p.name for p in BUILTIN_PATTERNS] + list(PRESIDIO_MAP)))

    @staticmethod
    def extended_detector_names() -> list[str]:
        """Detectors of scan_extended that can also be switched off: whole
        engines (edm, fingerprint, learned, ip) and single IP detectors."""
        return ["edm", "fingerprint", "learned", "ip", *IP_DETECTORS]

    @staticmethod
    def validate_rules(rules: list[dict]) -> list[dict]:
        """Normalise and check rules; raises ValueError with a readable message."""
        from src.config import CustomRule

        clean = []
        for r in rules:
            try:
                rule = CustomRule(**r)
            except Exception as e:  # pydantic ValidationError
                raise ValueError(f"rule {r.get('name')!r}: {e}") from e
            rule.name = re.sub(r"[^A-Z0-9_]+", "_", rule.name.strip().upper()).strip("_")
            if not rule.name or not rule.pattern:
                raise ValueError("a rule needs a name and a pattern")
            try:
                rule.category = Category.parse(rule.category).value
                rule.severity = Severity.parse(rule.severity).name
            except KeyError as exc:
                raise ValueError(f"rule {rule.name}: unknown severity {rule.severity!r}") from exc
            try:
                (compiled,) = compile_custom_rules([rule.model_dump()])
            except (re.error, regex.error) as e:
                raise ValueError(f"rule {rule.name}: invalid regex: {e}") from e
            check_rule_performance(compiled)
            if rule.group and rule.group > compiled.regex.groups:
                raise ValueError(f"rule {rule.name}: group {rule.group} does not exist in the pattern")
            clean.append(rule.model_dump(exclude_defaults=True))
        return clean

    def _apply_rules(
        self, rules: list[dict], actions: dict[str, str], disabled: set[str], pattern_actions: dict[str, str]
    ) -> None:
        clean = self.validate_rules(rules)
        for cat, act in list(actions.items()) + list(pattern_actions.items()):
            if act not in ACTIONS:
                raise ValueError(f"{cat}: unknown action {act!r}")
        builtins = [p for p in BUILTIN_PATTERNS if p.name not in disabled]
        # Plain attribute swaps: requests in flight keep the old objects.
        self.detector.patterns = builtins + compile_custom_rules(clean)
        self.detector.disabled = set(disabled)
        self.policy = replace(self.policy, category_actions=dict(actions), pattern_actions=dict(pattern_actions))
        self.active_rules = clean

    def save_rules(
        self,
        rules: list[dict] | None = None,
        actions: dict[str, str] | None = None,
        disabled: set[str] | None = None,
        pattern_actions: dict[str, str] | None = None,
    ) -> None:
        """Validate, apply immediately and persist. Raises ValueError and
        changes nothing if anything is invalid. None keeps the current value."""
        rules = self.active_rules if rules is None else rules
        actions = {k.upper(): v.lower() for k, v in (actions or self.policy.category_actions).items()}
        disabled = self.disabled_builtins() if disabled is None else set(disabled)
        pattern_actions = {
            k.strip().upper(): v.lower()
            for k, v in (self.policy.pattern_actions if pattern_actions is None else pattern_actions).items()
            if v
        }
        unknown = disabled - set(self.builtin_names()) - set(self.extended_detector_names())
        if unknown:
            raise ValueError(f"unknown built-in detector(s): {', '.join(sorted(unknown))}")
        self._apply_rules(rules, actions, disabled, pattern_actions)
        self.settings.update("custom_rules", self.active_rules)
        self.settings.update("category_actions", actions)
        self.settings.update("disabled_builtins", sorted(disabled))
        self.settings.update("pattern_actions", pattern_actions)

    def reset_rules(self) -> None:
        """Drop dashboard edits and go back to config.yaml."""
        for key in ("custom_rules", "category_actions", "disabled_builtins", "pattern_actions"):
            self.settings.update(key, None)
        self._apply_rules(self._config_rules(), self.category_actions(), set(), self.pattern_actions())

    @property
    def mode(self) -> str:
        mode = self.settings.get("mode") or self.cfg.mode
        if mode == "dlp_only":  # removed mode; its successor
            return "rules"
        return mode if mode in MODES else "dual_strict"

    @property
    def monitor_only(self) -> bool:
        """Detect, log and alert only: nothing is masked or blocked."""
        stored = self.settings.get("monitor_only")
        return bool(self.cfg.monitor_only if stored is None else stored)

    def gemma_settings(self) -> GemmaSettings:
        base = self.cfg.gemma.model_dump()
        override = self.settings.get("gemma") or {}
        base.update({k: v for k, v in override.items() if k in base})
        return GemmaSettings(**base)

    def intel(self) -> dict:
        """AI / behaviour / learning settings: config.yaml + dashboard edits."""
        base = self.cfg.intelligence.model_dump()
        override = self.settings.get("intelligence") or {}
        base.update({k: v for k, v in override.items() if k in base})
        return base
