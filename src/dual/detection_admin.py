"""Extended detection services and their admin API.

Owns the EDM index, the document fingerprint index, the AI -> DLP sync
learner and the sensitivity labeler, wires them into Engine A, and gives
the dashboard plain methods to manage them. Available as
`DualRuntime.detection`.

Admin methods (all raise ValueError / KeyError with a readable message):

    edm_load(source, name, columns=None, category="PII", severity="HIGH", min_fields=None) -> dict
    edm_remove(name) -> bool
    edm_datasets() -> list[dict]
    fingerprint_register(name, data, filename="", category="INTELLECTUAL_PROPERTY", severity="HIGH") -> dict
    fingerprint_remove(name) -> bool
    fingerprint_documents() -> list[dict]
    fingerprint_check_file(data, filename="") -> list[dict]
    sync_status() -> dict
    sync_items(status=None) -> list[dict]
    sync_approve(item_id, by="admin", note="") -> dict
    sync_reject(item_id, by="admin", note="") -> dict
    sync_remove(item_id, by="admin") -> bool
    sync_audit(n=200) -> list[dict]
    label_rules() -> list[dict];  set_label_rules(rules | None) -> list[dict]
    label_policy() -> dict;       set_label_policy(policy | None) -> dict
    labels_status() -> dict
    label_file(name, data, findings=None) -> (label, "manual"|"auto", new_bytes | None)
    label_decision(label, app_category) -> action | None
    code_names() -> list[str];    set_code_names(names) -> list[str]
    status() -> dict
"""

from __future__ import annotations

from src.dual import labels as labels_module
from src.dual.edm import EdmIndex
from src.dual.fingerprint import FingerprintIndex
from src.dual.labels import Labeler
from src.dual.learning import SyncLearner


class DetectionServices:
    def __init__(self, dual_config, settings, learning, detector):
        self.cfg = dual_config
        self.settings = settings
        det_cfg = dual_config.detection
        sync_cfg = dual_config.sync
        self.edm = EdmIndex(settings.file("edm.enc"), det_cfg.edm_min_fields, det_cfg.edm_window)
        self.fingerprints = FingerprintIndex(
            settings.file("fingerprints.enc"), det_cfg.fingerprint_k, det_cfg.fingerprint_window,
            det_cfg.fingerprint_threshold, det_cfg.fingerprint_min_matches,
        )
        self.sync = SyncLearner(
            learning, settings.file("sync.enc"), auto_learn=sync_cfg.auto_learn,
            min_occurrences=sync_cfg.min_occurrences, min_confidence=sync_cfg.min_confidence,
            requires_analyst_confirmation=sync_cfg.requires_analyst_confirmation,
            negative_examples=sync_cfg.negative_examples,
        )
        self.detector = detector
        detector.edm = self.edm
        detector.fingerprints = self.fingerprints
        detector.learned = self.sync
        detector.ip_markers = det_cfg.ip_markers
        detector.source_code = det_cfg.source_code
        detector.source_code_min_lines = det_cfg.source_code_min_lines
        detector.source_code_min_score = det_cfg.source_code_min_score
        detector.set_code_names(self.code_names())
        detector.set_org_context(det_cfg.internal_domains, det_cfg.internal_namespaces,
                                 det_cfg.internal_repositories)
        self.labeler = self._build_labeler()
        labels_module.configure(self.labeler)

    def _build_labeler(self) -> Labeler:
        lc = self.cfg.labels
        try:
            return Labeler(lc.names, self.settings.get("label_rules") or lc.rules,
                           self.settings.get("label_policy") or lc.policy, lc.default_label, lc.label_ids,
                           lc.site_id, lc.auto_label)
        except ValueError:
            # A stored rule set that no longer fits the configured label names.
            return Labeler(lc.names, lc.rules, lc.policy, lc.default_label, lc.label_ids, lc.site_id, lc.auto_label)

    # ----------------------------------------------------------------- EDM

    def edm_load(self, source, name: str, columns: dict | None = None, category: str = "PII",
                 severity: str = "HIGH", min_fields: int | None = None) -> dict:
        return self.edm.load_csv(source, name, columns, category=category, severity=severity, min_fields=min_fields)

    def edm_remove(self, name: str) -> bool:
        return self.edm.remove(name)

    def edm_datasets(self) -> list[dict]:
        return self.edm.datasets()

    # --------------------------------------------------------- fingerprints

    def fingerprint_register(self, name: str, data: bytes | str, filename: str = "",
                             category: str = "INTELLECTUAL_PROPERTY", severity: str = "HIGH") -> dict:
        return self.fingerprints.register(name, data, filename, category, severity)

    def fingerprint_remove(self, name: str) -> bool:
        return self.fingerprints.remove(name)

    def fingerprint_documents(self) -> list[dict]:
        return self.fingerprints.documents()

    def fingerprint_check_file(self, data: bytes, filename: str = "") -> list[dict]:
        return self.fingerprints.scan_file(data, filename)

    # ----------------------------------------------------------------- sync

    def sync_status(self) -> dict:
        return self.sync.status()

    def sync_items(self, status: str | None = None) -> list[dict]:
        return self.sync.list_items(status)

    def sync_approve(self, item_id: str, by: str = "admin", note: str = "") -> dict:
        return self.sync.approve(item_id, by, note)

    def sync_reject(self, item_id: str, by: str = "admin", note: str = "") -> dict:
        return self.sync.reject(item_id, by, note)

    def sync_remove(self, item_id: str, by: str = "admin") -> bool:
        return self.sync.remove(item_id, by)

    def sync_audit(self, n: int = 200) -> list[dict]:
        return self.sync.audit_trail(n)

    # --------------------------------------------------------------- labels

    def label_rules(self) -> list[dict]:
        return [dict(r) for r in self.labeler.rules]

    def set_label_rules(self, rules: list[dict] | None) -> list[dict]:
        """Validate and save; None goes back to config.yaml / built-in rules."""
        if rules is not None:
            rules = self.labeler.validate_rules(rules)
        self.settings.update("label_rules", rules)
        self.labeler.rules = rules if rules is not None else \
            self.labeler.validate_rules(self.cfg.labels.rules or labels_module.DEFAULT_RULES)
        return self.label_rules()

    def label_policy(self) -> dict:
        return {k: dict(v) for k, v in self.labeler.policy.items()}

    def set_label_policy(self, policy: dict | None) -> dict:
        if policy is not None:
            policy = self.labeler.validate_policy(policy)
        self.settings.update("label_policy", policy)
        self.labeler.policy = policy if policy is not None else \
            self.labeler.validate_policy(self.cfg.labels.policy or labels_module.DEFAULT_POLICY)
        return self.label_policy()

    def labels_status(self) -> dict:
        return self.labeler.status()

    def label_file(self, name: str, data: bytes, findings=None):
        if not self.cfg.labels.enabled:
            return labels_module.LabelResult(None, "disabled", None)
        return self.labeler.label_file(name, data, findings)

    def label_decision(self, label: str | None, app_category: str | None) -> str | None:
        if not self.cfg.labels.enabled:
            return None
        return self.labeler.label_decision(label, app_category)

    def label_reason(self, label: str, app_category: str | None, action: str) -> str:
        return self.labeler.reason(label, app_category, action)

    # ----------------------------------------------------------- code names

    def code_names(self) -> list[str]:
        stored = self.settings.get("code_names")
        return list(stored) if stored is not None else list(self.cfg.detection.code_names)

    def set_code_names(self, names: list[str] | None) -> list[str]:
        clean = None if names is None else sorted({str(n).strip()[:80] for n in names if str(n).strip()})
        self.settings.update("code_names", clean)
        self.detector.set_code_names(self.code_names())
        return self.code_names()

    # --------------------------------------------------------------- status

    def status(self) -> dict:
        return {
            "edm": {"datasets": len(self.edm.datasets()),
                    "records": sum(d["records"] for d in self.edm.datasets())},
            "fingerprints": {"documents": len(self.fingerprints.documents())},
            "sync": self.sync_status(),
            "labels": self.labels_status(),
            "code_names": len(self.code_names()),
        }
