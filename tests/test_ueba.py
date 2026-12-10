"""Individual user behaviour analytics (UEBA) and the per-user risk score."""

import asyncio
import itertools
import time

import pytest

from src.config import DualConfig, UebaConfig
from src.dlp_engine import DLPEngine
from src.dual import ueba as U
from src.dual.normalize import normalize
from src.dual.runtime import DualRuntime
from src.dual.store import SettingsStore
from src.dual.ueba import UebaEngine, level_of, parse_review

MB = 1024 * 1024
MONDAY = time.mktime((2024, 1, 1, 0, 0, 0, 0, 0, -1))  # Monday 1 January 2024, local midnight
CARD = [{"types": ["CREDIT_CARD"], "category": "FINANCIAL", "severity": "CRITICAL"}]
SECRET = [{"types": ["AWS_ACCESS_KEY"], "category": "SECRET", "severity": "HIGH"}]
PII = [{"types": ["EMAIL_ADDRESS"], "category": "PII", "severity": "MEDIUM"}]
_ids = itertools.count()


class Clock:
    def __init__(self, t=MONDAY):
        self.t = t

    def __call__(self):
        return self.t

    def at(self, day, hour, minute=0):
        self.t = MONDAY + day * U.DAY + hour * U.HOUR + minute * 60
        return self.t


class FakeFile:
    def __init__(self):
        self.data = {}

    def load(self):
        return self.data

    def save(self, data):
        self.data = data


def cfg(**kw):
    base = {"min_baseline_days": 5, "min_baseline_events": 50}
    base.update(kw)
    return UebaConfig(**base)


def ev(key="u:alice", dest="docs.corp.example", **kw):
    e = {"id": f"ev{next(_ids)}", "user_key": key, "direction": "request", "destination": dest,
         "channel": "web", "activity": "view", "app": "Docs", "app_category": "collaboration",
         "bytes_out": 2000, "bytes_in": 20000, "action": "allow", "reasons": [], "findings": [],
         "identity_verified": key.startswith("u:"), "user": key[2:].title(), "client": "10.0.0.5",
         "identity": {"username": key[2:], "department": "Finance", "title": "Analyst",
                      "auth_method": "kerberos", "hostname": "pc-" + key[2:]}}
    e.update(kw)
    return e


def history(eng, clock, key="u:alice", weekdays=14, per_day=10, **kw):
    """Weekdays only, 09:00 to 16:30, the same habits every day."""
    day = 0
    done = 0
    while done < weekdays:
        if day % 7 < 5:
            for i in range(per_day):
                clock.at(day, 9, i * 45)
                eng.observe(ev(key, **kw))
            done += 1
        day += 1
    return day  # first day after the history


def types(a):
    return {x["type"] for x in a["anomalies"] if x["points"] > 0}


def make_engine(**kw):
    clock = Clock()
    return UebaEngine(cfg(**kw), FakeFile(), clock=clock, audit=lambda *a, **k: None), clock


# ------------------------------------------------------------ baselines and isolation

def test_each_user_is_compared_with_their_own_baseline():
    eng, clock = make_engine()
    history(eng, clock, "u:alice")
    nxt = history(eng, clock, "u:bob", dest="share.bigfiles.example", app="BigFiles",
                  app_category="file_sharing", activity="upload", bytes_out=60 * MB)
    clock.at(nxt + 7, 11)  # a later Monday
    heavy = dict(dest="share.bigfiles.example", app="BigFiles", app_category="file_sharing", activity="upload",
                 bytes_out=60 * MB)
    alice = eng.assess(ev("u:alice", **heavy))
    bob = eng.assess(ev("u:bob", **heavy))
    assert not alice["learning"] and not bob["learning"]
    assert {"abnormal_transfer", "first_time_destination", "first_time_category"} <= types(alice)
    assert alice["score"] >= 70
    assert bob["score"] == 0 and not types(bob)
    # Profiles hold only their own data.
    assert "bigfiles.example" not in eng.profile("u:alice")["baseline"]["metrics"] and \
        "bigfiles.example" not in {x["name"] for x in eng.profile("u:alice")["baseline"]["top_destinations"]}
    assert {x["name"] for x in eng.profile("u:bob")["baseline"]["top_destinations"]} == {"bigfiles.example"}


def test_learning_period_gives_no_points():
    eng, clock = make_engine()
    history(eng, clock, weekdays=2)
    clock.at(3, 3)
    a = eng.assess(ev(dest="share.bigfiles.example", activity="upload", bytes_out=60 * MB, findings=CARD))
    assert a["learning"] and a["score"] == 0
    assert all(x["points"] == 0 for x in a["anomalies"])
    assert eng.users()[0]["learning"]
    assert "still being learned" in eng.risk("u:alice")["explanation"]


def test_off_hours_and_first_time_destination():
    eng, clock = make_engine()
    nxt = history(eng, clock)
    clock.at(nxt + 6, 3)  # Sunday 03:00
    a = eng.assess(ev())
    assert "off_hours" in types(a)
    clock.at(nxt + 7, 11)  # Monday, usual hours
    assert eng.assess(ev())["score"] == 0
    b = eng.assess(ev(dest="paste.evil.example", activity="upload"))
    assert "first_time_destination" in types(b)


def test_abnormal_transfer_needs_robust_z_and_floor():
    eng, clock = make_engine()
    nxt = history(eng, clock)
    clock.at(nxt + 7, 11)
    small = eng.assess(ev(bytes_out=400 * 1024))  # far above the usual 20 KB but below the 5 MB floor
    assert "abnormal_transfer" not in types(small)
    big = eng.assess(ev(bytes_out=80 * MB))
    assert "abnormal_transfer" in types(big)


def test_new_sensitive_class_and_genai_sensitive_prompt():
    eng, clock = make_engine()
    nxt = history(eng, clock, findings=PII)
    clock.at(nxt + 7, 11)
    assert "new_sensitive_class" not in types(eng.assess(ev(findings=PII)))
    a = eng.assess(ev(findings=SECRET))
    assert "new_sensitive_class" in types(a)
    g = eng.assess(ev(dest="chatgpt.com", app="ChatGPT", app_category="genai", activity="prompt", findings=CARD))
    assert {"genai_sensitive_prompt", "genai_first_use", "correlated_detection"} <= types(g)


# ------------------------------------------------------------ risk score

def test_risk_score_bounded_monotone_decays_and_is_explained():
    eng, clock = make_engine()
    nxt = history(eng, clock)
    clock.at(nxt, 10)
    scores, ids = [], []
    for i in range(60):
        e = ev(dest="upload.ext.example", findings=CARD, action="block")
        ids.append(e["id"])
        eng.observe(e)
        scores.append(eng.risk("u:alice")["score"])
    assert all(0 <= s <= 100 for s in scores)
    assert scores == sorted(scores) and scores[-1] > scores[0]
    r = eng.risk("u:alice")
    assert r["level"] == level_of(r["score"]) and r["explanation"]
    assert r["factors"] and set(r["factors"][0]["events"]) <= set(ids)
    assert r["components"]["dlp_violations"] > 0
    clock.t += 4 * U.DAY
    assert eng.risk("u:alice")["score"] < r["score"]
    clock.t += 8 * U.DAY  # outside the risk window
    assert eng.risk("u:alice")["score"] == 0


def test_level_thresholds():
    assert [level_of(s) for s in (0, 29, 30, 49, 50, 74, 75, 100)] == \
        ["low", "low", "medium", "medium", "high", "high", "critical", "critical"]
    assert [U.response_of(level_of(s)) for s in (10, 40, 60, 90)] == \
        ["Allow & monitor", "Enhanced monitoring", "Alert & review", "Security investigation"]
    assert U.saturate(0) == 0 and U.saturate(10 ** 6) == 100 and U.saturate(10) < U.saturate(20)


# ------------------------------------------------------------ sequence, isolation forest, peers

def test_exfiltration_sequence_needs_preparatory_steps():
    eng, clock = make_engine()
    nxt = history(eng, clock)
    out = dict(dest="upload.ext.example", app="ExtShare", app_category="file_sharing", activity="upload",
               bytes_out=2 * MB)
    clock.at(nxt + 7, 10)
    assert "exfiltration_sequence" not in types(eng.assess(ev(**out)))  # an upload alone is not a chain
    eng.observe(ev(findings=CARD, label="highly confidential"))
    clock.at(nxt + 7, 11)
    eng.observe(ev(activity="download", files=[{"name": "q3-export.zip", "declared_type": "application/zip"}]))
    clock.at(nxt + 7, 12)
    a = eng.assess(ev(**out))
    hit = [x for x in a["anomalies"] if x["type"] == "exfiltration_sequence"]
    assert hit and hit[0]["points"] > 0 and "archive" in hit[0]["detail"]
    clock.at(nxt + 9, 12)  # outside the 24 h window
    assert "exfiltration_sequence" not in types(eng.assess(ev(**out)))


def test_isolation_forest_flags_unusual_day_not_usual_one():
    import random

    eng, clock = make_engine(anomaly_threshold=20.0)  # keep the single-metric spike detectors quiet
    rnd = random.Random(7)
    day = done = 0
    while done < 15:
        if day % 7 < 5:
            for i in range(rnd.randint(8, 14)):
                clock.at(day, 9, i * 30)
                eng.observe(ev(bytes_out=rnd.randint(1000, 4000), bytes_in=rnd.randint(10000, 40000)))
            done += 1
        day += 1
    clock.at(day + 7, 10)
    for i in range(10):
        eng.observe(ev())
    assert "multivariate_outlier" not in types(eng.assess(ev()))
    for i in range(30):
        eng.observe(ev(dest=f"site{i}.ext.example", activity="upload", bytes_out=3 * MB, findings=PII))
    a = eng.assess(ev(dest="site99.ext.example", activity="upload", bytes_out=3 * MB))
    hit = [x for x in a["anomalies"] if x["type"] == "multivariate_outlier"]
    assert hit and hit[0]["value"] >= 0.6


def test_isolation_forest_scores():
    rows = [[float(i % 3), float(i % 5)] for i in range(40)]
    model = U.iforest(rows, seed=1)
    assert U.iforest_score(model, [50.0, 50.0]) > U.iforest_score(model, [1.0, 2.0])


def test_peer_outlier_needs_enough_peers():
    def run(peers):
        eng, clock = make_engine(anomaly_threshold=20.0)
        for k in ["u:alice"] + [f"u:peer{i}" for i in range(peers)]:
            history(eng, clock, k, weekdays=6, dest="upload.ext.example", activity="upload")
        clock.at(20, 10)
        for i in range(60):
            eng.observe(ev("u:alice", dest="upload.ext.example", activity="upload"))
        return eng.assess(ev("u:alice", dest="upload.ext.example", activity="upload"))

    hit = [x for x in run(5)["anomalies"] if x["type"] == "peer_outlier"]
    assert hit and "Finance" in hit[0]["detail"]
    assert "peer_outlier" not in types(run(2))


# ------------------------------------------------------------ drift

def test_drift_fires_on_changed_pattern_not_on_stable_one():
    stable, sclock = make_engine()
    nxt = history(stable, sclock, weekdays=25)
    sclock.at(nxt + 2, 10)
    stable.observe(ev())
    assert stable.drift("u:alice")["drifted"] is False

    eng, clock = make_engine()
    nxt = history(eng, clock, weekdays=15)
    day, done = nxt, 0
    while done < 6:
        if day % 7 < 5:
            for i in range(10):
                clock.at(day, 9, i * 45)
                eng.observe(ev(dest="chatgpt.com", app="ChatGPT", app_category="genai", activity="prompt"))
            done += 1
        day += 1
    clock.at(day + 1, 10)
    eng.observe(ev())
    d = eng.drift("u:alice")
    assert d["drifted"] and d["distance"] >= 0.35 and d["changed"]
    assert any(a["type"] == "behavior_change" for a in eng.anomalies(key="u:alice"))


# ------------------------------------------------------------ analyst feedback and safeguards

def test_suppression_zeroes_points_until_expiry():
    eng, clock = make_engine()
    nxt = history(eng, clock)
    clock.at(nxt + 6, 3)
    eng.observe(ev())
    assert eng.risk("u:alice")["components"]["unusual_activity"] > 0
    eng.suppress("u:alice", "off_hours", 1, actor="analyst", reason="on call this week")
    assert eng.risk("u:alice")["components"]["unusual_activity"] == 0
    assert "off_hours" not in types(eng.assess(ev()))
    clock.t += 2 * U.DAY + 3 * U.HOUR  # Tuesday 06:00: still unusual, suppression expired
    assert "off_hours" in types(eng.assess(ev()))
    with pytest.raises(ValueError):
        eng.suppress("u:alice", "nonsense", 1, actor="analyst")


def test_reset_baseline_and_accept_as_normal():
    audit = []
    eng, clock = make_engine()
    eng._audit_cb = lambda action, **kw: audit.append(action)
    nxt = history(eng, clock)
    clock.at(nxt + 7, 11)
    eng.observe(ev(dest="new.partner.example", activity="upload"))
    assert eng.accept_as_normal("u:alice", "first_time_destination", actor="analyst") == 1
    assert "first_time_destination" not in types(eng.assess(ev(dest="new.partner.example", activity="upload")))
    assert eng.reset_baseline("u:alice", actor="analyst")
    assert eng.assess(ev())["learning"]
    assert {"ueba_accept_as_normal", "ueba_reset_baseline"} <= set(audit)


def test_blocked_events_are_not_learned():
    eng, clock = make_engine()
    nxt = history(eng, clock)
    clock.at(nxt + 7, 11)
    for _ in range(30):
        eng.observe(ev(dest="exfil.evil.example", action="block"))
    assert "first_time_destination" in types(eng.assess(ev(dest="exfil.evil.example")))
    eng.observe(ev(dest="wiki.partner.example"))
    clock.t += 2 * U.HOUR
    assert "first_time_destination" not in types(eng.assess(ev(dest="wiki.partner.example")))


def test_retention_and_max_profiles():
    eng, clock = make_engine(retention_days=7, max_profiles=10)
    for i in range(12):
        clock.t = MONDAY + i * 60
        eng.observe(ev(f"u:user{i}"))
    assert len(eng.users(limit=100)) == 10
    assert eng.profile("u:user0") is None and eng.profile("u:user11") is not None
    clock.t += 3 * U.DAY
    eng.observe(ev("u:fresh"))
    clock.t += 5 * U.DAY
    eng.prune()
    assert [u["key"] for u in eng.users()] == ["u:fresh"]
    assert eng.delete_profile("u:fresh", actor="dpo") and eng.users() == []


def test_unverified_profiles_follow_config():
    eng, _ = make_engine(profile_unverified=False)
    assert eng.observe(ev("ip:10.0.0.9")) is None
    assert eng.observe(ev("u:alice")) is not None
    assert eng.observe({**ev(), "user_key": ""}) is None


def test_persistence_round_trip():
    eng, clock = make_engine()
    history(eng, clock, weekdays=6)
    eng.observe(ev(findings=CARD, action="block"))
    eng.save(force=True)
    again = UebaEngine(eng.cfg, eng.file, clock=clock)
    assert again.risk("u:alice")["score"] == eng.risk("u:alice")["score"] > 0
    assert again.pseudonym("u:alice") == eng.pseudonym("u:alice")
    assert again.profile(eng.pseudonym("u:alice"))["key"] == "u:alice"
    assert again.users()[0]["department"] == "Finance"


def test_access_control_and_ai_summary():
    eng, clock = make_engine(pseudonymize_lists=True)
    history(eng, clock, weekdays=6)
    with pytest.raises(ValueError):
        eng.open_profile("u:alice", actor="analyst")
    assert eng.open_profile("u:alice", actor="analyst", justification="case 42")["key"] == "u:alice"
    row = eng.users()[0]
    assert row["key"].startswith("user-") and not row["email"]
    text = eng.summary_for_ai("u:alice")
    assert "Finance" in text and "alice" not in text.lower()


# ------------------------------------------------------------ AI review

def test_ai_review_good_and_bad_replies():
    eng, clock = make_engine()
    history(eng, clock, weekdays=6)
    sent = []

    async def good(system, user):
        sent.append(user)
        return 'Sure: {"summary": "Normal week.", "concerns": ["none"], "recommended_action": "monitor", ' \
               '"confidence": 0.7}'

    async def garbage(system, user):
        return "I cannot help with that"

    r = asyncio.run(eng.ai_review("u:alice", good))
    assert r["recommended_action"] == "monitor" and r["summary"] == "Normal week." and 0 <= r["confidence"] <= 1
    assert "alice" not in sent[0].lower() and "10.0.0.5" not in sent[0]
    assert eng.profile("u:alice")["ai_review"]["summary"] == "Normal week."
    assert "error" in asyncio.run(eng.ai_review("u:alice", garbage))
    assert "error" in asyncio.run(eng.ai_review("u:nobody", good))
    with pytest.raises(Exception):
        parse_review("not json")


# ------------------------------------------------------------ runtime integration

@pytest.fixture(scope="module")
def engine():
    e = DLPEngine()
    yield e
    e.shutdown()


def make_runtime(engine, tmp_path):
    engine.task_queue = asyncio.Queue(maxsize=engine.config.ml_queue_maxsize)
    engine.start_workers()
    config = DualConfig(mode="rules", data_dir=str(tmp_path), use_presidio=False, ueba=cfg())
    config.gemma.enabled = False
    rt = DualRuntime(config, engine, SettingsStore(tmp_path))
    clock = Clock()
    rt.ueba.clock = clock
    return rt, clock


async def inspect(rt, who, **extra):
    identity = {"username": who, "verified": True, "auth_method": "kerberos", "department": "Finance"}
    norm = normalize("/upload", [], [], b"quarterly notes", "text/plain")
    return await rt.inspect(norm, "r1", "share.bigfiles.example", client="10.0.0.5", identity=identity,
                            extra={"channel": "web", **extra})


def test_runtime_escalates_learned_profile_but_not_learning_one(engine, tmp_path):
    asyncio.run(_runtime_flow(engine, tmp_path))


async def _runtime_flow(engine, tmp_path):
    rt, clock = make_runtime(engine, tmp_path)
    history(rt.ueba, clock, "u:alice")
    clock.at(30, 11)
    heavy = {"activity": "upload", "app": "BigFiles", "app_category": "file_sharing", "bytes_out": 60 * MB}
    res = await inspect(rt, "carol", **heavy)  # a brand new user: learning
    assert res.event["user_key"] == "u:carol"
    assert res.event["ueba"]["learning"] and res.event["ueba"]["score"] == 0
    assert res.decision.action.value == "allow"
    assert not any(r.startswith("UEBA_") for r in res.decision.reason_codes)

    res = await inspect(rt, "alice", **heavy)
    u = res.event["ueba"]
    assert not u["learning"] and u["score"] >= 70
    assert res.decision.action.value == "alert"
    assert any(r.startswith("UEBA_ANOMALY:score=") for r in res.decision.reason_codes)
    assert u["user_risk"] > 0 and u["user_level"] in ("low", "medium", "high", "critical")
    assert rt.ueba.users(filters={"q": "alice"})[0]["anomalies_7d"] > 0
    assert "baseline" in rt.ai_context("x.example", "10.0.0.5", rt.intel(), key="u:alice")

    audits = []
    rt.siem.audit = lambda action, **kw: audits.append((action, kw))
    reasons = []
    for _ in range(40):
        e = ev(dest="exfil.evil.example", findings=CARD, action="block")
        rt._ueba_observe(e, None)
        reasons += (e.get("ueba") or {}).get("reasons", [])
    assert any(r.startswith("UEBA_RISK_LEVEL:") for r in reasons)
    assert any(a == "ueba_risk" and kw["outcome"] in ("high", "critical") for a, kw in audits)
