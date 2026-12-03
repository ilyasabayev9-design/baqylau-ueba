"""Модульные и сквозные тесты аналитического ядра UEBA."""
import json
import random
import time
from datetime import datetime, timedelta

import pytest

from demo import behavior, org
from shared import settings
from ueba import alerts, db, features, risk, store
from ueba.normalizer import NormalizationError, flatten, normalize
from ueba.pipeline import Pipeline

NOW = datetime(2026, 11, 6, 18, 0, tzinfo=settings.TZ)   # пятница


def test_portal_event_is_normalized_to_ecs():
    user = org.USERS_BY_NAME["a.sadykova"]
    raw = behavior.make_event(user, NOW, "file_download", session="s1", ip="203.0.113.7", device="WS-1",
                              res=behavior.doc_res(org.DOCUMENTS[0]))
    doc = normalize(raw)
    assert doc["event"]["category"] == ["file"] and doc["event"]["action"] == "file_download"
    assert doc["user"]["name"] == "a.sadykova" and doc["user"]["roles"] == ["dean_office"]
    assert doc["source"]["geo"]["country_iso_code"] == "NL"
    row = flatten(doc)
    assert row["session"] == "s1" and row["bytes"] == org.DOCUMENTS[0]["size"] and row["country"] == "NL"


def test_windows_event_is_normalized():
    doc = normalize({"source": "windows_security", "EventID": 4625, "TimeCreated": "2026-11-06T03:10:00+05:00",
                     "TargetUserName": "A.Sadykova", "IpAddress": "10.10.3.30", "WorkstationName": "WS-111"})
    assert doc["event"]["action"] == "login_failed" and doc["event"]["outcome"] == "failure"
    assert doc["user"]["name"] == "a.sadykova" and doc["event"]["code"] == "4625"


@pytest.mark.parametrize("raw", [
    {"source": "portal", "ts": "not-a-date", "action": "login_success", "username": "x"},
    {"source": "portal", "ts": "2026-11-06T10:00:00", "action": "DROP TABLE", "username": "x"},
    {"source": "portal", "ts": "2026-11-06T10:00:00", "action": "login_success", "username": "x", "ip": "999.1.1.1"},
    {"source": "syslog", "msg": "?"},
])
def test_malformed_events_are_rejected(raw):
    with pytest.raises(NormalizationError):
        normalize(raw)


@pytest.mark.parametrize("score,level", [(0, "low"), (30, "low"), (31, "medium"), (60, "medium"),
                                         (61, "high"), (80, "high"), (81, "critical"), (100, "critical")])
def test_risk_levels_match_the_specification(score, level):
    assert risk.level(score) == level


def test_risk_aggregation_saturates_and_decays():
    assert risk.aggregate(0) == 0
    assert risk.aggregate(15) < risk.aggregate(60) < risk.aggregate(200) < 100
    assert risk.decay(settings.RISK_HALF_LIFE_HOURS * 3600) == pytest.approx(0.5)


def test_raw_counts():
    events = [
        {"ts": 0, "action": "login_success", "outcome": "success"},
        {"ts": 60, "action": "file_download", "outcome": "success", "bytes": 2_000_000, "res_id": "doc:1",
         "res_type": "file", "sensitivity": "confidential"},
        {"ts": 120, "action": "access_denied", "outcome": "failure", "res_id": "doc:9", "res_type": "file",
         "sensitivity": "confidential"},
        {"ts": 180, "action": "role_change", "outcome": "success"},
    ]
    raw = features.raw_counts(events, n_failed=2, known_resources=frozenset({"doc:1"}))
    assert raw["n_events"] == 4 and raw["n_downloads"] == 1 and raw["mb_out"] == 2.0
    assert raw["n_sensitive"] == 1 and raw["n_denied"] == 1 and raw["n_privileged"] == 1
    assert raw["n_new_res"] == 1 and raw["n_failed"] == 2 and raw["session_min"] == 3.0


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    """Конвейер, обученный на 16 сутках нормальной активности."""
    db.configure(tmp_path_factory.mktemp("ueba") / "ueba.db")
    db.init()
    pipeline = Pipeline()
    pipeline.process_batch(behavior.history(NOW, 16, random.Random(3)), detect=False)
    info = pipeline.train(now=NOW.timestamp(), days=16)
    assert info["users"] == len(org.USERS)
    return pipeline


def _risk(user: str) -> float:
    return risk.score("user", user, time.time())


def test_normal_session_does_not_raise_risk(trained):
    user = org.USERS_BY_NAME["a.nurlanov"]
    trained.process_batch(behavior.normal_session(user, NOW - timedelta(hours=7), random.Random(11)))
    assert _risk(user["username"]) < 31


def test_account_takeover_becomes_an_incident(trained):
    victim = org.USERS_BY_NAME["a.sadykova"]
    night = NOW.replace(hour=3, minute=5)
    trained.process_batch(behavior.account_takeover(victim, night, random.Random(5)))
    indicators = {r["indicator"] for r in db.get().execute(
        "SELECT indicator FROM alerts WHERE subject_id=?", (victim["username"],))}
    assert {"new_device", "new_geo", "unusual_time", "brute_success"} <= indicators
    assert _risk(victim["username"]) >= 61
    incident = db.get().execute("SELECT * FROM incidents WHERE subject_id=?", (victim["username"],)).fetchone()
    assert incident is not None and incident["severity"] in ("high", "critical")


def test_insider_exfiltration_is_detected_without_context_anomalies(trained):
    insider = org.USERS_BY_NAME["r.suleimenov"]
    trained.process_batch(behavior.insider_exfiltration(insider, NOW - timedelta(hours=4), random.Random(8)))
    indicators = {r["indicator"] for r in db.get().execute(
        "SELECT indicator FROM alerts WHERE subject_id=?", (insider["username"],))}
    assert "mass_download" in indicators and "new_device" not in indicators
    assert _risk(insider["username"]) >= 61


def test_password_spray_raises_entity_alert(trained):
    targets = [u for u in org.USERS if u["role"] == "teacher"]
    trained.process_batch(behavior.password_spray(targets, targets[0], NOW.replace(hour=2), random.Random(9)))
    row = db.get().execute("SELECT * FROM alerts WHERE subject_type='ip' AND indicator='password_spray'").fetchone()
    assert row is not None and row["subject_id"].startswith("203.0.113.")


def test_false_positive_verdict_clears_risk_and_teaches_the_profile(trained):
    user = dict(org.USERS_BY_NAME["m.ivanov"], home_device="NB-BRAND-NEW", home_ip="198.51.100.222")
    trained.process_batch(behavior.normal_session(user, NOW - timedelta(hours=6), random.Random(21), remote=True))
    alert = db.get().execute("SELECT * FROM alerts WHERE subject_id='m.ivanov' AND indicator='new_device'").fetchone()
    assert alert is not None
    assert "NB-BRAND-NEW" not in trained.baselines["m.ivanov"]["devices"]
    for row in db.get().execute("SELECT id FROM alerts WHERE subject_id='m.ivanov'").fetchall():
        alerts.set_alert_status(row["id"], "false_positive", trained.baselines)
    assert _risk("m.ivanov") == 0
    assert "NB-BRAND-NEW" in trained.baselines["m.ivanov"]["devices"]


# --- Накопительные признаки: выгрузка малыми порциями -----------------------

def _period_alerts(user: str) -> list:
    return db.get().execute("SELECT * FROM alerts WHERE subject_id=? AND indicator IN (?, ?) ORDER BY id",
                            (user, *store.PERIOD_INDICATORS)).fetchall()


def test_profile_keeps_daily_and_weekly_history(trained):
    periods = trained.baselines["b.omarov"]["periods"]
    assert periods["days"] >= 8 and set(periods["day"]) == set(features.WINDOW_METRICS)
    mean, std, median, p95, maximum = periods["week"]["downloads"]
    assert 0 < median <= p95 <= maximum and std >= 0 and mean > 0


def test_window_counts_match_session_definitions():
    events = [
        {"action": "file_download", "bytes": 4_000_000, "sensitivity": "confidential", "outcome": "success", "session": "a"},
        {"action": "file_view", "sensitivity": "confidential", "outcome": "success", "session": "a"},
        {"action": "students_export", "bytes": 1_000_000, "records": 25, "outcome": "success", "session": "b"},
        {"action": "access_denied", "sensitivity": "confidential", "outcome": "failure", "records": 9, "session": "b"},
        {"action": "device_connect", "outcome": "success", "session": "b"},
    ]
    assert features.window_counts(events) == {"downloads": 1, "mb_out": 5.0, "sensitive": 2, "records": 25,
                                              "removable": 1, "sessions": 2}


def test_fragmented_exfiltration_is_caught_only_by_the_weekly_window(trained):
    user = org.USERS_BY_NAME["b.omarov"]
    campaign = behavior.fragmented_exfiltration(user, NOW - timedelta(hours=1), random.Random(17))
    sessions = {e["session_id"] for e in campaign if e["session_id"]}
    assert len(sessions) == 15 and len({e["ts"][:10] for e in campaign}) == 5
    trained.process_batch(campaign, replay=True)

    rows = db.get().execute("SELECT * FROM alerts WHERE subject_id='b.omarov'").fetchall()
    volume = {"mass_download", "volume_spike", "sensitive_spike", "bulk_records"}
    assert not volume & {r["indicator"] for r in rows}        # ни одна сессия не превысила сессионных порогов
    slow = [r for r in rows if r["indicator"] == "slow_exfiltration"]
    assert len(slow) == 1                                      # один алерт на всю кампанию, а не по одному на сессию
    alert = slow[0]
    assert "T1030" in alert["mitre"] and alert["count"] > 1 and alert["points"] >= 30
    evidence = json.loads(alert["evidence"])
    assert evidence["sessions"] >= 3 and evidence["observed"] > evidence["history_max"]
    assert set(evidence["session_ids"]) <= sessions | {r["session"] for r in db.get().execute(
        "SELECT DISTINCT session FROM events WHERE user='b.omarov'")}
    incidents = db.get().execute("SELECT * FROM incidents WHERE subject_id='b.omarov'").fetchall()
    assert len(incidents) == 1 and incidents[0]["status"] != "closed"     # пять дней — один инцидент
    assert incidents[0]["risk_peak"] >= 61


def test_weekly_alert_is_not_repeated_after_a_verdict(trained):
    user = org.USERS_BY_NAME["b.omarov"]
    for row in _period_alerts("b.omarov"):
        alerts.set_alert_status(row["id"], "false_positive", trained.baselines)
    before = len(_period_alerts("b.omarov"))
    s = behavior.Session(user, NOW - timedelta(minutes=30), random.Random(4))
    s.login()
    docs = [d for d in org.docs_for(user["role"]) if d["sensitivity"] == "confidential"]
    for doc in docs[:2]:
        s.wait(40, 90).add("file_download", behavior.doc_res(doc))
    trained.process_batch(s.events, replay=True)
    assert len(_period_alerts("b.omarov")) == before          # окно всё ещё «полное», но вердикт уже вынесен


def test_sessions_with_their_own_alert_do_not_feed_the_windows(trained):
    # Массовая выгрузка r.suleimenov из теста выше дала сессионные алерты; обычная сессия
    # в тот же день не должна превращать её в накопительный алерт.
    insider = org.USERS_BY_NAME["r.suleimenov"]
    flagged = {r["session"] for r in db.get().execute(
        "SELECT session FROM alerts WHERE subject_id='r.suleimenov' AND indicator='mass_download'")}
    assert flagged
    s = behavior.Session(insider, NOW - timedelta(hours=2), random.Random(6))
    s.login()
    for doc in org.docs_for(insider["role"])[:3]:
        s.wait(40, 90).add("file_download", behavior.doc_res(doc))
    trained.process_batch(s.events, replay=True)
    assert _period_alerts("r.suleimenov") == []
    last = db.get().execute("SELECT id, ts FROM events WHERE user='r.suleimenov' ORDER BY ts DESC, id DESC LIMIT 1").fetchone()
    week = store.window_totals("r.suleimenov", last["ts"] - features.WEEK_SECONDS, last["ts"], last["id"])
    everything = db.get().execute(
        "SELECT SUM(action='file_download') FROM events WHERE user='r.suleimenov' AND ts>=?",
        (last["ts"] - features.WEEK_SECONDS,)).fetchone()[0]
    assert week["downloads"] < everything                      # выгрузка отмеченной сессии в окно не вошла
