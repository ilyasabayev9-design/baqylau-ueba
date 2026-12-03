"""Тесты реагирования: адаптивный доступ в портале и уведомления об инцидентах."""
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from demo import org
from shared import settings
from ueba import alerts, db, features, notify, risk
from ueba.normalizer import flatten, normalize


# --- Адаптивный доступ -----------------------------------------------------

@pytest.fixture()
def portal(tmp_path, monkeypatch):
    """Портал с подставляемым решением UEBA: state["mode"] = allow | restrict | deny | down."""
    from portal import app as portal_app
    from portal import db as portal_db
    from portal import trust

    portal_db.configure(tmp_path / "portal.db")
    state = {"mode": "allow", "events": []}

    def fetch(username: str) -> dict:
        if state["mode"] == "down":
            raise httpx.ConnectError("UEBA is down")
        return {"mode": state["mode"], "risk": {"allow": 5.0, "restrict": 70.0, "deny": 92.0}[state["mode"]],
                "level": {"allow": "low", "restrict": "high", "deny": "critical"}[state["mode"]]}

    monkeypatch.setattr(settings, "ADAPTIVE_ACCESS", True)
    monkeypatch.setattr(trust, "_fetch", fetch)
    monkeypatch.setattr(trust, "CACHE_SECONDS", 0.0)
    monkeypatch.setattr(portal_app.audit, "emit", lambda event: state["events"].append(event))
    trust.forget()
    with TestClient(portal_app.app, follow_redirects=False) as client:
        client.state = state
        client.db = portal_db
        yield client


def _login(client, username="a.nurlanov"):
    return client.post("/login", data={"username": username, "password": org.DEMO_PASSWORD})


def _confidential(client, role="teacher") -> int:
    return client.db.get().execute(
        "SELECT id FROM documents WHERE sensitivity='confidential' AND roles LIKE ?", (f'%"{role}"%',)).fetchone()["id"]


def _actions(client) -> list[str]:
    return [e["action"] for e in client.state["events"]]


def test_low_risk_user_works_without_restrictions(portal):
    assert _login(portal).status_code == 303
    assert "Режим ограниченного доступа" not in portal.get("/home").text
    assert portal.get(f"/documents/{_confidential(portal)}/download").status_code == 200


def test_high_risk_restricts_data_access_but_keeps_the_session(portal):
    _login(portal)
    portal.state["mode"] = "restrict"
    home = portal.get("/home")
    assert home.status_code == 200 and "Режим ограниченного доступа" in home.text
    doc = _confidential(portal)
    assert portal.get(f"/documents/{doc}/download").status_code == 403
    assert portal.get(f"/documents/{doc}").status_code == 403                      # конфиденциальное — даже просмотр
    assert "временно недоступно" in portal.get(f"/documents/{doc}/download").text
    assert portal.get("/documents").status_code == 200 and portal.get("/journal").status_code == 200
    restricted = [e for e in portal.state["events"] if e["action"] == "access_restricted"]
    assert len(restricted) == 3 and restricted[0]["outcome"] == "failure"
    assert "file_download" not in _actions(portal)
    portal.state["mode"] = "allow"                                                  # аналитик снял алерты — доступ вернулся
    assert portal.get(f"/documents/{doc}/download").status_code == 200


def test_critical_risk_terminates_the_session_and_blocks_login(portal):
    _login(portal)
    portal.state["mode"] = "deny"
    kicked = portal.get("/home")
    assert kicked.status_code == 303 and kicked.headers["location"] == "/login?blocked=1"
    assert "session_terminated" in _actions(portal)
    assert portal.get("/home").headers["location"] == "/login"                      # сессии больше нет
    assert "Вход временно невозможен" in portal.get("/login?blocked=1").text
    again = _login(portal)
    assert again.status_code == 403 and "Вход временно невозможен" in again.text
    blocked = [e for e in portal.state["events"] if e["action"] == "access_blocked"]
    assert blocked and blocked[0]["details"]["reason"] == "risk_policy" and blocked[0]["session_id"] is None
    assert _actions(portal).count("login_failed") == 0          # отказ по политике не считается подбором пароля


def test_portal_keeps_working_when_ueba_is_unavailable(portal):
    portal.state["mode"] = "down"
    assert _login(portal).status_code == 303
    assert portal.get(f"/documents/{_confidential(portal)}/download").status_code == 200


def test_access_modes_follow_the_risk_scale():
    assert [risk.access_mode(v) for v in (0, 60, 61, 80, 81, 100)] == ["allow", "allow", "restrict", "restrict", "deny", "deny"]


def test_policy_events_are_normalized_and_do_not_look_like_attacks():
    base = {"source": "portal", "ts": "2026-11-06T10:00:00+05:00", "username": "a.nurlanov", "role": "teacher",
            "session_id": "s1", "outcome": "failure", "details": {"reason": "risk_policy"}}
    rows = [flatten(normalize({**base, "action": action, "resource": {"type": "file", "id": "d1", "name": "x",
                                                                       "sensitivity": "confidential"}}))
            for action in ("access_restricted", "access_restricted", "access_restricted", "session_terminated")]
    assert rows[0]["category"] == "web" and rows[-1]["category"] == "session"
    raw = features.raw_counts(rows, 0, frozenset())
    assert raw["n_denied"] == 0 and raw["n_sensitive"] == 0 and raw["n_failed"] == 0    # риск от них не растёт


# --- Решение и уведомления на стороне UEBA ----------------------------------

@pytest.fixture()
def ueba_db(tmp_path):
    db.configure(tmp_path / "ueba.db")
    db.init()
    return db.get()


def _alert(conn, user: str, points: float, now: float) -> None:
    conn.execute("INSERT INTO alerts(created, updated, event_ts, subject_type, subject_id, indicator, title, "
                 "severity, points) VALUES(?,?,?,?,?,?,?,?,?)",
                 (now, now, now, "user", user, "mass_download", "Массовое скачивание файлов",
                  risk.severity(points), points))


def test_access_api_needs_the_source_key(tmp_path_factory):
    from ueba import api

    db.configure(tmp_path_factory.mktemp("access") / "ueba.db")
    with TestClient(api.app) as client:
        assert client.get("/api/v1/access/a.nurlanov").status_code == 401
        key = {"X-API-Key": settings.INGEST_API_KEY}
        assert client.get("/api/v1/access/a.nurlanov", headers=key).json()["mode"] == "allow"
        _alert(db.get(), "a.nurlanov", 70, time.time())
        db.get().commit()
        decision = client.get("/api/v1/access/a.nurlanov", headers=key).json()
        assert decision["mode"] == "restrict" and decision["level"] == "high" and 61 <= decision["risk"] <= 80


def test_incident_opening_and_escalation_are_notified_once(ueba_db, monkeypatch):
    monkeypatch.setattr(settings, "NOTIFY_WEBHOOK_URL", "https://hooks.example.org/ueba")
    monkeypatch.setattr(settings, "NOTIFY_TELEGRAM_TOKEN", "")
    now = time.time()
    _alert(ueba_db, "b.omarov", 70, now)
    alerts.correlate("user", "b.omarov", now)
    alerts.correlate("user", "b.omarov", now + 1)                   # тот же инцидент — без повторного уведомления
    _alert(ueba_db, "b.omarov", 60, now + 2)
    alerts.correlate("user", "b.omarov", now + 2)                   # риск вышел на Critical
    alerts.correlate("user", "b.omarov", now + 3)
    ueba_db.commit()
    rows = notify.for_incident(1)
    assert [(r["kind"], r["channel"], r["status"]) for r in rows] == [("opened", "webhook", "pending"),
                                                                      ("escalated", "webhook", "pending")]
    assert "b.omarov" in rows[0]["text"] and "/#/incidents/1" in rows[0]["text"] and "Critical" in rows[1]["text"]

    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((str(request.url), json.loads(request.content)))
        return httpx.Response(200, json={"ok": True})

    assert notify.deliver_pending(httpx.Client(transport=httpx.MockTransport(handler))) == 2
    assert sent[0][0] == "https://hooks.example.org/ueba" and sent[0][1]["event"] == "incident_opened"
    assert [r["status"] for r in notify.for_incident(1)] == ["sent", "sent"]
    assert notify.deliver_pending(httpx.Client(transport=httpx.MockTransport(handler))) == 0


def test_failed_delivery_is_retried_and_never_leaks_the_token(ueba_db, monkeypatch):
    token = "123456:SECRET-BOT-TOKEN"
    monkeypatch.setattr(settings, "NOTIFY_WEBHOOK_URL", "")
    monkeypatch.setattr(settings, "NOTIFY_TELEGRAM_TOKEN", token)
    monkeypatch.setattr(settings, "NOTIFY_TELEGRAM_CHAT", "-100200300")
    notify.enqueue(7, "opened", "user", "a.sadykova", "Подозрение на компрометацию", 77, ["new_geo"], time.time())
    ueba_db.commit()

    def refuse(request: httpx.Request) -> httpx.Response:
        assert token in str(request.url) and json.loads(request.content)["chat_id"] == "-100200300"
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    client = httpx.Client(transport=httpx.MockTransport(refuse))
    for expected in ("pending", "pending", "failed"):
        assert notify.deliver_pending(client) == 0
        row = notify.for_incident(7)[0]
        assert row["status"] == expected and token not in (row["error"] or "")
    assert notify.for_incident(7)[0]["attempts"] == notify.MAX_ATTEMPTS
    client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(403)))
    notify.enqueue(8, "opened", "user", "a.sadykova", "Подозрение на компрометацию", 77, [], time.time())
    notify.deliver_pending(client)
    assert notify.for_incident(8)[0]["error"] == "канал ответил 403"


def test_without_channels_notifications_are_only_logged_and_replay_is_silent(ueba_db, monkeypatch):
    for name in ("NOTIFY_WEBHOOK_URL", "NOTIFY_TELEGRAM_TOKEN", "NOTIFY_TELEGRAM_CHAT"):
        monkeypatch.setattr(settings, name, "")
    assert notify.channels() == []
    notify.enqueue(3, "opened", "ip", "203.0.113.9", "Атака подбора паролей", 65, ["password_spray"], time.time())
    assert [(r["channel"], r["status"]) for r in notify.for_incident(3)] == [("console", "logged")]
    assert notify.enqueue(4, "opened", "user", "x", "t", 70, [], time.time() - 5 * 86400) == 0      # воспроизведение истории
    assert notify.for_incident(4) == []
