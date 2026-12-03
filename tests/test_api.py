"""Тесты HTTP-интерфейсов: API UEBA и портал (FastAPI TestClient)."""
import re

import pytest
from fastapi.testclient import TestClient

from demo import org
from shared import settings


@pytest.fixture(scope="module")
def ueba(tmp_path_factory):
    from ueba import api, db
    db.configure(tmp_path_factory.mktemp("api") / "ueba.db")
    with TestClient(api.app) as client:
        yield client


def test_ingest_requires_api_key(ueba):
    body = {"events": [{"source": "portal", "ts": "2026-11-06T10:00:00+05:00", "action": "login_success",
                        "username": "a.nurlanov", "role": "teacher"}]}
    assert ueba.post("/api/v1/ingest", json=body).status_code == 401
    assert ueba.post("/api/v1/ingest", json=body, headers={"X-API-Key": "wrong"}).status_code == 401
    ok = ueba.post("/api/v1/ingest", json=body, headers={"X-API-Key": settings.INGEST_API_KEY})
    assert ok.status_code == 202 and ok.json() == {"accepted": 1}


def test_ingest_rejects_oversized_batches(ueba):
    r = ueba.post("/api/v1/ingest", json={"events": [{}] * 1001}, headers={"X-API-Key": settings.INGEST_API_KEY})
    assert r.status_code == 422


def test_console_api_requires_authentication(ueba):
    for path in ("/api/v1/overview", "/api/v1/users", "/api/v1/alerts", "/api/v1/events", "/api/v1/model"):
        assert ueba.get(path).status_code == 401, path


def test_analyst_login_and_csrf_header(ueba):
    assert ueba.post("/api/v1/auth/login", json={"username": settings.SOC_USER, "password": "nope"}).status_code == 401
    r = ueba.post("/api/v1/auth/login", json={"username": settings.SOC_USER, "password": settings.SOC_PASSWORD})
    assert r.status_code == 200 and "httponly" in r.headers["set-cookie"].lower()
    assert ueba.get("/api/v1/overview").status_code == 200
    assert ueba.get("/api/v1/events?q=%25' OR 1=1 --").status_code == 200       # параметры связаны, инъекции нет
    assert ueba.post("/api/v1/model/retrain", json={}).status_code == 403        # без X-Requested-With
    r = ueba.post("/api/v1/model/retrain", json={}, headers={"X-Requested-With": "ueba-console"})
    assert r.status_code == 409                                                  # данных для обучения нет


def test_simulator_offers_the_fragmented_scenario(ueba):
    scenarios = {item["name"]: item for item in ueba.get("/api/v1/simulate").json()}
    assert "T1030" in scenarios["fragmented_exfiltration"]["mitre"]
    meta = ueba.get("/api/v1/meta").json()
    assert meta["mitre"]["T1030"]["tactic"] == "Exfiltration"
    assert {"slow_exfiltration", "daily_volume"} <= set(meta["indicators"])


def test_status_reports_bus_and_search_backends(ueba):
    status = ueba.get("/api/v1/status").json()
    assert status["bus"] == {"kind": "memory", "connected": True}
    assert status["search"] == {"backend": "sqlite", "healthy": True}
    health = ueba.get("/health").json()
    assert health["status"] == "ok" and health["bus"] == "memory" and health["search"] == "sqlite"


def test_ingest_answers_503_when_the_bus_is_down(ueba, monkeypatch):
    from ueba import api
    from ueba.bus import BusUnavailable

    def refuse(topic, message):
        raise BusUnavailable("Kafka недоступна")

    monkeypatch.setattr(api.bus, "publish", refuse)
    body = {"events": [{"source": "portal", "ts": "2026-11-06T10:00:00+05:00", "action": "page_view",
                        "username": "a.nurlanov"}]}
    r = ueba.post("/api/v1/ingest", json=body, headers={"X-API-Key": settings.INGEST_API_KEY})
    assert r.status_code == 503             # источник повторит отправку — событие не потеряется молча


def test_event_search_uses_opensearch_and_falls_back_to_sqlite(ueba, monkeypatch):
    import time

    from tests.test_infra import FakeOpenSearch
    from ueba import api, indexer, store

    deadline = time.time() + 3              # событие из test_ingest_requires_api_key обрабатывается асинхронно
    while store.max_event_id() < 1 and time.time() < deadline:
        time.sleep(0.02)
    fake = FakeOpenSearch()
    index = indexer.OpenSearchIndex("http://opensearch:9200", transport=fake.transport())
    monkeypatch.setattr(api, "event_index", index)
    assert index.sync() >= 1

    r = ueba.get("/api/v1/events?user=a.nurlanov")
    assert r.headers["x-search-backend"] == "opensearch" and r.json()[0]["user"] == "a.nurlanov"
    event_id = r.json()[0]["id"]
    assert ueba.get(f"/api/v1/events/{event_id}").json()["user"]["name"] == "a.nurlanov"
    assert ueba.get("/api/v1/status").json()["search"]["backend"] == "opensearch"

    fake.down = True
    r = ueba.get("/api/v1/events?user=a.nurlanov")
    assert r.status_code == 200 and r.headers["x-search-backend"] == "sqlite" and r.json()[0]["id"] == event_id
    assert ueba.get(f"/api/v1/events/{event_id}").status_code == 200


@pytest.fixture(scope="module")
def portal(tmp_path_factory):
    from portal import app as portal_app
    from portal import db
    db.configure(tmp_path_factory.mktemp("portal") / "portal.db")
    with TestClient(portal_app.app, follow_redirects=False) as client:
        yield client


def _login(client, username, password=org.DEMO_PASSWORD, **extra):
    return client.post("/login", data={"username": username, "password": password, **extra})


def _csrf(client, path):
    return re.search(r'name="csrf" value="([^"]+)"', client.get(path).text).group(1)


def test_portal_requires_login(portal):
    assert portal.get("/home").status_code == 303
    assert portal.get("/documents").headers["location"] == "/login"


def test_portal_login_and_role_based_access(portal):
    assert _login(portal, "a.nurlanov", "wrong-password").status_code == 401
    assert _login(portal, "nobody", "x").status_code == 401
    r = _login(portal, "a.nurlanov", place="office", when="work")
    assert r.status_code == 303 and r.headers["location"] == "/home"
    assert portal.get("/home").status_code == 200
    assert portal.get("/journal").status_code == 200
    assert portal.get("/admin/users").status_code == 403                 # преподаватель — не администратор
    finance = next(d for d in org.DOCUMENTS if d["category"] == "Финансы")
    assert portal.get(f"/documents/{finance['id']}").status_code == 403
    assert portal.get(f"/documents/{finance['id']}/download").status_code == 403
    assert portal.get("/students/export").status_code == 403
    public = next(d for d in org.DOCUMENTS if d["sensitivity"] == "public")
    assert portal.get(f"/documents/{public['id']}/download").status_code == 200


def test_portal_admin_actions_need_csrf_token(portal):
    portal.cookies.clear()
    assert _login(portal, "p.morozov").status_code == 303
    assert portal.post("/admin/users/1/role", data={"role": "admin", "csrf": "forged"}).status_code == 403
    token = _csrf(portal, "/admin/users")
    r = portal.post("/admin/users/1/role", data={"role": "dean_office", "csrf": token})
    assert r.status_code == 303 and r.headers["location"].endswith("m=role")


def test_internal_lock_api_ends_sessions(portal):
    assert portal.post("/internal/users/p.morozov/lock").status_code == 401
    r = portal.post("/internal/users/p.morozov/lock", headers={"X-API-Key": settings.PORTAL_INTERNAL_API_KEY})
    assert r.status_code == 200
    assert portal.get("/home").status_code == 303                          # сессия завершена
    assert _login(portal, "p.morozov").status_code == 401                  # вход заблокирован
    portal.post("/internal/users/p.morozov/unlock", headers={"X-API-Key": settings.PORTAL_INTERNAL_API_KEY})
    assert _login(portal, "p.morozov").status_code == 303
