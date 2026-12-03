"""REST API и SOC-консоль UEBA (FastAPI).

Группы методов:
  /api/v1/ingest            приём событий от источников (ключ X-API-Key)
  /api/v1/auth/*            вход аналитика в консоль
  /api/v1/overview, users, entities, alerts, incidents, cases, events
  /api/v1/model             сведения о модели и переобучение
  /api/v1/simulate, demo    симулятор атак (только в демо-режиме)
  /api/v1/response          действия реагирования (блокировка УЗ в портале)
"""
from __future__ import annotations

import hashlib
import json
import logging
import random
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Literal

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from demo import behavior, org
from demo.timeshift import shifted_now
from shared import security, settings

from . import __version__, alerts, db, detectors, indexer, ml, notify, risk, sigma, store
from .bus import TOPIC_RAW, BusUnavailable, create_bus
from .pipeline import Pipeline

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
for noisy in ("httpx", "kafka"):         # клиенты пишут в журнал каждый запрос — оставляем только предупреждения
    logging.getLogger(noisy).setLevel(logging.WARNING)
log = logging.getLogger("ueba.api")

STATIC = Path(__file__).parent / "static"
COOKIE = "soc_session"
TZ_OFFSET = settings.TZ.utcoffset(None).total_seconds()

pipeline = Pipeline()
bus = create_bus()                          # очередь в памяти или Apache Kafka (EVENT_BUS)
event_index = indexer.from_settings()       # индекс OpenSearch или None (EVENT_INDEX)
index_worker = indexer.Indexer(event_index) if event_index else None
notifier = notify.Sender()                  # доставка уведомлений об инцидентах


def _consume(batch: list[dict]) -> None:
    pipeline.process_batch(batch)
    if index_worker:
        index_worker.wake()


def _publish(raw_events: list[dict]) -> None:
    try:
        for event in raw_events:
            bus.publish(TOPIC_RAW, event)
        bus.flush()
    except BusUnavailable as exc:
        raise HTTPException(503, str(exc)) from None


def _infrastructure() -> dict:
    """Состояние шины и поискового индекса — для шапки консоли и /health."""
    search = event_index.stats() if event_index else {"backend": "sqlite", "healthy": True}
    return {"bus": bus.health(), "search": search}


def _ensure_analyst() -> None:
    conn = db.get()
    if conn.execute("SELECT 1 FROM analysts LIMIT 1").fetchone() is None:
        conn.execute("INSERT INTO analysts(username, full_name, pw_hash) VALUES(?,?,?)",
                     (settings.SOC_USER, "Дежурный аналитик SOC", security.hash_password(settings.SOC_PASSWORD)))
        conn.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init()
    _ensure_analyst()
    pipeline.reload()
    bus.subscribe(TOPIC_RAW, _consume)
    bus.start()
    if index_worker:
        index_worker.start()
    notifier.start()
    log.info("UEBA started: model=%s, profiles=%d, bus=%s, search=%s",
             "ready" if pipeline.model else "NOT TRAINED", len(pipeline.baselines),
             bus.kind, settings.EVENT_INDEX)
    yield
    bus.stop()
    notifier.stop()
    if index_worker:
        index_worker.stop()


app = FastAPI(title="Baqylau UEBA", version=__version__, lifespan=lifespan,
              description="MVP UEBA-системы: поведенческая аналитика, риск-скоринг, алерты.")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        for key, value in security.SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    elif request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache"   # всегда сверять версию: консоль обновляется вместе с сервером
    return response


# --- Аутентификация --------------------------------------------------------

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def analyst(request: Request) -> str:
    """Зависимость: текущий аналитик. Для изменяющих запросов дополнительно
    требуется заголовок X-Requested-With — защита от CSRF (вместе с SameSite=Strict)."""
    token = request.cookies.get(COOKIE)
    row = None
    if token:
        row = db.get().execute("SELECT username FROM soc_sessions WHERE token=? AND expires>?",
                               (_token_hash(token), time.time())).fetchone()
    if row is None:
        raise HTTPException(401, "authentication required")
    if request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "ueba-console":
        raise HTTPException(403, "missing X-Requested-With header")
    return row["username"]


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=200)


_login_failures: dict[str, deque] = defaultdict(deque)


@app.post("/api/v1/auth/login", tags=["auth"])
def login(body: LoginBody, request: Request, response: Response) -> dict:
    client = request.client.host if request.client else "?"
    failures = _login_failures[client]
    now = time.time()
    while failures and failures[0] < now - 60:
        failures.popleft()
    if len(failures) >= 5:
        raise HTTPException(429, "too many attempts, try again in a minute")
    conn = db.get()
    row = conn.execute("SELECT * FROM analysts WHERE username=?", (body.username,)).fetchone()
    if row is None or not security.verify_password(body.password, row["pw_hash"]):
        failures.append(now)
        raise HTTPException(401, "invalid credentials")
    token = security.new_token()
    conn.execute("DELETE FROM soc_sessions WHERE expires<?", (now,))
    conn.execute("INSERT INTO soc_sessions(token, username, expires) VALUES(?,?,?)",
                 (_token_hash(token), row["username"], now + settings.SOC_SESSION_HOURS * 3600))
    conn.commit()
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict",
                        max_age=settings.SOC_SESSION_HOURS * 3600)
    return {"username": row["username"], "full_name": row["full_name"]}


@app.post("/api/v1/auth/logout", tags=["auth"])
def logout(request: Request, response: Response) -> dict:
    token = request.cookies.get(COOKIE)
    if token:
        conn = db.get()
        conn.execute("DELETE FROM soc_sessions WHERE token=?", (_token_hash(token),))
        conn.commit()
    response.delete_cookie(COOKIE)
    return {"ok": True}


@app.get("/api/v1/auth/hint", tags=["auth"])
def auth_hint() -> dict:
    """В демо-режиме страница входа показывает учётные данные стенда."""
    if not settings.DEMO_MODE:
        return {"demo": False}
    return {"demo": True, "username": settings.SOC_USER, "password": settings.SOC_PASSWORD}


@app.get("/api/v1/auth/me", tags=["auth"])
def me(user: str = Depends(analyst)) -> dict:
    row = db.get().execute("SELECT username, full_name FROM analysts WHERE username=?", (user,)).fetchone()
    return dict(row)


# --- Приём событий ---------------------------------------------------------

class IngestBody(BaseModel):
    events: list[dict[str, Any]] = Field(min_length=1, max_length=1000)


@app.post("/api/v1/ingest", status_code=202, tags=["ingest"])
def ingest(body: IngestBody, x_api_key: str | None = Header(default=None)) -> dict:
    """Принять пачку сырых событий источника и поставить в очередь обработки."""
    if not security.same(x_api_key, settings.INGEST_API_KEY):
        raise HTTPException(401, "invalid API key")
    _publish(body.events)
    return {"accepted": len(body.events)}


@app.get("/health", tags=["service"])
def health() -> dict:
    infra = _infrastructure()
    degraded = not infra["bus"]["connected"] or not infra["search"]["healthy"]
    return {"status": "degraded" if degraded else "ok", "version": __version__,
            "model_ready": pipeline.model is not None, "queue": bus.depth(TOPIC_RAW),
            "bus": infra["bus"]["kind"], "bus_connected": infra["bus"]["connected"],
            "search": infra["search"]["backend"], "search_healthy": infra["search"]["healthy"]}


# --- Вспомогательное -------------------------------------------------------

def _alert(row) -> dict:
    item = dict(row)
    item["mitre"] = json.loads(item.get("mitre") or "[]")
    item["evidence"] = json.loads(item.get("evidence") or "{}")
    return item


def _subject_risk(subject_type: str, subject_id: str, now: float) -> dict:
    value = round(risk.score(subject_type, subject_id, now), 1)
    return {"risk": value, "level": risk.level(value)}


@app.get("/api/v1/access/{username}", tags=["response"])
def access_decision(username: str, x_api_key: str | None = Header(default=None)) -> dict:
    """Решение адаптивного доступа для информационной системы (ключ источника X-API-Key).

    UEBA — источник решения, система-источник его исполняет: allow / restrict / deny.
    """
    if not security.same(x_api_key, settings.INGEST_API_KEY):
        raise HTTPException(401, "invalid API key")
    value = risk.score("user", username[:128], time.time())
    return {"user": username[:128], "risk": round(value, 1), "level": risk.level(value),
            "mode": risk.access_mode(value)}


@app.get("/api/v1/meta", tags=["service"])
def meta(_: str = Depends(analyst)) -> dict:
    return {
        "version": __version__, "demo": settings.DEMO_MODE, "portal_url": settings.PORTAL_PUBLIC_URL,
        "indicators": {k: {"title": v[0], "points": v[1], "mitre": v[2], "group": v[3]}
                       for k, v in detectors.INDICATORS.items()},
        "mitre": {k: {"name": v[0], "tactic": v[1]} for k, v in detectors.MITRE.items()},
        "verdicts": alerts.VERDICTS,
        "notify_channels": notify.channels(),
        "access": {"enabled": settings.ADAPTIVE_ACCESS, "restrict": settings.ACCESS_RESTRICT_RISK,
                   "deny": settings.ACCESS_DENY_RISK},
        "risk": {"half_life_hours": settings.RISK_HALF_LIFE_HOURS, "saturation": settings.RISK_SATURATION,
                 "incident_threshold": alerts.INCIDENT_THRESHOLD, "case_threshold": alerts.AUTO_CASE_THRESHOLD},
    }


@app.get("/api/v1/status", tags=["service"])
def status(_: str = Depends(analyst)) -> dict:
    """Лёгкий опрос для шапки консоли: счётчики и состояние конвейера."""
    conn = db.get()

    def one(sql: str) -> int:
        return int(conn.execute(sql).fetchone()[0])

    return {
        "alerts_new": one("SELECT COUNT(*) FROM alerts WHERE status='new'"),
        "incidents_open": one("SELECT COUNT(*) FROM incidents WHERE status!='closed'"),
        "cases_open": one("SELECT COUNT(*) FROM cases WHERE status!='closed'"),
        "processed": pipeline.stats["events"], "queue": bus.depth(TOPIC_RAW),
        "model_trained_at": pipeline.model.trained_at if pipeline.model else None,
        **_infrastructure(),
    }


# --- Обзор -----------------------------------------------------------------

@app.get("/api/v1/overview", tags=["analytics"])
def overview(_: str = Depends(analyst)) -> dict:
    conn, now = db.get(), time.time()
    directory = store.directory()
    risks = risk.scores(now)

    def one(sql: str, *params) -> int:
        return int(conn.execute(sql, params).fetchone()[0])

    top = []
    for (stype, sid), info in sorted(risks.items(), key=lambda kv: -kv[1]["risk"])[:8]:
        person = directory.get(sid, {}) if stype == "user" else {}
        top.append({"subject_type": stype, "subject_id": sid, "full_name": person.get("full_name"),
                    "dept": person.get("dept"), **info})

    day0 = int((now + TZ_OFFSET) // 86400) - 13
    by_day = [{"day": (day0 + i) * 86400 - TZ_OFFSET, "low": 0, "medium": 0, "high": 0, "critical": 0}
              for i in range(14)]
    for r in conn.execute("SELECT created, severity FROM alerts WHERE created>=?", (by_day[0]["day"],)):
        idx = int((r["created"] + TZ_OFFSET) // 86400) - day0
        if 0 <= idx < 14:
            by_day[idx][r["severity"]] += 1

    hour0 = int(now // 3600) - 47
    by_hour = [{"hour": (hour0 + i) * 3600, "events": 0} for i in range(48)]
    for r in conn.execute("SELECT CAST(ts/3600 AS INTEGER) AS h, COUNT(*) AS n FROM events "
                          "WHERE ts>=? AND ts<=? GROUP BY h", (hour0 * 3600, now)):
        if 0 <= r["h"] - hour0 < 48:
            by_hour[r["h"] - hour0]["events"] = r["n"]

    techniques: dict[str, int] = defaultdict(int)
    for r in conn.execute("SELECT mitre FROM alerts WHERE created>=?", (now - 7 * 86400,)):
        for t in json.loads(r["mitre"] or "[]"):
            techniques[t["id"]] += 1

    recent = [_alert(r) for r in conn.execute("SELECT * FROM alerts ORDER BY updated DESC LIMIT 8")]
    levels = defaultdict(int)
    for (stype, _sid), info in risks.items():
        if stype == "user":
            levels[info["level"]] += 1
    return {
        "now": now,
        "kpi": {
            "events_24h": store.count_since(now - 86400),
            "events_total": one("SELECT COUNT(*) FROM events"),
            "alerts_new": one("SELECT COUNT(*) FROM alerts WHERE status='new'"),
            "alerts_24h": one("SELECT COUNT(*) FROM alerts WHERE created>=?", now - 86400),
            "incidents_open": one("SELECT COUNT(*) FROM incidents WHERE status!='closed'"),
            "cases_open": one("SELECT COUNT(*) FROM cases WHERE status!='closed'"),
            "users_total": len(directory),
            "users_high": levels["high"] + levels["critical"],
            "users_medium": levels["medium"],
        },
        "top_risk": top,
        "alerts_by_day": by_day,
        "events_by_hour": by_hour,
        "mitre": [{"id": k, "name": detectors.MITRE[k][0], "tactic": detectors.MITRE[k][1], "count": v}
                  for k, v in sorted(techniques.items(), key=lambda kv: -kv[1]) if k in detectors.MITRE],
        "recent_alerts": recent,
        "pipeline": {"processed": pipeline.stats["events"], "rejected": pipeline.stats["rejected"],
                     "detections": pipeline.stats["detections"], "queue": bus.depth(TOPIC_RAW),
                     "model_trained_at": pipeline.model.trained_at if pipeline.model else None,
                     "profiles": sum(1 for b in pipeline.baselines.values() if b["maturity"] == "mature")},
    }


# --- Пользователи и сущности ----------------------------------------------

@app.get("/api/v1/users", tags=["analytics"])
def users(_: str = Depends(analyst)) -> list[dict]:
    now = time.time()
    risks = risk.scores(now, "user")
    out = []
    for name, person in store.directory().items():
        info = risks.get(("user", name), {"risk": 0.0, "level": "low", "alerts": 0, "indicators": []})
        profile = pipeline.baselines.get(name)
        out.append({**person, **info, "profile": "mature" if profile else "learning",
                    "sessions": profile["n_sessions"] if profile else 0})
    out.sort(key=lambda u: (-u["risk"], u["user"]))
    return out


@app.get("/api/v1/users/{username}", tags=["analytics"])
def user_detail(username: str, _: str = Depends(analyst)) -> dict:
    conn, now = db.get(), time.time()
    person = store.directory().get(username)
    if person is None:
        raise HTTPException(404, "user not found")
    profile = pipeline.baselines.get(username)
    baseline_view = None
    if profile:
        baseline_view = {k: v for k, v in profile.items() if k not in ("known", "known_resources")}
        baseline_view["known_resources"] = len(profile["known"])
    history = [dict(r) for r in conn.execute(
        "SELECT ts, score FROM risk_history WHERE subject_type='user' AND subject_id=? AND ts>=? ORDER BY ts",
        (username, now - 14 * 86400))]
    activity = [0] * 24
    for r in conn.execute("SELECT ts FROM events WHERE user=? AND ts>=?", (username, now - 86400)):
        activity[int(((r["ts"] + TZ_OFFSET) % 86400) // 3600)] += 1
    today = int((now + TZ_OFFSET) // 86400)
    by_day = {r["day"]: r for r in store.daily_totals(username, (today - 13) * 86400 - TZ_OFFSET, TZ_OFFSET)}
    daily = [{"day": day * 86400 - TZ_OFFSET, **{k: (by_day[day][k] if day in by_day else 0)
                                                 for k in ("downloads", "sensitive", "sessions")}}
             for day in range(today - 13, today + 1)]
    current = _subject_risk("user", username, now)
    return {
        **person, **current, "access_mode": risk.access_mode(current["risk"]),
        "baseline": baseline_view,
        "risk_history": history,
        "activity_24h": activity,
        "daily": daily,
        "alerts": [_alert(r) for r in conn.execute(
            "SELECT * FROM alerts WHERE subject_type='user' AND subject_id=? ORDER BY updated DESC LIMIT 60",
            (username,))],
        "events": store.search(user=username, limit=80),
    }


@app.get("/api/v1/entities", tags=["analytics"])
def entities(_: str = Depends(analyst)) -> dict:
    """Сущности (E в UEBA): сетевые адреса и устройства с числом использующих их УЗ."""
    conn, now = db.get(), time.time()
    since = now - 14 * 86400
    risks = risk.scores(now, "ip")
    ips = []
    for r in conn.execute(
            "SELECT ip, COUNT(DISTINCT user) AS users, COUNT(*) AS events, "
            "SUM(action='login_failed') AS failed, MAX(ts) AS last_seen, MAX(country) AS country, "
            "MAX(city) AS city FROM events WHERE ts>=? AND ip IS NOT NULL GROUP BY ip", (since,)):
        info = risks.get(("ip", r["ip"]), {"risk": 0.0, "level": "low", "alerts": 0})
        ips.append({**dict(r), "risk": info["risk"], "level": info["level"], "alerts": info["alerts"]})
    ips.sort(key=lambda i: (-i["risk"], -i["users"], -i["failed"]))
    devices = [dict(r) for r in conn.execute(
        "SELECT device, COUNT(DISTINCT user) AS users, COUNT(*) AS events, MAX(ts) AS last_seen, "
        "MIN(ts) AS first_seen, GROUP_CONCAT(DISTINCT user) AS user_list FROM events "
        "WHERE ts>=? AND device IS NOT NULL GROUP BY device ORDER BY first_seen DESC LIMIT 80", (since,))]
    return {"ips": ips[:80], "devices": devices}


# --- Алерты ----------------------------------------------------------------

@app.get("/api/v1/alerts", tags=["detection"])
def list_alerts(status: str | None = None, severity: str | None = None, subject: str | None = None,
                limit: int = Query(200, ge=1, le=1000), _: str = Depends(analyst)) -> list[dict]:
    where, params = [], []
    if status == "active":
        where.append("status IN ('new','ack')")
    elif status:
        where.append("status=?")
        params.append(status)
    if severity:
        where.append("severity=?")
        params.append(severity)
    if subject:
        where.append("subject_id=?")
        params.append(subject)
    sql = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY updated DESC LIMIT ?"
    return [_alert(r) for r in db.get().execute(sql, params + [limit])]


@app.get("/api/v1/alerts/{alert_id}", tags=["detection"])
def alert_detail(alert_id: int, _: str = Depends(analyst)) -> dict:
    row = db.get().execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "alert not found")
    item = _alert(row)
    evidence = item["evidence"]
    if item["indicator"] in store.PERIOD_INDICATORS and evidence.get("window_from"):
        # Накопительный алерт относится к периоду: показываем выгрузку из всех сессий, давших вклад.
        sessions = set(evidence.get("session_ids") or [])
        item["events"] = [e for e in store.window_events(item["subject_id"], evidence["window_from"],
                                                         evidence["window_to"]) if e["session"] in sessions]
    else:
        item["events"] = store.search(session=item["session"], limit=120) if item["session"] else []
    return item


class AlertStatus(BaseModel):
    status: Literal["new", "ack", "closed", "false_positive"]


@app.patch("/api/v1/alerts/{alert_id}", tags=["detection"])
def alert_update(alert_id: int, body: AlertStatus, _: str = Depends(analyst)) -> dict:
    try:
        with pipeline.lock:
            alerts.set_alert_status(alert_id, body.status, pipeline.baselines)
    except KeyError:
        raise HTTPException(404, "alert not found") from None
    return {"ok": True}


# --- Инциденты и расследования --------------------------------------------

def _incident(row) -> dict:
    item = dict(row)
    case = db.get().execute("SELECT id, status, verdict FROM cases WHERE incident_id=?", (item["id"],)).fetchone()
    item["case"] = dict(case) if case else None
    return item


@app.get("/api/v1/incidents", tags=["detection"])
def list_incidents(_: str = Depends(analyst)) -> list[dict]:
    conn = db.get()
    out = []
    for r in conn.execute("SELECT * FROM incidents ORDER BY (status='closed'), updated DESC LIMIT 200"):
        item = _incident(r)
        item["alerts"] = int(conn.execute("SELECT COUNT(*) FROM alerts WHERE incident_id=?",
                                          (item["id"],)).fetchone()[0])
        out.append(item)
    return out


@app.get("/api/v1/incidents/{incident_id}", tags=["detection"])
def incident_detail(incident_id: int, _: str = Depends(analyst)) -> dict:
    conn = db.get()
    row = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "incident not found")
    item = _incident(row)
    item["alerts"] = [_alert(r) for r in conn.execute(
        "SELECT * FROM alerts WHERE incident_id=? ORDER BY created", (incident_id,))]
    sessions = sorted({a["session"] for a in item["alerts"] if a["session"]})
    timeline: list[dict] = []
    for session in sessions[:10]:
        timeline += store.search(session=session, limit=150)
    timeline.sort(key=lambda e: (e["ts"], e["id"]))
    item["timeline"] = timeline
    item["current"] = _subject_risk(item["subject_type"], item["subject_id"], time.time())
    techniques: dict[str, dict] = {}
    for a in item["alerts"]:
        for t in a["mitre"]:
            techniques[t["id"]] = t
    item["mitre"] = list(techniques.values())
    item["notifications"] = notify.for_incident(incident_id)
    return item


@app.post("/api/v1/incidents/{incident_id}/case", tags=["detection"])
def open_case(incident_id: int, user: str = Depends(analyst)) -> dict:
    try:
        case_id = alerts.create_case(incident_id, author=user,
                                     note=f"Расследование открыто аналитиком {user}.")
    except KeyError:
        raise HTTPException(404, "incident not found") from None
    return {"case_id": case_id}


@app.get("/api/v1/cases", tags=["detection"])
def list_cases(_: str = Depends(analyst)) -> list[dict]:
    return [dict(r) for r in db.get().execute(
        "SELECT c.*, i.subject_type, i.subject_id, i.severity, i.risk_peak FROM cases c "
        "JOIN incidents i ON i.id=c.incident_id ORDER BY (c.status='closed'), c.updated DESC LIMIT 200")]


@app.get("/api/v1/cases/{case_id}", tags=["detection"])
def case_detail(case_id: int, _: str = Depends(analyst)) -> dict:
    conn = db.get()
    row = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "case not found")
    item = dict(row)
    item["notes"] = [dict(r) for r in conn.execute(
        "SELECT * FROM case_notes WHERE case_id=? ORDER BY ts, id", (case_id,))]
    item["incident"] = incident_detail(item["incident_id"], _)
    return item


class CaseUpdate(BaseModel):
    status: Literal["open", "in_progress", "closed"] | None = None
    verdict: Literal["true_positive", "false_positive", "benign"] | None = None
    assignee: str | None = Field(default=None, max_length=64)


@app.patch("/api/v1/cases/{case_id}", tags=["detection"])
def case_update(case_id: int, body: CaseUpdate, user: str = Depends(analyst)) -> dict:
    try:
        with pipeline.lock:
            alerts.update_case(case_id, user, status=body.status, verdict=body.verdict,
                               assignee=body.assignee, baselines=pipeline.baselines)
    except KeyError:
        raise HTTPException(404, "case not found") from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"ok": True}


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


@app.post("/api/v1/cases/{case_id}/notes", tags=["detection"])
def case_note(case_id: int, body: NoteBody, user: str = Depends(analyst)) -> dict:
    if db.get().execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone() is None:
        raise HTTPException(404, "case not found")
    alerts.add_note(case_id, user, body.text.strip())
    return {"ok": True}


# --- События (threat hunting) ---------------------------------------------

@app.get("/api/v1/events", tags=["analytics"])
def events(response: Response, user: str | None = None, action: str | None = None, ip: str | None = None,
           session: str | None = None, q: str | None = Query(None, max_length=100),
           hours: float | None = Query(None, gt=0, le=24 * 60),
           limit: int = Query(200, ge=1, le=1000), _: str = Depends(analyst)) -> list[dict]:
    """Поиск по событиям: по индексу OpenSearch, если он подключён, иначе по SQLite."""
    since = time.time() - hours * 3600 if hours else None
    params = dict(user=user, action=action, ip=ip, session=session, q=q, since=since, limit=limit)
    if event_index:
        try:
            response.headers["X-Search-Backend"] = "opensearch"
            return event_index.search(**params)
        except indexer.IndexUnavailable as exc:     # поиск не должен пропадать вместе с OpenSearch
            log.warning("OpenSearch search failed, falling back to SQLite: %s", exc)
    response.headers["X-Search-Backend"] = "sqlite"
    return store.search(**params)


@app.get("/api/v1/events/{event_id}", tags=["analytics"])
def event_doc(event_id: int, _: str = Depends(analyst)) -> dict:
    doc = None
    if event_index:
        try:
            doc = event_index.get_doc(event_id)
        except indexer.IndexUnavailable as exc:
            log.warning("OpenSearch lookup failed, falling back to SQLite: %s", exc)
    if doc is None:         # индекс недоступен или событие ещё не успело в него попасть
        doc = store.get_doc(event_id)
    if doc is None:
        raise HTTPException(404, "event not found")
    return doc


# --- Правила Sigma ---------------------------------------------------------

@app.get("/api/v1/sigma", tags=["detection"])
def sigma_rules(_: str = Depends(analyst)) -> list[dict]:
    """Индикаторы UEBA в формате Sigma: текст правила либо причина, по которой индикатор не выгружается."""
    return sigma.catalog()


# --- Модель ----------------------------------------------------------------

@app.get("/api/v1/model", tags=["model"])
def model_info(_: str = Depends(analyst)) -> dict:
    if pipeline.model is None:
        return {"ready": False}
    return {"ready": True, **pipeline.model.info(),
            "profiles": sum(1 for b in pipeline.baselines.values() if b["maturity"] == "mature"),
            "peer_profiles": sum(1 for b in pipeline.baselines.values() if b["maturity"] == "peer"),
            "baseline_days": settings.BASELINE_DAYS}


@app.post("/api/v1/model/retrain", tags=["model"])
def model_retrain(_: str = Depends(analyst)) -> dict:
    try:
        return pipeline.train()
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from None


# --- Реагирование ----------------------------------------------------------

class ResponseBody(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    action: Literal["lock", "unlock"]
    case_id: int | None = None


@app.post("/api/v1/response", tags=["response"])
def respond(body: ResponseBody, user: str = Depends(analyst)) -> dict:
    """Действие реагирования: заблокировать или разблокировать УЗ в портале."""
    try:
        r = httpx.post(f"{settings.PORTAL_URL}/internal/users/{body.username}/{body.action}",
                       headers={"X-API-Key": settings.PORTAL_INTERNAL_API_KEY}, timeout=5)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"портал недоступен: {exc.__class__.__name__}") from None
    if r.status_code != 200:
        raise HTTPException(502, f"портал ответил {r.status_code}")
    verb = "заблокирована" if body.action == "lock" else "разблокирована"
    if body.case_id:
        alerts.add_note(body.case_id, user, f"Реагирование: учётная запись {body.username} {verb} в портале.")
    return {"ok": True, "message": f"Учётная запись {body.username} {verb}."}


# --- Симулятор (демо-режим) ------------------------------------------------

def _require_demo() -> None:
    if not settings.DEMO_MODE:
        raise HTTPException(404, "demo mode is disabled")


def _drip(raw_events: list[dict]) -> None:
    """Публиковать события с паузами, чтобы рост риска был виден в консоли вживую."""
    delay = min(0.25, 12 / max(len(raw_events), 1))
    for event in raw_events:
        try:
            bus.publish(TOPIC_RAW, event)
        except BusUnavailable as exc:
            log.error("simulation stopped: %s", exc)
            return
        time.sleep(delay)


@app.get("/api/v1/simulate", tags=["demo"])
def scenarios(_: str = Depends(analyst)) -> list[dict]:
    _require_demo()
    return [{"name": name, **{k: spec[k] for k in ("title", "description", "mitre", "default_user")}}
            for name, spec in behavior.SCENARIOS.items()]


class SimulateBody(BaseModel):
    user: str | None = Field(default=None, max_length=128)


@app.post("/api/v1/simulate/{name}", status_code=202, tags=["demo"])
def simulate(name: str, body: SimulateBody, _: str = Depends(analyst)) -> dict:
    _require_demo()
    rng = random.Random()
    if name == "normal":
        raw_events: list[dict] = []
        base = shifted_now("work")
        for person in rng.sample(org.USERS, k=6):
            raw_events += behavior.normal_session(person, base - timedelta(minutes=rng.uniform(25, 50)), rng)
        raw_events.sort(key=lambda e: e["ts"])
    elif name in behavior.SCENARIOS:
        if body.user and body.user not in org.USERS_BY_NAME:
            raise HTTPException(422, "unknown user")
        spec = behavior.SCENARIOS[name]
        t0 = shifted_now(spec["time"]) - timedelta(minutes=spec["minutes"])
        raw_events = behavior.run_scenario(name, t0, rng, body.user)
    else:
        raise HTTPException(404, "unknown scenario")
    threading.Thread(target=_drip, args=(raw_events,), daemon=True).start()
    return {"events": len(raw_events), "users": sorted({e["username"] for e in raw_events if e["session_id"]})}


@app.post("/api/v1/demo/reset", tags=["demo"])
def demo_reset(_: str = Depends(analyst)) -> dict:
    """Вернуть стенд к состоянию после первичного наполнения (seed)."""
    _require_demo()
    marker = db.meta_get("seed_marker")
    if not marker:
        raise HTTPException(409, "стенд не был наполнен скриптом scripts/seed.py")
    marks = json.loads(marker)
    with pipeline.lock:
        conn = db.get()
        for table in ("events", "alerts", "incidents", "cases", "case_notes", "risk_history"):
            conn.execute(f"DELETE FROM {table} WHERE id>?", (marks.get(table, 0),))
        conn.execute("DELETE FROM notifications WHERE incident_id>?", (marks.get("incidents", 0),))
        conn.commit()
        pipeline.reload()
    if event_index:
        event_index.rewind(int(marks.get("events", 0)))
        index_worker.wake()
    return {"ok": True}


# --- SOC-консоль (статические файлы) --------------------------------------

app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")
