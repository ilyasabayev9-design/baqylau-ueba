"""Оперативное хранилище событий безопасности (SQLite, см. db.py).

По нему конвейер считает признаки сессий. Для поиска и расследований события
дополнительно индексируются в OpenSearch — см. indexer.py (EVENT_INDEX=opensearch).
"""
from __future__ import annotations

import hashlib
import json
import time

from . import db

_COLUMNS = ["ts", "ingested", "source", "category", "action", "outcome", "user", "role", "dept",
            "session", "ip", "device", "country", "city", "res_type", "res_id", "res_name",
            "sensitivity", "bytes", "records", "target_user"]
_SELECT = "id, " + ", ".join(_COLUMNS)
_INSERT = (f"INSERT OR IGNORE INTO events({', '.join(_COLUMNS)}, doc, fp) "
           f"VALUES({', '.join('?' * len(_COLUMNS))}, ?, ?)")


def fingerprint(raw: dict) -> str:
    """Отпечаток сырого события. Шина доставляет «не менее одного раза», а источник
    повторяет отправку после ошибки, поэтому одно и то же событие может прийти дважды;
    уникальный индекс по отпечатку делает запись идемпотентной."""
    canonical = json.dumps(raw, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def insert(row: dict, doc: dict, fp: str | None = None) -> int | None:
    """Сохранить событие (без commit — фиксирует вызывающий код пачкой).
    Возвращает id или None, если событие с таким отпечатком уже есть."""
    conn = db.get()
    cur = conn.execute(_INSERT, [row.get(c) for c in _COLUMNS] + [json.dumps(doc, ensure_ascii=False), fp])
    if cur.rowcount == 0:
        return None
    if row.get("user") and row.get("role"):
        conn.execute(
            "INSERT INTO directory(user, full_name, dept, role, first_seen, last_seen) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(user) DO UPDATE SET full_name=COALESCE(excluded.full_name, full_name), "
            "dept=COALESCE(excluded.dept, dept), role=excluded.role, "
            "last_seen=MAX(last_seen, excluded.last_seen)",
            (row["user"], row.get("full_name"), row.get("dept"), row["role"], row["ts"], row["ts"]))
    return int(cur.lastrowid)


def commit() -> None:
    db.get().commit()


def _rows(sql: str, params: tuple | list = ()) -> list[dict]:
    return [dict(r) for r in db.get().execute(sql, params).fetchall()]


def session_events(session: str, upto_ts: float, upto_id: int) -> list[dict]:
    """События сессии до текущего включительно, в хронологическом порядке."""
    return _rows(f"SELECT {_SELECT} FROM events WHERE session=? AND (ts<? OR (ts=? AND id<=?)) "
                 "ORDER BY ts, id", (session, upto_ts, upto_ts, upto_id))


def failed_logins(user: str, t_from: float, t_to: float) -> int:
    row = db.get().execute(
        "SELECT COUNT(*) AS n FROM events WHERE user=? AND action='login_failed' AND ts BETWEEN ? AND ?",
        (user, t_from, t_to)).fetchone()
    return int(row["n"])


def failed_users_from_ip(ip: str, t_from: float, t_to: float) -> list[str]:
    return [r["user"] for r in _rows(
        "SELECT DISTINCT user FROM events WHERE ip=? AND action='login_failed' AND ts BETWEEN ? AND ?",
        (ip, t_from, t_to))]


def events_between(t_from: float, t_to: float) -> list[dict]:
    return _rows(f"SELECT {_SELECT} FROM events WHERE ts BETWEEN ? AND ? ORDER BY ts, id", (t_from, t_to))


def search(*, user: str | None = None, action: str | None = None, ip: str | None = None,
           session: str | None = None, q: str | None = None, since: float | None = None,
           limit: int = 200) -> list[dict]:
    """Поиск по событиям (threat hunting). Все параметры передаются связанными
    переменными — конкатенации пользовательского ввода в SQL нет."""
    where, params = [], []
    for column, value in (("user", user), ("action", action), ("ip", ip), ("session", session)):
        if value:
            where.append(f"{column}=?")
            params.append(value)
    if since:
        where.append("ts>=?")
        params.append(since)
    if q:
        where.append("doc LIKE ? ESCAPE '\\'")
        params.append("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    sql = f"SELECT {_SELECT} FROM events"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    return _rows(sql, params)


def get_doc(event_id: int) -> dict | None:
    row = db.get().execute("SELECT doc FROM events WHERE id=?", (event_id,)).fetchone()
    return json.loads(row["doc"]) if row else None


# Сессии, по которым уже есть сессионный алерт уровня Medium и выше, в накопительные суммы
# не входят: они учтены в риске отдельно, и аналитик их видит. Окна считают только то, что
# сессионные средства сочли нормой, — именно так выглядит выгрузка малыми порциями.
PERIOD_INDICATORS = ("slow_exfiltration", "daily_volume")
_WINDOW_WHERE = (
    "user=? AND ts>=? AND (ts<? OR (ts=? AND id<=?)) AND session IS NOT NULL AND session NOT IN ("
    "SELECT session FROM alerts WHERE subject_type='user' AND subject_id=? AND session IS NOT NULL "
    f"AND severity!='low' AND indicator NOT IN ({', '.join('?' * len(PERIOD_INDICATORS))}))")


def window_totals(user: str, t_from: float, upto_ts: float, upto_id: int) -> dict:
    """Накопительные показатели пользователя за период [t_from, текущее событие]."""
    row = db.get().execute(
        "SELECT COALESCE(SUM(action='file_download'), 0) AS downloads, "
        "COALESCE(SUM(CASE WHEN action IN ('file_download','students_export') THEN COALESCE(bytes, 0) ELSE 0 END), 0) AS bytes, "
        "COALESCE(SUM(CASE WHEN action!='access_denied' AND sensitivity='confidential' AND outcome='success' "
        "THEN 1 ELSE 0 END), 0) AS sensitive, "
        "COALESCE(SUM(CASE WHEN action!='access_denied' THEN COALESCE(records, 0) ELSE 0 END), 0) AS records, "
        "COALESCE(SUM(action='device_connect'), 0) AS removable, "
        f"COUNT(DISTINCT session) AS sessions FROM events WHERE {_WINDOW_WHERE}",
        (user, t_from, upto_ts, upto_ts, upto_id, user, *PERIOD_INDICATORS)).fetchone()
    return {"downloads": int(row["downloads"]), "mb_out": round(row["bytes"] / 1e6, 3),
            "sensitive": int(row["sensitive"]), "records": int(row["records"]),
            "removable": int(row["removable"]), "sessions": int(row["sessions"])}


def window_sessions(user: str, t_from: float, upto_ts: float, upto_id: int) -> list[str]:
    """Сессии, давшие вклад в накопительные показатели окна."""
    return [r["session"] for r in _rows(
        f"SELECT DISTINCT session FROM events WHERE {_WINDOW_WHERE} AND (action IN ('file_download', 'device_connect') "
        "OR COALESCE(bytes, 0)>0 OR COALESCE(records, 0)>0 OR sensitivity='confidential')",
        (user, t_from, upto_ts, upto_ts, upto_id, user, *PERIOD_INDICATORS))]


def window_events(user: str, t_from: float, t_to: float, limit: int = 300) -> list[dict]:
    """События выгрузки и доступа к данным за период — хронология для накопительного алерта."""
    return _rows(
        f"SELECT {_SELECT} FROM events WHERE user=? AND ts BETWEEN ? AND ? AND (action IN ('file_download', 'device_connect') "
        "OR COALESCE(bytes, 0)>0 OR COALESCE(records, 0)>0 OR sensitivity='confidential') "
        "ORDER BY ts DESC, id DESC LIMIT ?", (user, t_from, t_to, limit))


def daily_totals(user: str, t_from: float, tz_offset: float) -> list[dict]:
    """Показатели пользователя по местным календарным суткам, начиная с t_from."""
    return _rows(
        "SELECT CAST((ts + ?) / 86400 AS INTEGER) AS day, SUM(action='file_download') AS downloads, "
        "SUM(CASE WHEN action!='access_denied' AND sensitivity='confidential' AND outcome='success' THEN 1 ELSE 0 END) "
        "AS sensitive, COUNT(DISTINCT session) AS sessions FROM events "
        "WHERE user=? AND ts>=? AND session IS NOT NULL GROUP BY day ORDER BY day", (tz_offset, user, t_from))


def events_after(event_id: int, limit: int) -> list[dict]:
    """События с id больше заданного вместе с ECS-документом (для индексатора OpenSearch)."""
    return _rows(f"SELECT {_SELECT}, doc FROM events WHERE id>? ORDER BY id LIMIT ?", (event_id, limit))


def max_event_id() -> int:
    return int(db.get().execute("SELECT COALESCE(MAX(id), 0) AS n FROM events").fetchone()["n"])


def count_since(ts: float) -> int:
    return int(db.get().execute("SELECT COUNT(*) AS n FROM events WHERE ts>=?", (ts,)).fetchone()["n"])


def directory() -> dict[str, dict]:
    return {r["user"]: r for r in _rows("SELECT * FROM directory")}


def now() -> float:
    return time.time()
