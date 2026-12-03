"""Хранилище UEBA на SQLite.

В MVP роль OpenSearch (хранение и поиск телеметрии) выполняет таблица `events`:
в колонке `doc` лежит полный ECS-документ, рядом — извлечённые поля для
быстрых выборок. Интерфейс модуля store.py не зависит от движка, поэтому
замена на OpenSearch сводится к новой реализации store.
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from shared import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,              -- время события (epoch), ECS @timestamp
    ingested REAL NOT NULL,        -- время приёма, ECS event.ingested
    source TEXT, category TEXT, action TEXT, outcome TEXT,
    user TEXT, role TEXT, dept TEXT, session TEXT,
    ip TEXT, device TEXT, country TEXT, city TEXT,
    res_type TEXT, res_id TEXT, res_name TEXT, sensitivity TEXT,
    bytes INTEGER, records INTEGER, target_user TEXT,
    doc TEXT NOT NULL,
    fp TEXT                        -- отпечаток сырого события: защита от повторной доставки
);
CREATE INDEX IF NOT EXISTS ix_events_user_ts ON events(user, ts);
CREATE INDEX IF NOT EXISTS ix_events_session ON events(session, ts);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_ip_ts ON events(ip, ts);

CREATE TABLE IF NOT EXISTS directory (
    user TEXT PRIMARY KEY, full_name TEXT, dept TEXT, role TEXT,
    first_seen REAL, last_seen REAL
);

CREATE TABLE IF NOT EXISTS baselines (
    user TEXT PRIMARY KEY, updated REAL NOT NULL, doc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created REAL NOT NULL, updated REAL NOT NULL, event_ts REAL NOT NULL,
    subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
    indicator TEXT NOT NULL, title TEXT NOT NULL, description TEXT,
    severity TEXT NOT NULL, points REAL NOT NULL, score REAL,
    status TEXT NOT NULL DEFAULT 'new',   -- new | ack | closed | false_positive
    count INTEGER NOT NULL DEFAULT 1,
    session TEXT, event_id INTEGER, incident_id INTEGER,
    mitre TEXT, evidence TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_subject ON alerts(subject_type, subject_id, updated);
CREATE INDEX IF NOT EXISTS ix_alerts_created ON alerts(created);

CREATE TABLE IF NOT EXISTS risk_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
    ts REAL NOT NULL, score REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_risk_subject ON risk_history(subject_type, subject_id, ts);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created REAL NOT NULL, updated REAL NOT NULL,
    subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',  -- open | investigating | closed
    risk_peak REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    created REAL NOT NULL, updated REAL NOT NULL, closed REAL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',  -- open | in_progress | closed
    verdict TEXT,                         -- true_positive | false_positive | benign
    assignee TEXT
);

CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL, ts REAL NOT NULL, author TEXT NOT NULL, text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysts (
    username TEXT PRIMARY KEY, full_name TEXT, pw_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS soc_sessions (
    token TEXT PRIMARY KEY, username TEXT NOT NULL, expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created REAL NOT NULL, incident_id INTEGER NOT NULL,
    kind TEXT NOT NULL,            -- opened | escalated
    channel TEXT NOT NULL,         -- webhook | telegram | console
    status TEXT NOT NULL,          -- pending | sent | failed | logged
    attempts INTEGER NOT NULL DEFAULT 0, sent REAL, error TEXT,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notifications_incident ON notifications(incident_id);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

_path: str = str(settings.DATA_DIR / "ueba.db")
_local = threading.local()


def configure(path: str | Path) -> None:
    """Переключить БД (используется тестами и скриптом оценки качества)."""
    global _path
    _path = str(path)


def path() -> str:
    return _path


def get() -> sqlite3.Connection:
    """Соединение текущего потока (SQLite-соединения нельзя делить между потоками)."""
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "path", None) != _path:
        Path(_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        _local.conn, _local.path = conn, _path
    return conn


def init() -> None:
    conn = get()
    conn.executescript(SCHEMA)
    if "fp" not in {r["name"] for r in conn.execute("PRAGMA table_info(events)")}:
        conn.execute("ALTER TABLE events ADD COLUMN fp TEXT")      # база создана прежней версией
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_events_fp ON events(fp) WHERE fp IS NOT NULL")
    conn.commit()


def meta_get(key: str, default: str | None = None) -> str | None:
    row = get().execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def meta_set(key: str, value: str) -> None:
    conn = get()
    conn.execute("INSERT INTO meta(key, value) VALUES(?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
    conn.commit()
