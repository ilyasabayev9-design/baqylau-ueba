"""База данных портала (SQLite) и её первичное наполнение из demo.org."""
from __future__ import annotations

import json
import random
import sqlite3
import threading
from pathlib import Path

from demo import org
from shared import security, settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL, department TEXT NOT NULL,
    role TEXT NOT NULL, pw_hash TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1,
    device TEXT, ip TEXT, home_device TEXT, home_ip TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf TEXT NOT NULL,
    created REAL NOT NULL, expires REAL NOT NULL, ctx TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY, full_name TEXT, grp TEXT, iin TEXT, birth TEXT,
    phone TEXT, email TEXT, gpa REAL, funding TEXT
);
CREATE TABLE IF NOT EXISTS courses (id INTEGER PRIMARY KEY, title TEXT, grp TEXT, teacher TEXT);
CREATE TABLE IF NOT EXISTS grades (
    student_id INTEGER, course_id INTEGER, value INTEGER, PRIMARY KEY (student_id, course_id)
);
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY, title TEXT, category TEXT, sensitivity TEXT, roles TEXT, size INTEGER
);
CREATE TABLE IF NOT EXISTS login_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, ts REAL, ip TEXT, device TEXT, outcome TEXT
);
"""

_path = str(settings.DATA_DIR / "portal.db")
_local = threading.local()


def configure(path: str | Path) -> None:
    global _path
    _path = str(path)


def get() -> sqlite3.Connection:
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "path", None) != _path:
        Path(_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        _local.conn, _local.path = conn, _path
    return conn


def init() -> None:
    """Создать схему и, если база пуста, наполнить её демонстрационными данными."""
    conn = get()
    conn.executescript(SCHEMA)
    if conn.execute("SELECT 1 FROM users LIMIT 1").fetchone():
        conn.commit()
        return
    pw_hash = security.hash_password(org.DEMO_PASSWORD)
    for u in org.USERS:
        conn.execute(
            "INSERT INTO users(id, username, full_name, department, role, pw_hash, device, ip, home_device, home_ip) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (u["id"], u["username"], u["full_name"], u["dept"], u["role"], pw_hash,
             u["device"], u["ip"], u["home_device"], u["home_ip"]))
    for s in org.STUDENTS:
        conn.execute("INSERT INTO students VALUES(?,?,?,?,?,?,?,?,?)",
                     (s["id"], s["full_name"], s["group"], s["iin"], s["birth"], s["phone"],
                      s["email"], s["gpa"], s["funding"]))
    rng = random.Random("grades")
    for c in org.COURSES:
        conn.execute("INSERT INTO courses VALUES(?,?,?,?)", (c["id"], c["title"], c["group"], c["teacher"]))
        for s in org.students_in([c["group"]]):
            conn.execute("INSERT INTO grades VALUES(?,?,?)", (s["id"], c["id"], rng.randint(52, 100)))
    for d in org.DOCUMENTS:
        conn.execute("INSERT INTO documents VALUES(?,?,?,?,?,?)",
                     (d["id"], d["title"], d["category"], d["sensitivity"], json.dumps(d["roles"]), d["size"]))
    conn.commit()
