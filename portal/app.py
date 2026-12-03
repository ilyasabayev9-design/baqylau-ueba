"""UniPortal — учебный портал (система аккаунтов сотрудников университета).

Назначение в стенде — быть реалистичным источником событий безопасности:
вход/выход, просмотр и скачивание документов, работа с персональными данными
студентов, административные действия. Каждое действие попадает в журнал
аудита и отправляется в UEBA.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import secrets
import time
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from demo import org
from demo.timeshift import KINDS, shift_seconds
from shared import security, settings

from . import audit, db, trust
from .events import course_res, doc_res, export_res, make_event, page_res, student_res

BASE = Path(__file__).parent
COOKIE = "portal_session"
DEVICE_COOKIE = "portal_device"
SESSION_HOURS = 8

PLACES = {
    "office": "Рабочее место в кампусе (привычное)",
    "home": "Домашний ноутбук сотрудника",
    "unknown_kz": "Неизвестное устройство, другой город (Астана)",
    "unknown_abroad": "Неизвестное устройство, зарубежный адрес",
}
MESSAGES = {
    "grade": "Оценка сохранена.",
    "role": "Роль пользователя изменена.",
    "reset": "Пароль сброшен на временный (демо-пароль стенда).",
    "created": "Учётная запись создана с временным паролем.",
    "locked": "Учётная запись заблокирована.",
    "unlocked": "Учётная запись разблокирована.",
    "exists": "Пользователь с таким логином уже существует.",
    "invalid": "Проверьте введённые данные.",
}
_DUMMY_HASH = security.hash_password("dummy-password-for-constant-time")


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init()
    yield


app = FastAPI(title="UniPortal", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")
templates.env.filters["size"] = lambda n: f"{n / 1_048_576:.1f} МБ" if n >= 1_048_576 else f"{n / 1024:.0f} КБ"
templates.env.filters["dt"] = lambda ts: datetime.fromtimestamp(ts, settings.TZ).strftime("%d.%m.%Y %H:%M")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for key, value in security.SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    response.headers.setdefault("Cache-Control", "no-cache" if request.url.path.startswith("/static/") else "no-store")
    return response


# --- Сессии и контекст -----------------------------------------------------

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def current(request: Request) -> dict | None:
    """Текущая сессия: данные пользователя + контекст входа (IP, устройство, сдвиг времени)."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    row = db.get().execute(
        "SELECT s.csrf, s.ctx, u.id, u.username, u.full_name, u.department, u.role FROM sessions s "
        "JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>? AND u.is_active=1",
        (_hash(token), time.time())).fetchone()
    if row is None:
        return None
    sess = dict(row)
    sess["ctx"] = json.loads(sess["ctx"])
    sess["dept"] = sess["department"]
    return sess


def _browser_id(request: Request) -> str:
    value = request.cookies.get(DEVICE_COOKIE, "")
    return value if re.fullmatch(r"[0-9a-f]{16}", value) else secrets.token_hex(8)


def build_ctx(request: Request, user, place: str, when: str, browser: str) -> dict:
    """Контекст входа. В демо-режиме IP, устройство и время события имитируются
    (на одном ноутбуке иначе не показать «вход из другой страны ночью»)."""
    ua = request.headers.get("user-agent", "")[:300]
    if not settings.DEMO_MODE:
        return {"ip": request.client.host if request.client else None,
                "device": f"BR-{browser[:10].upper()}", "shift": 0, "ua": ua, "sid": secrets.token_hex(12)}
    n = int(browser[:4], 16)
    if place == "home":
        device, ip = (user["home_device"], user["home_ip"]) if user else ("NB-000", "198.51.100.250")
    elif place == "unknown_kz":
        device, ip = f"LAPTOP-{browser[:6].upper()}", f"192.0.2.{2 + n % 250}"
    elif place == "unknown_abroad":
        device, ip = f"DESKTOP-{browser[:6].upper()}", f"203.0.113.{2 + n % 250}"
    else:
        place = "office"
        device, ip = (user["device"], user["ip"]) if user else ("WS-000", "10.10.9.99")
    when = when if when in KINDS else "work"
    return {"ip": ip, "device": device or "WS-000", "shift": shift_seconds(when), "ua": ua,
            "sid": secrets.token_hex(12), "place": place, "when": when}


def event_time(ctx: dict) -> datetime:
    return datetime.now(settings.TZ) + timedelta(seconds=ctx.get("shift", 0))


def emit(sess: dict, action: str, res: dict | None = None, *, outcome: str = "success",
         target: str | None = None, details: dict | None = None, in_session: bool = True) -> None:
    ctx = sess["ctx"]
    audit.emit(make_event(sess, event_time(ctx), action, session=ctx["sid"] if in_session else None,
                          ip=ctx["ip"], device=ctx["device"], outcome=outcome, res=res, target=target,
                          details=details, ua=ctx["ua"]))


def render(request: Request, name: str, sess: dict | None = None, status: int = 200, **context):
    nav = []
    if sess:
        nav = [("/home", "Главная")]
        if sess["role"] in ("teacher", "admin"):
            nav.append(("/journal", "Журнал оценок"))
        if sess["role"] in org.STUDENT_ROLES:
            nav.append(("/students", "Студенты"))
        nav.append(("/documents", "Документы"))
        if sess["role"] == "admin":
            nav.append(("/admin/users", "Администрирование"))
        nav.append(("/profile", "Профиль"))
    context.update(
        sess=sess, nav=nav, path=request.url.path, csrf=sess["csrf"] if sess else "",
        demo=settings.DEMO_MODE, roles=org.ROLES, places=PLACES, kinds=KINDS,
        message=MESSAGES.get(request.query_params.get("m", "")),
        event_clock=event_time(sess["ctx"]).strftime("%d.%m %H:%M") if sess else None)
    return templates.TemplateResponse(request, name, context, status_code=status)


def need(request: Request):
    """Требует входа. Возвращает (сессия, None) либо (None, редирект на /login).

    Здесь же исполняется решение адаптивного доступа: при критическом риске сессия
    завершается, при высоком — помечается ограниченной (см. portal/trust.py).
    """
    sess = current(request)
    if sess is None:
        return None, RedirectResponse("/login", status_code=303)
    verdict = trust.decision(sess["username"])
    if verdict["mode"] == "deny":
        emit(sess, "session_terminated", outcome="failure",
             details={"reason": "risk_policy", "risk": verdict["risk"], "level": verdict["level"]})
        conn = db.get()
        conn.execute("DELETE FROM sessions WHERE user_id=?", (sess["id"],))
        conn.commit()
        response = RedirectResponse("/login?blocked=1", status_code=303)
        response.delete_cookie(COOKIE)
        return None, response
    sess["restricted"] = verdict["mode"] == "restrict"
    return sess, None


def restricted(request: Request, sess: dict, res: dict | None = None):
    """Отказ в действии, недоступном в ограниченном режиме. Возвращает ответ либо None, если режим обычный."""
    if not sess.get("restricted"):
        return None
    res = dict(res) if res else page_res(request.url.path)
    res.pop("bytes", None)
    res.pop("records", None)
    emit(sess, "access_restricted", res, outcome="failure", details={"reason": "risk_policy"})
    return render(request, "restricted.html", sess, status=403)


def denied(request: Request, sess: dict, res: dict | None = None):
    res = dict(res) if res else page_res(request.url.path)
    res.pop("bytes", None)
    res.pop("records", None)
    emit(sess, "access_denied", res, outcome="failure")
    return render(request, "denied.html", sess, status=403)


def check_csrf(sess: dict, token: str) -> None:
    if not security.same(sess["csrf"], token):
        raise HTTPException(403, "CSRF token mismatch")


def doc_allowed(sess: dict, doc) -> bool:
    return sess["role"] in json.loads(doc["roles"])


# --- Вход / выход ----------------------------------------------------------

@app.get("/")
def root(request: Request):
    return RedirectResponse("/home" if current(request) else "/login", status_code=303)


@app.get("/login")
def login_form(request: Request):
    if current(request):
        return RedirectResponse("/home", status_code=303)
    accounts = [dict(r) for r in db.get().execute(
        "SELECT username, full_name, department, role FROM users WHERE is_active=1 ORDER BY id")] \
        if settings.DEMO_MODE else []
    return render(request, "login.html", accounts=accounts, demo_password=org.DEMO_PASSWORD,
                  place="office", when="work", blocked=request.query_params.get("blocked") == "1")


@app.post("/login")
def login(request: Request, username: str = Form(..., max_length=128), password: str = Form(..., max_length=200),
          place: str = Form("office"), when: str = Form("work")):
    conn = db.get()
    typed = re.sub(r"[^a-z0-9._@-]", "?", username.strip().lower())[:64] or "unknown"
    user = conn.execute("SELECT * FROM users WHERE username=?", (typed,)).fetchone()
    browser = _browser_id(request)
    ctx = build_ctx(request, user, place, when, browser)
    # Проверка выполняется всегда — и для несуществующих логинов — чтобы время ответа
    # не выдавало, существует ли учётная запись.
    valid = security.verify_password(password, user["pw_hash"] if user else _DUMMY_HASH)
    ok = bool(user) and valid and bool(user["is_active"])
    actor = ({"username": user["username"], "full_name": user["full_name"], "role": user["role"],
              "dept": user["department"]} if user else {"username": typed})
    conn.execute("INSERT INTO login_log(username, ts, ip, device, outcome) VALUES(?,?,?,?,?)",
                 (typed, event_time(ctx).timestamp(), ctx["ip"], ctx["device"], "success" if ok else "failure"))
    if not ok:
        conn.commit()
        reason = "account_locked" if user and valid and not user["is_active"] else "bad_credentials"
        audit.emit(make_event(actor, event_time(ctx), "login_failed", session=None, ip=ctx["ip"],
                              device=ctx["device"], outcome="failure", ua=ctx["ua"], details={"reason": reason}))
        accounts = [dict(r) for r in conn.execute(
            "SELECT username, full_name, department, role FROM users WHERE is_active=1 ORDER BY id")] \
            if settings.DEMO_MODE else []
        response = render(request, "login.html", status=401, accounts=accounts, error=True,
                          demo_password=org.DEMO_PASSWORD, place=place, when=when, username=typed)
        response.set_cookie(DEVICE_COOKIE, browser, max_age=365 * 86400, httponly=True, samesite="lax")
        return response
    verdict = trust.decision(user["username"])
    if verdict["mode"] == "deny":
        # Пароль верный, но риск учётной записи критический: вход не выполняется.
        conn.commit()
        audit.emit(make_event(actor, event_time(ctx), "access_blocked", session=None, ip=ctx["ip"],
                              device=ctx["device"], outcome="failure", ua=ctx["ua"],
                              details={"reason": "risk_policy", "risk": verdict["risk"], "level": verdict["level"]}))
        accounts = [dict(r) for r in conn.execute(
            "SELECT username, full_name, department, role FROM users WHERE is_active=1 ORDER BY id")] \
            if settings.DEMO_MODE else []
        response = render(request, "login.html", status=403, accounts=accounts, blocked=True,
                          demo_password=org.DEMO_PASSWORD, place=place, when=when, username=typed)
        response.set_cookie(DEVICE_COOKIE, browser, max_age=365 * 86400, httponly=True, samesite="lax")
        return response
    token = security.new_token()
    now = time.time()
    conn.execute("DELETE FROM sessions WHERE expires<?", (now,))
    conn.execute("INSERT INTO sessions(token, user_id, csrf, created, expires, ctx) VALUES(?,?,?,?,?,?)",
                 (_hash(token), user["id"], security.new_token(), now, now + SESSION_HOURS * 3600,
                  json.dumps(ctx)))
    conn.commit()
    audit.emit(make_event(actor, event_time(ctx), "login_success", session=ctx["sid"], ip=ctx["ip"],
                          device=ctx["device"], ua=ctx["ua"]))
    response = RedirectResponse("/home", status_code=303)
    response.set_cookie(COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True, samesite="lax")
    response.set_cookie(DEVICE_COOKIE, browser, max_age=365 * 86400, httponly=True, samesite="lax")
    return response


@app.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    sess = current(request)
    if sess:
        check_csrf(sess, csrf)
        emit(sess, "logout")
        conn = db.get()
        conn.execute("DELETE FROM sessions WHERE token=?", (_hash(request.cookies[COOKIE]),))
        conn.commit()
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(COOKIE)
    return response


# --- Главная и профиль -----------------------------------------------------

@app.get("/home")
def home(request: Request):
    sess, redirect = need(request)
    if redirect:
        return redirect
    conn = db.get()
    emit(sess, "page_view", page_res("/home"))
    logins = conn.execute("SELECT * FROM login_log WHERE username=? ORDER BY id DESC LIMIT 6",
                          (sess["username"],)).fetchall()
    stats = {
        "courses": conn.execute("SELECT COUNT(*) FROM courses WHERE teacher=?", (sess["username"],)).fetchone()[0],
        "documents": sum(1 for d in conn.execute("SELECT roles FROM documents") if sess["role"] in json.loads(d["roles"])),
        "students": len(org.students_in(_groups(sess))),
    }
    return render(request, "home.html", sess, logins=logins, stats=stats)


@app.get("/profile")
def profile(request: Request):
    sess, redirect = need(request)
    if redirect:
        return redirect
    emit(sess, "page_view", page_res("/profile"))
    logins = db.get().execute("SELECT * FROM login_log WHERE username=? ORDER BY id DESC LIMIT 15",
                              (sess["username"],)).fetchall()
    return render(request, "profile.html", sess, logins=logins)


# --- Журнал оценок ---------------------------------------------------------

def _groups(sess: dict) -> list[str]:
    if sess["role"] == "teacher":
        return [r["grp"] for r in db.get().execute("SELECT DISTINCT grp FROM courses WHERE teacher=?",
                                                   (sess["username"],))]
    return list(org.GROUPS) if sess["role"] in org.STUDENT_ROLES else []


@app.get("/journal")
def journal(request: Request):
    sess, redirect = need(request)
    if redirect:
        return redirect
    if sess["role"] not in ("teacher", "admin"):
        return denied(request, sess)
    emit(sess, "page_view", page_res("/journal"))
    conn = db.get()
    if sess["role"] == "admin":
        courses = conn.execute("SELECT * FROM courses ORDER BY title").fetchall()
    else:
        courses = conn.execute("SELECT * FROM courses WHERE teacher=? ORDER BY title", (sess["username"],)).fetchall()
    return render(request, "journal.html", sess, courses=courses)


def _course(sess: dict, course_id: int):
    course = db.get().execute("SELECT * FROM courses WHERE id=?", (course_id,)).fetchone()
    if course is None:
        raise HTTPException(404)
    allowed = sess["role"] == "admin" or (sess["role"] == "teacher" and course["teacher"] == sess["username"])
    return course, allowed


@app.get("/journal/{course_id}")
def course_page(request: Request, course_id: int):
    sess, redirect = need(request)
    if redirect:
        return redirect
    course, allowed = _course(sess, course_id)
    res = course_res(course["id"], course["title"], course["grp"])
    if not allowed:
        return denied(request, sess, res)
    emit(sess, "page_view", page_res(f"/journal/{course_id}"))
    rows = db.get().execute(
        "SELECT s.id, s.full_name, g.value FROM students s JOIN grades g ON g.student_id=s.id "
        "WHERE g.course_id=? ORDER BY s.full_name", (course_id,)).fetchall()
    return render(request, "course.html", sess, course=course, rows=rows)


@app.post("/journal/{course_id}/grade")
def grade(request: Request, course_id: int, student_id: int = Form(...), value: int = Form(...),
          csrf: str = Form("")):
    sess, redirect = need(request)
    if redirect:
        return redirect
    check_csrf(sess, csrf)
    course, allowed = _course(sess, course_id)
    res = course_res(course["id"], course["title"], course["grp"])
    if blocked := restricted(request, sess, res):
        return blocked
    if not allowed:
        return denied(request, sess, res)
    if not 0 <= value <= 100:
        return RedirectResponse(f"/journal/{course_id}?m=invalid", status_code=303)
    conn = db.get()
    conn.execute("UPDATE grades SET value=? WHERE course_id=? AND student_id=?", (value, course_id, student_id))
    conn.commit()
    emit(sess, "grade_update", res, details={"student_id": student_id})
    return RedirectResponse(f"/journal/{course_id}?m=grade", status_code=303)


# --- Студенты --------------------------------------------------------------

@app.get("/students")
def students(request: Request, group: str = "", q: str = ""):
    sess, redirect = need(request)
    if redirect:
        return redirect
    groups = _groups(sess)
    if not groups:
        return denied(request, sess)
    emit(sess, "page_view", page_res("/students"))
    selected = group if group in groups else ""
    sql = f"SELECT * FROM students WHERE grp IN ({','.join('?' * len(groups))})"
    params: list = list(groups)
    if selected:
        sql += " AND grp=?"
        params.append(selected)
    if q:
        sql += " AND full_name LIKE ?"
        params.append(f"%{q[:50]}%")
    rows = db.get().execute(sql + " ORDER BY grp, full_name", params).fetchall()
    return render(request, "students.html", sess, rows=rows, groups=groups, selected=selected, q=q[:50],
                  can_export=sess["role"] in org.EXPORT_ROLES)


@app.get("/students/export")
def students_export(request: Request, group: str = ""):
    sess, redirect = need(request)
    if redirect:
        return redirect
    if sess["role"] not in org.EXPORT_ROLES:
        return denied(request, sess, export_res(group or None, 0))
    if blocked := restricted(request, sess, export_res(group or None, 0)):
        return blocked
    conn = db.get()
    selected = group if group in org.GROUPS else ""
    rows = conn.execute("SELECT * FROM students" + (" WHERE grp=?" if selected else "") + " ORDER BY grp, full_name",
                        (selected,) if selected else ()).fetchall()
    emit(sess, "students_export", export_res(selected or None, len(rows)))
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(["ID", "ФИО", "Группа", "ИИН", "Дата рождения", "Телефон", "E-mail", "GPA", "Финансирование"])
    for r in rows:
        writer.writerow([r["id"], r["full_name"], r["grp"], r["iin"], r["birth"], r["phone"], r["email"],
                         r["gpa"], r["funding"]])
    name = f"students_{selected or 'all'}.csv"
    return Response("﻿" + buffer.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})


@app.get("/students/{student_id}")
def student_card(request: Request, student_id: int):
    sess, redirect = need(request)
    if redirect:
        return redirect
    conn = db.get()
    student = conn.execute("SELECT * FROM students WHERE id=?", (student_id,)).fetchone()
    if student is None:
        raise HTTPException(404)
    if student["grp"] not in _groups(sess):
        return denied(request, sess, student_res(student))
    emit(sess, "student_view", student_res(student))
    grades = conn.execute("SELECT c.title, g.value FROM grades g JOIN courses c ON c.id=g.course_id "
                          "WHERE g.student_id=? ORDER BY c.title", (student_id,)).fetchall()
    return render(request, "student.html", sess, student=student, grades=grades)


# --- Документы -------------------------------------------------------------

def _doc_body(doc) -> str:
    return (f"{doc['title']}\nКатегория: {doc['category']}\nГриф: {doc['sensitivity']}\n\n"
            "Демонстрационный документ стенда UEBA. Содержимое условное;\n"
            f"заявленный размер оригинала — {doc['size']} байт.\n")


@app.get("/documents")
def documents(request: Request):
    sess, redirect = need(request)
    if redirect:
        return redirect
    emit(sess, "page_view", page_res("/documents"))
    categories: dict[str, list] = {}
    for d in db.get().execute("SELECT * FROM documents ORDER BY id"):
        item = dict(d)
        item["allowed"] = doc_allowed(sess, d)
        categories.setdefault(d["category"], []).append(item)
    return render(request, "documents.html", sess, categories=categories)


@app.post("/documents/download-all")
def download_all(request: Request, csrf: str = Form(""), category: str = Form("")):
    sess, redirect = need(request)
    if redirect:
        return redirect
    check_csrf(sess, csrf)
    if blocked := restricted(request, sess):
        return blocked
    docs = [d for d in db.get().execute("SELECT * FROM documents ORDER BY id")
            if doc_allowed(sess, d) and (not category or d["category"] == category)]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for d in docs:
            emit(sess, "file_download", doc_res(d), details={"bulk": True})
            archive.writestr(f"{d['id']:02d}_{d['title']}.txt", _doc_body(d))
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": "attachment; filename=documents.zip"})


@app.get("/documents/{doc_id}")
def document(request: Request, doc_id: int):
    sess, redirect = need(request)
    if redirect:
        return redirect
    doc = db.get().execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    if doc is None:
        raise HTTPException(404)
    if not doc_allowed(sess, doc):
        return denied(request, sess, doc_res(doc))
    if doc["sensitivity"] == "confidential" and (blocked := restricted(request, sess, doc_res(doc))):
        return blocked
    emit(sess, "file_view", doc_res(doc))
    return render(request, "document.html", sess, doc=doc, body=_doc_body(doc))


@app.get("/documents/{doc_id}/download")
def document_download(request: Request, doc_id: int):
    sess, redirect = need(request)
    if redirect:
        return redirect
    doc = db.get().execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    if doc is None:
        raise HTTPException(404)
    if not doc_allowed(sess, doc):
        return denied(request, sess, doc_res(doc))
    if blocked := restricted(request, sess, doc_res(doc)):
        return blocked
    emit(sess, "file_download", doc_res(doc))
    return Response(_doc_body(doc), media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(doc['title'])}.txt"})


# --- Администрирование -----------------------------------------------------

def _admin(request: Request):
    sess, redirect = need(request)
    if redirect:
        return None, redirect
    if sess["role"] != "admin":
        return None, denied(request, sess)
    if request.method != "GET" and (blocked := restricted(request, sess)):
        return None, blocked        # в ограниченном режиме администратор не меняет учётные записи
    return sess, None


@app.get("/admin/users")
def admin_users(request: Request):
    sess, stop = _admin(request)
    if stop:
        return stop
    emit(sess, "page_view", page_res("/admin/users"))
    users = db.get().execute("SELECT * FROM users ORDER BY department, full_name").fetchall()
    return render(request, "admin.html", sess, users=users, departments=sorted({u["dept"] for u in org.USERS}))


def _target(user_id: int):
    user = db.get().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if user is None:
        raise HTTPException(404)
    return user


@app.post("/admin/users/{user_id}/role")
def admin_role(request: Request, user_id: int, role: str = Form(...), csrf: str = Form("")):
    sess, stop = _admin(request)
    if stop:
        return stop
    check_csrf(sess, csrf)
    target = _target(user_id)
    if role not in org.ROLES:
        return RedirectResponse("/admin/users?m=invalid", status_code=303)
    conn = db.get()
    conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
    conn.commit()
    emit(sess, "role_change", page_res("/admin/users"), target=target["username"],
         details={"old_role": target["role"], "new_role": role})
    return RedirectResponse("/admin/users?m=role", status_code=303)


@app.post("/admin/users/{user_id}/reset")
def admin_reset(request: Request, user_id: int, csrf: str = Form("")):
    sess, stop = _admin(request)
    if stop:
        return stop
    check_csrf(sess, csrf)
    target = _target(user_id)
    conn = db.get()
    conn.execute("UPDATE users SET pw_hash=? WHERE id=?", (security.hash_password(org.DEMO_PASSWORD), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.commit()
    emit(sess, "password_reset", page_res("/admin/users"), target=target["username"])
    return RedirectResponse("/admin/users?m=reset", status_code=303)


@app.post("/admin/users/{user_id}/active")
def admin_active(request: Request, user_id: int, active: int = Form(...), csrf: str = Form("")):
    sess, stop = _admin(request)
    if stop:
        return stop
    check_csrf(sess, csrf)
    target = _target(user_id)
    _set_active(target["username"], bool(active))
    emit(sess, "account_unlocked" if active else "account_locked", page_res("/admin/users"),
         target=target["username"])
    return RedirectResponse(f"/admin/users?m={'unlocked' if active else 'locked'}", status_code=303)


@app.post("/admin/users")
def admin_create(request: Request, username: str = Form(..., max_length=64), full_name: str = Form(..., max_length=120),
                 department: str = Form(..., max_length=80), role: str = Form(...), csrf: str = Form("")):
    sess, stop = _admin(request)
    if stop:
        return stop
    check_csrf(sess, csrf)
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9._-]{3,64}", username) or role not in org.ROLES or not full_name.strip():
        return RedirectResponse("/admin/users?m=invalid", status_code=303)
    conn = db.get()
    if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        return RedirectResponse("/admin/users?m=exists", status_code=303)
    n = conn.execute("SELECT COALESCE(MAX(id), 0) + 1 FROM users").fetchone()[0]
    conn.execute(
        "INSERT INTO users(username, full_name, department, role, pw_hash, device, ip, home_device, home_ip) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (username, full_name.strip(), department.strip(), role, security.hash_password(org.DEMO_PASSWORD),
         f"WS-{100 + n}", f"10.10.8.{20 + n % 200}", f"NB-{500 + n}", f"198.51.100.{10 + n % 200}"))
    conn.commit()
    emit(sess, "user_create", page_res("/admin/users"), target=username, details={"new_role": role})
    return RedirectResponse("/admin/users?m=created", status_code=303)


# --- Внутренний API для реагирования (вызывает UEBA) -----------------------

def _set_active(username: str, active: bool) -> bool:
    conn = db.get()
    user = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if user is None:
        return False
    conn.execute("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, user["id"]))
    if not active:
        conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
    conn.commit()
    return True


@app.post("/internal/users/{username}/{action}")
def internal_lock(username: str, action: str, x_api_key: str | None = Header(default=None)):
    """Блокировка/разблокировка УЗ по команде UEBA. Активные сессии завершаются."""
    if not security.same(x_api_key, settings.PORTAL_INTERNAL_API_KEY):
        raise HTTPException(401, "invalid API key")
    if action not in ("lock", "unlock"):
        raise HTTPException(404)
    if not _set_active(username, action == "unlock"):
        raise HTTPException(404, "user not found")
    audit.emit(make_event({"username": "ueba-response"}, datetime.now(settings.TZ),
                          "account_locked" if action == "lock" else "account_unlocked",
                          session=None, ip=None, device=None, target=username, ua="ueba"))
    return {"ok": True}
