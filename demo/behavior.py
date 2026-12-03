"""Генератор событий портала: нормальное поведение сотрудников и сценарии атак.

События выдаются в «сыром» формате журнала аудита портала — в том же, который
портал отправляет в UEBA при реальной работе. Нормализация в ECS выполняется
уже на стороне UEBA.
"""
from __future__ import annotations

import random
from datetime import date, datetime, time, timedelta

from shared.settings import TZ

from portal import events as events_fmt
from portal.events import UA_BROWSER, doc_res, export_res, make_event, page_res, student_res

from . import org

UA_SCRIPT = "python-requests/2.32.3"


def new_sid(rng: random.Random) -> str:
    return f"{rng.getrandbits(96):024x}"


def course_res(c: dict) -> dict:
    return events_fmt.course_res(c["id"], c["title"], c["group"])


class Session:
    """Построитель последовательности событий одной пользовательской сессии."""

    def __init__(self, user: dict, start: datetime, rng: random.Random, *, ip: str | None = None,
                 device: str | None = None, ua: str = UA_BROWSER, role: str | None = None):
        self.user, self.t, self.rng = user, start, rng
        self.ip = ip or user["ip"]
        self.device = device or user["device"]
        self.ua, self.role = ua, role
        self.sid: str | None = None
        self.events: list[dict] = []

    def wait(self, lo: float, hi: float) -> "Session":
        self.t += timedelta(seconds=self.rng.uniform(lo, hi))
        return self

    def add(self, action: str, res: dict | None = None, *, outcome: str = "success",
            target: str | None = None, details: dict | None = None, in_session: bool = True) -> "Session":
        self.events.append(make_event(
            self.user, self.t, action, session=self.sid if in_session else None, ip=self.ip,
            device=self.device, outcome=outcome, res=res, target=target, details=details,
            ua=self.ua, role=self.role))
        return self

    def login(self, fails: int = 0, gap: tuple[float, float] = (4, 15)) -> "Session":
        for _ in range(fails):
            self.add("login_failed", outcome="failure", in_session=False)
            self.wait(*gap)
        self.sid = new_sid(self.rng)
        return self.add("login_success")

    def denied(self, path: str, res: dict | None = None) -> "Session":
        res = dict(res) if res else page_res(path)
        res.pop("bytes", None)
        res.pop("records", None)
        return self.add("access_denied", res, outcome="failure")


# --- Нормальное поведение --------------------------------------------------

_WEIGHTS = {
    "teacher": [("page", 30), ("grade", 30), ("student", 14), ("fview", 17), ("fdl", 8), ("denied", 1)],
    "dean_office": [("page", 24), ("student", 38), ("fview", 21), ("fdl", 8), ("export", 8), ("denied", 1)],
    "registrar": [("page", 20), ("student", 46), ("export", 10), ("fview", 17), ("fdl", 6), ("denied", 1)],
    "accountant": [("page", 25), ("fview", 46), ("fdl", 28), ("denied", 1)],
    "hr": [("page", 30), ("fview", 49), ("fdl", 20), ("denied", 1)],
    "admin": [("page", 47), ("pwreset", 12), ("ucreate", 2), ("rolechg", 2), ("fview", 26), ("fdl", 10), ("denied", 1)],
}


def pages_for(role: str) -> list[str]:
    pages = ["/home", "/documents", "/profile"]
    if role == "teacher":
        pages.append("/journal")
    if role in org.STUDENT_ROLES:
        pages.append("/students")
    if role == "admin":
        pages.append("/admin/users")
    return pages


def _pick_doc(user: dict, rng: random.Random) -> dict:
    if rng.random() < 0.85:
        return rng.choice(org.favourites(user["username"]))
    return rng.choice(org.docs_for(user["role"]))


def _normal_action(s: Session) -> None:
    user, rng = s.user, s.rng
    kinds, weights = zip(*_WEIGHTS[user["role"]])
    kind = rng.choices(kinds, weights)[0]
    if kind == "page":
        s.add("page_view", page_res(rng.choice(pages_for(user["role"]))))
    elif kind == "grade":
        course = rng.choice(org.courses_of(user["username"]))
        student = rng.choice(org.students_in([course["group"]]))
        s.add("grade_update", course_res(course), details={"student_id": student["id"]})
    elif kind == "student":
        s.add("student_view", student_res(rng.choice(org.students_in(org.groups_for(user)))))
    elif kind == "export":
        if user["role"] == "registrar" and rng.random() < 0.1:
            s.add("students_export", export_res(None, len(org.STUDENTS)))
        else:
            s.add("students_export", export_res(rng.choice(org.GROUPS), 25))
    elif kind == "fview":
        s.add("file_view", doc_res(_pick_doc(user, rng)))
    elif kind == "fdl":
        s.add("file_download", doc_res(_pick_doc(user, rng)))
    elif kind == "pwreset":
        s.add("password_reset", page_res("/admin/users"), target=rng.choice(org.USERS)["username"])
    elif kind == "ucreate":
        s.add("user_create", page_res("/admin/users"), target=f"new.user{rng.randint(10, 99)}")
    elif kind == "rolechg":
        target = rng.choice([u for u in org.USERS if u["role"] != "admin"])
        s.add("role_change", page_res("/admin/users"), target=target["username"],
              details={"old_role": target["role"], "new_role": rng.choice(["teacher", "dean_office"])})
    elif kind == "denied":
        forbidden = [d for d in org.DOCUMENTS if user["role"] not in d["roles"]]
        if forbidden:
            s.denied("", doc_res(rng.choice(forbidden)))
        else:
            s.add("page_view", page_res("/home"))


def normal_session(user: dict, start: datetime, rng: random.Random, *, remote: bool = False) -> list[dict]:
    """Обычная рабочая сессия сотрудника: вход, 4–18 действий, выход."""
    s = Session(user, start, rng,
                ip=user["home_ip"] if remote else user["ip"],
                device=user["home_device"] if remote else user["device"])
    r = rng.random()
    s.login(fails=1 if r < 0.07 else 2 if r < 0.08 else 0)
    for _ in range(rng.randint(4, 18)):
        s.wait(6, 95)
        _normal_action(s)
    if rng.random() < 0.8:
        s.wait(5, 60).add("logout")
    return s.events


def _at(day: date, hour: float) -> datetime:
    return datetime.combine(day, time(), tzinfo=TZ) + timedelta(hours=hour)


def _day(user: dict, day: date, rng: random.Random) -> list[dict]:
    events: list[dict] = []
    can_remote = user["remote_ratio"] > 0
    if day.weekday() >= 5:
        if rng.random() < 0.03:
            events += normal_session(user, _at(day, rng.uniform(11, 16)), rng, remote=can_remote)
        return events
    if rng.random() < 0.04:  # отпуск, больничный, командировка
        return events
    remote = rng.random() < user["remote_ratio"]
    n = max(1, user["sessions"] + rng.choice([-1, 0, 0, 1]))
    starts = [user["work_start"] + rng.uniform(0, 0.6)]
    starts += [rng.uniform(user["work_start"] + 1, user["work_end"] - 0.5) for _ in range(n - 1)]
    for hour in sorted(starts):
        events += normal_session(user, _at(day, hour), rng, remote=remote)
    if rng.random() < 0.04:  # изредка задерживается или дорабатывает из дома
        events += normal_session(user, _at(day, rng.uniform(19, 21.5)), rng, remote=can_remote)
    return events


def history(until: datetime, days: int, rng: random.Random, users: list[dict] | None = None) -> list[dict]:
    """Журнал нормальной активности за `days` суток, заканчивающийся моментом `until`."""
    users = users or org.USERS
    first = (until - timedelta(days=days)).date()
    events: list[dict] = []
    for offset in range(days + 1):
        day = first + timedelta(days=offset)
        for user in users:
            events += _day(user, day, rng)
    limit = until.isoformat(timespec="milliseconds")
    events = [e for e in events if e["ts"] <= limit]
    events.sort(key=lambda e: e["ts"])
    return events


# --- Сценарии атак ---------------------------------------------------------

def account_takeover(victim: dict, t0: datetime, rng: random.Random) -> list[dict]:
    """Компрометация УЗ: подбор пароля, вход с неизвестного устройства из-за рубежа,
    разведка и выгрузка доступных данных. MITRE: T1110, T1078, T1087, T1213."""
    s = Session(victim, t0, rng, ip=f"203.0.113.{rng.randint(2, 250)}",
                device=f"DESKTOP-{rng.getrandbits(24):06X}")
    s.login(fails=5, gap=(6, 18))
    role = victim["role"]
    s.wait(3, 8).add("page_view", page_res("/home"))
    for path in ("/admin/users", "/admin/users"):
        s.wait(3, 9)
        if role == "admin":
            s.add("page_view", page_res(path))
        else:
            s.denied(path)
    allowed = org.docs_for(role)
    confidential = [d for d in allowed if d["sensitivity"] == "confidential"]
    forbidden = [d for d in org.DOCUMENTS if role not in d["roles"]]
    for d in rng.sample(forbidden, k=min(3, len(forbidden))):
        s.wait(3, 8).denied("", doc_res(d))
    if role in org.STUDENT_ROLES:
        s.wait(3, 8).add("page_view", page_res("/students"))
        for st in rng.sample(org.students_in(org.groups_for(victim)), k=6):
            s.wait(2, 6).add("student_view", student_res(st))
    for d in rng.sample(confidential, k=min(5, len(confidential))):
        s.wait(3, 8).add("file_view", doc_res(d))
    for d in rng.sample(allowed, k=min(8, len(allowed))):
        s.wait(2, 6).add("file_download", doc_res(d))
    return s.events


def insider_exfiltration(user: dict, t0: datetime, rng: random.Random) -> list[dict]:
    """Инсайдер: с привычного устройства в рабочее время скриптом выгружает все
    доступные документы и полный реестр студентов. MITRE: T1213, T1020."""
    s = Session(user, t0, rng, ua=UA_SCRIPT)
    s.login()
    s.wait(5, 15).add("page_view", page_res("/documents"))
    docs = org.docs_for(user["role"])
    rng.shuffle(docs)
    for d in docs[:45]:
        s.wait(2, 6).add("file_download", doc_res(d))
    forbidden = [d for d in org.DOCUMENTS if user["role"] not in d["roles"]]
    for d in rng.sample(forbidden, k=min(4, len(forbidden))):
        s.wait(2, 5).denied("", doc_res(d))
    if user["role"] in org.EXPORT_ROLES:
        s.wait(4, 10).add("students_export", export_res(None, len(org.STUDENTS)))
    else:
        s.wait(4, 10).denied("/students/export")
    s.wait(5, 15).add("logout")
    return s.events


def stealthy_exfiltration(user: dict, t0: datetime, rng: random.Random) -> list[dict]:
    """«Low and slow»: умеренная по объёму выгрузка конфиденциальных документов,
    замаскированная под обычную работу. Самый трудный для обнаружения сценарий."""
    s = Session(user, t0, rng)
    s.login()
    allowed = org.docs_for(user["role"])
    confidential = [d for d in allowed if d["sensitivity"] == "confidential"] or allowed
    for i in range(14):
        s.wait(40, 150)
        if i % 3 == 0:
            s.add("page_view", page_res(rng.choice(pages_for(user["role"]))))
            s.wait(20, 60)
        s.add("file_download", doc_res(rng.choice(confidential)))
    s.wait(20, 60).add("logout")
    return s.events


def fragmented_exfiltration(user: dict, t_end: datetime, rng: random.Random, days: int = 5,
                            per_day: int = 3) -> list[dict]:
    """Выгрузка малыми порциями: `days` рабочих дней подряд по `per_day` коротких сессий,
    в каждой 3–4 конфиденциальных документа. Привычное рабочее место, рабочее время,
    человеческий темп — каждая сессия по отдельности ничем не выделяется, заметен только
    накопленный за неделю объём. Кампания заканчивается к моменту `t_end`."""
    allowed = org.docs_for(user["role"])
    confidential = [d for d in allowed if d["sensitivity"] == "confidential"] or allowed
    last = t_end.date()
    if t_end < _at(last, user["work_start"] + 2):      # сегодня рабочий день только начался
        last -= timedelta(days=1)
    work_days: list[date] = []
    while len(work_days) < days:
        if last.weekday() < 5:
            work_days.append(last)
        last -= timedelta(days=1)
    events: list[dict] = []
    for day in reversed(work_days):
        latest = min(_at(day, user["work_end"] - 0.5), t_end - timedelta(minutes=12))
        earliest = _at(day, user["work_start"] + 0.3)
        span = (latest - earliest).total_seconds()
        for offset in sorted(rng.uniform(0, span) for _ in range(per_day)):
            s = Session(user, earliest + timedelta(seconds=offset), rng)
            s.login()
            s.wait(10, 40).add("page_view", page_res("/documents"))
            for _ in range(rng.randint(3, 4)):
                s.wait(40, 150).add("file_download", doc_res(rng.choice(confidential)))
            s.wait(15, 60).add("page_view", page_res(rng.choice(pages_for(user["role"]))))
            s.wait(10, 40).add("logout")
            events += s.events
    events.sort(key=lambda e: e["ts"])
    return events


def privilege_escalation(admin: dict, accomplice: dict, t0: datetime, rng: random.Random) -> list[dict]:
    """Скомпрометированная УЗ администратора выдаёт права admin рядовому сотруднику
    и создаёт служебную учётку; затем сотрудник пользуется новыми правами.
    MITRE: T1078, T1098, T1136."""
    s1 = Session(admin, t0, rng, ip=f"192.0.2.{rng.randint(2, 250)}",
                 device=f"LAPTOP-{rng.getrandbits(24):06X}")
    s1.login()
    s1.wait(5, 12).add("page_view", page_res("/admin/users"))
    s1.wait(8, 20).add("role_change", page_res("/admin/users"), target=accomplice["username"],
                       details={"old_role": accomplice["role"], "new_role": "admin"})
    s1.wait(8, 20).add("user_create", page_res("/admin/users"), target="svc_backup",
                       details={"new_role": "admin"})
    s1.wait(5, 15).add("logout")

    s2 = Session(accomplice, s1.t + timedelta(minutes=3), rng, role="admin")
    s2.login()
    s2.wait(4, 10).add("page_view", page_res("/admin/users"))
    targets = rng.sample([u for u in org.USERS if u["username"] != accomplice["username"]], k=3)
    for target in targets:
        s2.wait(6, 15).add("password_reset", page_res("/admin/users"), target=target["username"])
    finance = [d for d in org.DOCUMENTS if d["category"] in ("Финансы", "Кадры")]
    for d in rng.sample(finance, k=7):
        s2.wait(3, 8).add("file_download", doc_res(d))
    s2.wait(5, 15).add("logout")
    return s1.events + s2.events


def password_spray(targets: list[dict], winner: dict, t0: datetime, rng: random.Random) -> list[dict]:
    """Password spraying с одного внешнего адреса по многим УЗ, затем успешный вход
    в одну из них. MITRE: T1110.003, T1078."""
    ip = f"203.0.113.{rng.randint(2, 250)}"
    device = f"DESKTOP-{rng.getrandbits(24):06X}"
    t = t0
    events: list[dict] = []
    for _ in range(2):
        for user in targets:
            events.append(make_event(user, t, "login_failed", session=None, ip=ip, device=device,
                                     outcome="failure", ua=UA_SCRIPT))
            t += timedelta(seconds=rng.uniform(1.5, 4))
    s = Session(winner, t + timedelta(seconds=5), rng, ip=ip, device=device, ua=UA_SCRIPT)
    s.login()
    for path in pages_for(winner["role"]):
        s.wait(3, 8).add("page_view", page_res(path))
    for d in rng.sample(org.docs_for(winner["role"]), k=4):
        s.wait(3, 8).add("file_view", doc_res(d))
    return events + s.events


# Реестр сценариев для симулятора и оценки качества.
# time — желаемое время суток (см. demo.timeshift), minutes — оценка длительности.
SCENARIOS: dict[str, dict] = {
    "account_takeover": {
        "title": "Компрометация учётной записи",
        "description": "Ночью с неизвестного устройства из-за рубежа: 5 неудачных входов, затем успех, "
                       "разведка прав и выгрузка документов.",
        "mitre": ["T1110", "T1078", "T1087", "T1213"],
        "time": "night", "minutes": 8, "default_user": "a.sadykova",
    },
    "insider_exfiltration": {
        "title": "Инсайдер: массовая выгрузка данных",
        "description": "Сотрудник с привычного рабочего места в рабочее время скриптом скачивает все "
                       "доступные документы и полный реестр студентов.",
        "mitre": ["T1213", "T1020"],
        "time": "work", "minutes": 6, "default_user": "r.suleimenov",
    },
    "privilege_escalation": {
        "title": "Эскалация привилегий",
        "description": "С новой сети поздним вечером учётная запись администратора выдаёт права admin "
                       "сотруднику деканата; тот сбрасывает пароли и скачивает финансовые документы.",
        "mitre": ["T1078", "T1098", "T1136"],
        "time": "evening", "minutes": 9, "default_user": "k.bekov",
    },
    "password_spray": {
        "title": "Password spraying",
        "description": "Один внешний адрес перебирает пароль по 10 учётным записям и входит в одну из них.",
        "mitre": ["T1110.003", "T1078"],
        "time": "night", "minutes": 4, "default_user": "s.abenova",
    },
    "stealthy_exfiltration": {
        "title": "Скрытная выгрузка (low & slow)",
        "description": "14 конфиденциальных документов за ~35 минут под видом обычной работы.",
        "mitre": ["T1213"],
        "time": "work", "minutes": 40, "default_user": "l.dzhumabaeva",
    },
    "fragmented_exfiltration": {
        "title": "Выгрузка малыми порциями (5 дней)",
        "description": "Пять рабочих дней по три короткие сессии, в каждой 3–4 конфиденциальных документа. "
                       "Ни одна сессия не выделяется — заметен только объём, накопленный за неделю.",
        "mitre": ["T1030", "T1213"],
        "time": "work", "minutes": 0, "default_user": "b.omarov",
    },
}


def run_scenario(name: str, t0: datetime, rng: random.Random, username: str | None = None) -> list[dict]:
    spec = SCENARIOS[name]
    user = org.USERS_BY_NAME.get(username or "") or org.USERS_BY_NAME[spec["default_user"]]
    if name == "account_takeover":
        return account_takeover(user, t0, rng)
    if name == "insider_exfiltration":
        return insider_exfiltration(user, t0, rng)
    if name == "stealthy_exfiltration":
        return stealthy_exfiltration(user, t0, rng)
    if name == "fragmented_exfiltration":
        return fragmented_exfiltration(user, t0, rng)
    if name == "privilege_escalation":
        admins = [u for u in org.USERS if u["role"] == "admin" and u["username"] != user["username"]]
        if user["role"] == "admin":
            user = org.USERS_BY_NAME[spec["default_user"]]
        return privilege_escalation(rng.choice(admins), user, t0, rng)
    if name == "password_spray":
        others = [u for u in org.USERS if u["username"] != user["username"]]
        return password_spray(rng.sample(others, k=9) + [user], user, t0, rng)
    raise KeyError(name)
