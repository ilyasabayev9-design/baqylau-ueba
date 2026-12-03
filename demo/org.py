"""Справочник вымышленной организации (университет): сотрудники, документы,
студенты, курсы. Генерируется детерминированно, чтобы портал и генератор
истории событий работали с одними и теми же идентификаторами."""
from __future__ import annotations

import os
import random

# Единый пароль всех демо-учёток портала. Только для локального стенда.
DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "Portal-Demo-2026")

ROLES = {
    "teacher": "Преподаватель",
    "dean_office": "Сотрудник деканата",
    "registrar": "Офис регистратора",
    "accountant": "Бухгалтер",
    "hr": "Отдел кадров",
    "admin": "Администратор ИС",
}

_DEPT_NET = {
    "Кафедра ИТ": 1,
    "Кафедра экономики": 2,
    "Деканат": 3,
    "Офис регистратора": 4,
    "Бухгалтерия": 5,
    "Отдел кадров": 6,
    "ИТ-служба": 7,
}

_STAFF = [
    ("a.nurlanov", "Нурланов Арман", "Кафедра ИТ", "teacher"),
    ("d.kassymova", "Касымова Динара", "Кафедра ИТ", "teacher"),
    ("t.zhaksybekov", "Жаксыбеков Тимур", "Кафедра ИТ", "teacher"),
    ("s.abenova", "Абенова Сауле", "Кафедра ИТ", "teacher"),
    ("a.baimukhanov", "Баймуханов Алишер", "Кафедра ИТ", "teacher"),
    ("m.ivanov", "Иванов Михаил", "Кафедра экономики", "teacher"),
    ("g.tulegenova", "Тулегенова Гульнара", "Кафедра экономики", "teacher"),
    ("e.kim", "Ким Елена", "Кафедра экономики", "teacher"),
    ("b.omarov", "Омаров Бауыржан", "Кафедра экономики", "teacher"),
    ("y.li", "Ли Юлия", "Кафедра экономики", "teacher"),
    ("a.sadykova", "Садыкова Айгерим", "Деканат", "dean_office"),
    ("n.petrova", "Петрова Наталья", "Деканат", "dean_office"),
    ("k.bekov", "Беков Канат", "Деканат", "dean_office"),
    ("s.mukanova", "Муканова Салтанат", "Деканат", "dean_office"),
    ("zh.akhmetova", "Ахметова Жанар", "Офис регистратора", "registrar"),
    ("r.suleimenov", "Сулейменов Руслан", "Офис регистратора", "registrar"),
    ("o.volkova", "Волкова Ольга", "Офис регистратора", "registrar"),
    ("l.dzhumabaeva", "Джумабаева Ляззат", "Бухгалтерия", "accountant"),
    ("v.sokolov", "Соколов Виктор", "Бухгалтерия", "accountant"),
    ("a.ospanova", "Оспанова Асель", "Бухгалтерия", "accountant"),
    ("m.yessenova", "Есенова Мадина", "Отдел кадров", "hr"),
    ("i.kuznetsova", "Кузнецова Ирина", "Отдел кадров", "hr"),
    ("e.serikbayev", "Серикбаев Ерлан", "ИТ-служба", "admin"),
    ("p.morozov", "Морозов Павел", "ИТ-служба", "admin"),
]


def _build_users() -> list[dict]:
    users = []
    for i, (username, full_name, dept, role) in enumerate(_STAFF):
        rng = random.Random(f"user:{username}")
        start = rng.choice([8.5, 9.0, 9.0, 9.5, 10.0])
        users.append({
            "id": i + 1,
            "username": username,
            "full_name": full_name,
            "dept": dept,
            "role": role,
            "device": f"WS-{101 + i}",
            "ip": f"10.10.{_DEPT_NET[dept]}.{20 + i}",
            "home_device": f"NB-{501 + i}",
            "home_ip": f"198.51.100.{10 + i}",
            "work_start": start,
            "work_end": start + rng.choice([8.0, 8.5, 9.0]),
            "remote_ratio": rng.choice([0.0, 0.0, 0.0, 0.1, 0.2, 0.3]),
            "sessions": rng.choice([2, 3, 3, 4]),
        })
    return users


USERS: list[dict] = _build_users()
USERS_BY_NAME: dict[str, dict] = {u["username"]: u for u in USERS}

ALL_ROLES = list(ROLES)

_DOC_SPEC = [
    ("Регламенты", "public", ALL_ROLES, [
        "Правила внутреннего распорядка", "Академическая политика", "Кодекс чести",
        "Положение об оплате обучения", "Инструкция по работе с порталом",
        "Политика информационной безопасности", "График учебного процесса",
        "Положение о стипендиях",
    ]),
    ("Учебные материалы", "internal", ["teacher", "dean_office", "registrar", "admin"], [
        "Силлабус: Основы ИБ", "Силлабус: Компьютерные сети", "Силлабус: Базы данных",
        "Силлабус: Микроэкономика", "Силлабус: Бухгалтерский учёт", "Силлабус: Статистика",
        "Методические указания к лабораторным", "Шаблон РУП", "Каталог элективных дисциплин",
        "Расписание занятий (осень)", "Расписание экзаменов", "Нагрузка ППС",
    ]),
    ("Приказы", "internal", ALL_ROLES, [
        "Приказ о начале учебного года", "Приказ о составе комиссий", "Приказ о практике",
        "Приказ о переводе студентов", "Приказ об отчислении", "Приказ о командировках",
        "Приказ о графике отпусков", "Приказ об инвентаризации",
    ]),
    ("Экзаменационные материалы", "confidential", ["teacher", "dean_office", "admin"], [
        "Экзаменационные билеты: Основы ИБ", "Экзаменационные билеты: Сети",
        "Экзаменационные билеты: Базы данных", "Экзаменационные билеты: Микроэкономика",
        "Экзаменационные билеты: Бухучёт", "Ключи к тестам (сессия)",
    ]),
    ("Финансы", "confidential", ["accountant", "admin"], [
        "Ведомость заработной платы (октябрь)", "Ведомость заработной платы (сентябрь)",
        "Реестр платежей за обучение", "Бюджет на 2027 год", "Договоры с поставщиками (архив)",
        "Отчёт по дебиторской задолженности", "Банковские выписки (III квартал)",
        "Налоговая отчётность",
    ]),
    ("Кадры", "confidential", ["hr", "admin"], [
        "Личные дела сотрудников (архив)", "Штатное расписание", "Трудовые договоры",
        "Табель учёта рабочего времени", "Результаты аттестации ППС", "Больничные листы",
    ]),
    ("Персональные данные", "confidential", ["registrar", "dean_office", "admin"], [
        "Реестр студентов (полный)", "Транскрипты выпускников", "Сведения о грантах",
        "Копии удостоверений личности (архив)",
    ]),
]


def _build_documents() -> list[dict]:
    rng = random.Random("documents")
    docs = []
    for category, sensitivity, roles, titles in _DOC_SPEC:
        for title in titles:
            big = "архив" in title or "выписки" in title.lower()
            size = rng.randint(12_000_000, 38_000_000) if big else rng.randint(90_000, 5_500_000)
            docs.append({
                "id": len(docs) + 1,
                "title": title,
                "category": category,
                "sensitivity": sensitivity,
                "roles": list(roles),
                "size": size,
            })
    return docs


DOCUMENTS: list[dict] = _build_documents()
DOCS_BY_ID: dict[int, dict] = {d["id"]: d for d in DOCUMENTS}

IT_GROUPS = ["ИС-21", "ИС-22", "ВТ-21", "КБ-21", "КБ-22"]
ECON_GROUPS = ["ЭК-21", "ФН-21", "МН-21"]
GROUPS = IT_GROUPS + ECON_GROUPS

_SURNAMES = ["Ахметов", "Сейтказин", "Жумабаев", "Иванов", "Ким", "Нургалиев", "Абдрахманов",
             "Смирнов", "Касенов", "Тлеубаев", "Мухамеджанов", "Попов", "Байжанов", "Ермеков",
             "Цой", "Садвакасов", "Оразбаев", "Кузнецов", "Алиев", "Досжанов"]
_NAMES_M = ["Алихан", "Данияр", "Ерасыл", "Мирас", "Санжар", "Тимур", "Артём", "Никита",
            "Арсен", "Диас", "Нурсултан", "Максим"]
_NAMES_F = ["Аружан", "Айша", "Дана", "Камила", "Мадина", "Томирис", "Анна", "Алина",
            "Жансая", "Малика", "Сабина", "Виктория"]


def _build_students() -> list[dict]:
    rng = random.Random("students")
    students = []
    for group in GROUPS:
        for _ in range(25):
            female = rng.random() < 0.5
            surname = rng.choice(_SURNAMES)
            if female and surname.endswith(("ов", "ев", "ин")):
                surname += "а"
            name = rng.choice(_NAMES_F if female else _NAMES_M)
            sid = len(students) + 1
            students.append({
                "id": sid,
                "full_name": f"{surname} {name}",
                "group": group,
                # ИИН, телефон и адрес — случайные, не соответствуют реальным людям.
                "iin": "".join(str(rng.randint(0, 9)) for _ in range(12)),
                "birth": f"{rng.randint(2003, 2006)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
                "phone": f"+7 7{rng.randint(0, 9)}{rng.randint(0, 9)} {rng.randint(100, 999)} "
                         f"{rng.randint(10, 99)} {rng.randint(10, 99)}",
                "email": f"student{sid:03d}@uni.example",
                "gpa": round(rng.uniform(2.1, 4.0), 2),
                "funding": rng.choice(["грант", "грант", "платное"]),
            })
    return students


STUDENTS: list[dict] = _build_students()
STUDENTS_BY_ID: dict[int, dict] = {s["id"]: s for s in STUDENTS}

_IT_COURSES = ["Основы информационной безопасности", "Компьютерные сети", "Базы данных",
               "Операционные системы", "Программирование на Python", "Криптография",
               "Веб-технологии", "Машинное обучение", "Алгоритмы и структуры данных",
               "Администрирование Linux"]
_ECON_COURSES = ["Микроэкономика", "Макроэкономика", "Бухгалтерский учёт",
                 "Финансовый менеджмент", "Маркетинг", "Статистика", "Корпоративные финансы",
                 "Менеджмент", "Экономика предприятия", "Налоги и налогообложение"]


def _build_courses() -> list[dict]:
    courses = []
    counters = {"Кафедра ИТ": 0, "Кафедра экономики": 0}
    for u in USERS:
        if u["role"] != "teacher":
            continue
        titles, groups = (_IT_COURSES, IT_GROUPS) if u["dept"] == "Кафедра ИТ" else (_ECON_COURSES, ECON_GROUPS)
        for _ in range(2):
            n = counters[u["dept"]]
            counters[u["dept"]] += 1
            courses.append({
                "id": len(courses) + 1,
                "title": titles[n % len(titles)],
                "group": groups[n % len(groups)],
                "teacher": u["username"],
            })
    return courses


COURSES: list[dict] = _build_courses()
COURSES_BY_ID: dict[int, dict] = {c["id"]: c for c in COURSES}

STUDENT_ROLES = {"teacher", "dean_office", "registrar", "admin"}
EXPORT_ROLES = {"dean_office", "registrar", "admin"}


def docs_for(role: str) -> list[dict]:
    return [d for d in DOCUMENTS if role in d["roles"]]


def favourites(username: str) -> list[dict]:
    """Привычный набор документов пользователя (к ним он обращается чаще всего)."""
    user = USERS_BY_NAME[username]
    allowed = docs_for(user["role"])
    rng = random.Random(f"fav:{username}")
    return rng.sample(allowed, k=min(len(allowed), 9))


def courses_of(username: str) -> list[dict]:
    return [c for c in COURSES if c["teacher"] == username]


def groups_for(user: dict) -> list[str]:
    """Группы, студентов которых пользователь вправе просматривать."""
    if user["role"] == "teacher":
        return sorted({c["group"] for c in courses_of(user["username"])})
    if user["role"] in STUDENT_ROLES:
        return list(GROUPS)
    return []


def students_in(groups: list[str]) -> list[dict]:
    gs = set(groups)
    return [s for s in STUDENTS if s["group"] in gs]
