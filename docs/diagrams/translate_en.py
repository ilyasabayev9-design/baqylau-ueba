"""English versions of the diagrams for the English explanatory note.

Labels of the DOT sources in src/ are translated with the phrase table below (longest phrases
first) into en/src/, then rendered to en/*.png and en/*.svg. Sequence diagrams are drawn by
build.py with English participants.

Run:  python docs/diagrams/translate_en.py
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "en"

PHRASES = {
    # 01 context
    "SIEM организации": "Organisation SIEM", "Администратор": "Administrator", "Аналитик SOC": "SOC analyst",
    "Внешняя система": "External system", "Информационная система": "Information system",
    "Каналы уведомлений": "Notification channels", "Набор данных": "Dataset", "Пользователь": "User",
    "Разрабатываемая система": "System being developed", "Сотрудник": "Employee",
    "бухгалтерия": "accounting", "вердикты": "verdicts", "деканат": "dean's office",
    "документы; источник событий": "documents; event source", "журнал оценок": "grade book",
    "журналы": "logs", "запрос доступа": "access request", "инциденты": "incidents", "кадры": "HR",
    "оценка качества": "quality evaluation", "портала": "of the portal", "правила Sigma": "Sigma rules",
    "правила": "rules", "преподаватель": "lecturer", "профили поведения": "behaviour profiles",
    "работа": "working", "расследование": "investigation", "расследования": "investigations",
    "риск": "risk", "с данными": "with data", "события аудита": "audit events", "студенты": "students",
    "уведомления": "notifications", "управление": "managing", "учётной записи": "account",
    "учётные записи": "accounts", "учётными записями": "accounts", "блокировка": "locking",
    "алерты": "alerts",
    # 02 containers
    "ECS-документы": "ECS documents", "SOC-консоль": "SOC console", "БД портала": "Portal DB",
    "Веб-приложение портала": "Portal web application", "Оперативное хранилище": "Operational store",
    "Поисковый индекс": "Search index", "Сервис UEBA": "UEBA service", "Файл моделей": "Model file",
    "Шина событий": "Event bus", "аналитика": "analyst", "блокировка УЗ": "account lock",
    "документы": "documents", "журнал аудита": "audit log", "индексатор": "indexer",
    "исполнение": "enforcement", "конвейер детекции": "detection pipeline",
    "приложение в браузере": "browser application", "профили": "profiles", "публикация": "publish",
    "решений о доступе": "of access decisions", "ролевой доступ": "role-based access", "сессии": "sessions",
    "события": "events", "страницы": "pages", "топик ueba.raw-events": "topic ueba.raw-events",
    "чтение": "read",
    # 03 components
    "19 признаков": "19 features", "24 индикатора": "24 indicators", "API консоли": "Console API",
    "API приёма": "Ingest API", "ML-ансамбль": "ML ensemble", "Адаптер шины": "Bus adapter",
    "Алерты": "Alerts", "Выгрузка Sigma": "Sigma export", "Индексатор": "Indexer",
    "Индикаторы": "Indicators", "Каналы": "Channels", "Конвейер": "Pipeline", "Контейнер": "Container",
    "Нормализатор": "Normaliser", "Портал": "Portal", "Признаки": "Features", "Профили": "Profiles",
    "Риск-скоринг": "Risk scoring", "Уведомления": "Notifications", "Хранилище": "Store",
    "доставка": "delivery", "доступ": "access", "запись без дублей": "deduplicated writes",
    "ключ источника": "source key", "корреляция": "correlation", "личные и отделов": "personal and departmental",
    "новые": "new", "обработка пачки": "batch processing", "обучение": "training", "окна": "windows",
    "очередь": "queue", "очки": "points", "пачка": "batch", "поиск": "search", "потребитель": "consumer",
    "приведение к ECS": "mapping to ECS", "продюсер и": "producer and", "профиль": "profile",
    "решение о доступе": "access decision", "риск 0–100": "risk 0–100", "срабатывания": "hits",
    # 04 DFD
    "30 суток": "30 days", "D1 Топик": "D1 Topic", "D5 Алерты": "D5 Alerts", "D6 Индекс": "D6 Index",
    "Извлечение": "Feature", "Индексация": "Indexing", "Источники событий": "Event sources",
    "Модели ML": "ML models", "Нормализация в ECS": "Normalisation to ECS", "Нормализация": "Normalisation",
    "Обучение": "Training", "Оценка ML": "ML scoring", "Приём": "Ingest", "Расследование": "Investigation",
    "Риск": "Risk", "События ECS": "ECS events", "в ECS": "to ECS", "вектор": "vector",
    "вердикт": "verdict", "датасет CERT": "CERT dataset", "документ": "document",
    "индикаторы": "indicators", "история": "history", "о доступе": "decision", "портал": "portal",
    "признаков": "extraction", "решение": "access", "сессия": "session", "событий": "of events",
    "сырые": "raw", "уведомлений": "notifications",
    # 05 use case
    "Вести журнал оценок": "Keep the grade book", "Вести расследование": "Conduct an investigation",
    "Войти в портал": "Sign in to the portal", "Выгрузить правила Sigma": "Export Sigma rules",
    "Вынести вердикт": "Give a verdict", "Заблокировать": "Lock", "Искать события": "Search events",
    "Передать события аудита": "Send audit events", "Переобучить профили": "Retrain profiles",
    "Получить решение": "Get a decision", "Просматривать и скачивать": "View and download",
    "Просматривать карточки": "View student records", "Просматривать риск": "View the risk",
    "Разбирать алерты": "Triage alerts", "Управлять учётными": "Manage accounts",
    "записями и ролями": "and roles", "и выгружать реестр студентов": "and export the student register",
    "и модели": "and models", "инцидента": "of an incident", "пользователей и сущностей": "of users and entities",
    "система-источник": "source system", "учётную запись": "the account",
    # 08 states
    "Алерт": "Alert", "Инцидент": "Incident", "в работе": "in progress", "в работу": "take",
    "вернуть": "reopen", "закрыт": "closed", "закрыть": "close", "исполнитель": "assignee",
    "ложный": "false", "назначен": "assigned", "новый": "new", "открыт": "open", "открыто": "open",
    "повтор": "repeat", "расследуется": "investigating", "риск ≥ 61": "risk ≥ 61",
    "с вердиктом": "with verdict", "создано": "created", "срабатывание": "hit",
    # 09/10 ER
    "doc TEXT — ECS-документ": "doc TEXT — ECS document", "doc TEXT — профиль": "doc TEXT — profile",
    "fp TEXT  UNIQUE — отпечаток": "fp TEXT  UNIQUE — fingerprint", "для пользователей": "for users",
    "или @dept:отдел": "or @dept:department", "хэш": "hash", "— алерты": "— alerts",
    "— аналитики": "— analysts", "— заметки": "— notes", "— инциденты": "— incidents",
    "— история риска": "— risk history", "— профили поведения": "— behaviour profiles",
    "— расследования": "— cases", "— сессии консоли": "— console sessions",
    "— служебные значения": "— service values", "— события": "— events",
    "— справочник субъектов": "— subject directory", "— уведомления": "— notifications",
    "ctx TEXT — контекст входа": "ctx TEXT — sign-in context", "roles TEXT — допущенные роли": "roles TEXT — permitted roles",
    "sensitivity — гриф": "sensitivity — classification", "доступ по роли": "role-based access",
    "— дисциплины": "— courses", "— документы": "— documents", "— журнал входов": "— sign-in log",
    "— оценки": "— grades", "— сессии": "— sessions", "— студенты": "— students",
    "— учётные записи": "— accounts",
    # 11 flow
    "Конец": "End", "Начало": "Start", "Отклонить": "Reject", "Открыть или дополнить": "Open or extend",
    "Открыть": "Open", "Отпечаток": "Fingerprint", "Признаки сессии": "Session features",
    "Пропустить": "Skip", "Риск ≥ 61?": "Risk ≥ 61?", "Риск ≥ 81?": "Risk ≥ 81?", "Событие": "Event",
    "Создать или обновить алерты": "Create or update alerts", "Сохранить событие": "Store the event",
    "Сырое событие из шины": "Raw event from the bus", "ансамбля ML": "of the ML ensemble",
    "выбрать профиль": "select profile", "да": "yes", "дубликат": "duplicate",
    "или подразделения": "or departmental", "инцидент": "incident", "корректно?": "valid?",
    "личный": "personal", "накопительные": "cumulative", "нет": "no",
    "обогащение геоданными": "geo enrichment", "оценка": "score",
    "пересчитать риск субъекта": "recompute subject risk", "показатели за сутки и 7 суток": "day and 7-day totals",
    "сработали?": "fired?", "уведомление": "notification", "уже есть?": "already stored?",
    # 12 flow access
    "UEBA недоступна — allow": "UEBA unavailable — allow", "restrict и действие": "restrict and action",
    "Выполнить действие": "Perform the action", "Завершить": "Terminate", "Запрос пользователя": "User request",
    "Отказ 403": "Deny 403", "Режим": "Mode", "Решение UEBA": "UEBA decision",
    "Роль допускает": "Role permits", "Сессия": "Session", "Страница входа": "Sign-in page",
    "все сессии": "all sessions", "действие?": "the action?", "действительна?": "valid?",
    "записать событие аудита": "write an audit event", "иначе allow": "otherwise allow",
    "кэш 2 с": "2 s cache", "с данными?": "on data?",
    # 13 deployment
    "Браузер": "Browser", "Компьютер стенда": "Testbed computer", "Страницы портала": "Portal pages",
    "индексы ueba-events-*": "indices ueba-events-*", "ключи .env": "keys .env", "ключи": "keys",
    "модель": "model", "образ baqylau-stand": "image baqylau-stand",
    "одноразовое наполнение:": "one-off seeding:", "порт 8000": "port 8000", "порт 8100": "port 8100",
    "порт 9200": "port 9200", "порты 19092": "ports 19092", "сеть baqylau_default": "network baqylau_default",
    "создаёт": "creates", "строит индекс": "builds the index",
}


def translate(text: str) -> str:
    for ru in sorted(PHRASES, key=len, reverse=True):
        text = re.sub(r"(?<![А-Яа-яЁё])" + re.escape(ru) + r"(?![А-Яа-яЁё])", PHRASES[ru], text)
    return text


def main() -> None:
    dot = shutil.which("dot")
    if dot is None:
        sys.exit("Graphviz not found: install it and add dot to PATH.")
    (OUT / "src").mkdir(parents=True, exist_ok=True)
    left = []
    for source in sorted((HERE / "src").glob("*.dot")):
        text = "\n".join(line for line in source.read_text(encoding="utf-8").splitlines()
                         if not line.strip().startswith("//"))
        text = translate(text)
        rest = re.findall(r"[А-Яа-яЁё][А-Яа-яЁё ]*", text)
        if rest:
            left.append((source.name, sorted(set(rest))))
        target = OUT / "src" / source.name
        target.write_text(text, encoding="utf-8")
        for fmt, extra in (("svg", []), ("png", ["-Gdpi=200"])):
            subprocess.run([dot, f"-T{fmt}", *extra, str(target), "-o", str(OUT / f"{source.stem}.{fmt}")], check=True)
    sys.path.insert(0, str(HERE))
    import build
    build.render_sequences_en(OUT)
    print("done:", OUT)
    for name, words in left:
        print("untranslated in", name, words)


if __name__ == "__main__":
    main()
