"""Загрузчик CERT Insider Threat Dataset (выпуск r4.2, Carnegie Mellon University).

Датасет — синтетический журнал организации из 1000 сотрудников за 17 месяцев с
размеченными инсайдерами (70 человек, три сценария). Здесь используются файлы:

    logon.csv    id,date,user,pc,activity          Logon / Logoff
    device.csv   id,date,user,pc,activity          Connect / Disconnect съёмного носителя
    file.csv     id,date,user,pc,filename,content  копирование файла на съёмный носитель
    LDAP/*.csv   справочник сотрудников: роль и подразделение
    answers/insiders.csv и answers/r4.2-N/*.csv    разметка: кто, когда и какими событиями

Не используются http.csv (28 млн строк) и email.csv: в портале-источнике стенда таких
событий нет, и признаков для них UEBA не считает. Это ограничивает обнаружение частей
сценариев, которые проявляются только в вебе и почте.

Загрузчик превращает строки в «сырые» события источника `cert` (их нормализует
normalizer._cert) и собирает их в сессии: от Logon до Logoff на одном компьютере.
"""
from __future__ import annotations

import csv
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DATE_FORMAT = "%m/%d/%Y %H:%M:%S"
DATASET = "4.2"
KINDS = ("logon", "device", "file")

csv.field_size_limit(min(sys.maxsize, 2 ** 31 - 1))     # поле content в file.csv бывает очень длинным


@dataclass
class Insider:
    user: str
    scenario: int
    start: datetime
    end: datetime
    event_ids: set[str] = field(default_factory=set)     # id вредоносных событий (все типы, включая http и email)


def _find(root: Path, name: str) -> Path:
    """Найти файл в каталоге датасета: архивы распаковывают по-разному (r4.2/…, answers/answers/…)."""
    for depth in ("", "*/", "*/*/", "*/*/*/"):
        found = sorted(root.glob(depth + name))
        if found:
            return found[0]
    raise FileNotFoundError(f"в каталоге {root} не найден файл {name}")


def parse_date(text: str) -> datetime:
    return datetime.strptime(text.strip(), DATE_FORMAT)


def load_directory(root: Path) -> dict[str, dict]:
    """Справочник сотрудников по файлам LDAP: последняя известная роль и подразделение."""
    people: dict[str, dict] = {}
    ldap = _find(root, "LDAP")
    for path in sorted(ldap.glob("*.csv")):
        with open(path, encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                people[row["user_id"]] = {
                    "full_name": row["employee_name"], "role": row["role"],
                    "department": (row.get("department") or row.get("functional_unit") or "").split(" - ")[-1] or None}
    return people


def load_insiders(root: Path) -> list[Insider]:
    """Разметка инсайдеров выпуска r4.2."""
    index = _find(root, "insiders.csv")
    insiders = []
    with open(index, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            if row["dataset"] != DATASET:
                continue
            item = Insider(row["user"], int(row["scenario"]), parse_date(row["start"]), parse_date(row["end"]))
            details = index.parent / f"r{DATASET}-{row['scenario']}" / row["details"]
            if details.exists():
                with open(details, encoding="utf-8", errors="replace", newline="") as d:
                    for line in csv.reader(d):
                        if len(line) > 1:
                            item.event_ids.add(line[1])
            insiders.append(item)
    return insiders


def _rows(path: Path, kind: str, users: set[str] | None, until: datetime | None):
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        col = {name: i for i, name in enumerate(header)}
        for line in reader:
            user = line[col["user"]]
            if users is not None and user not in users:
                continue
            ts = parse_date(line[col["date"]])
            if until is not None and ts > until:
                continue
            yield {"kind": kind, "id": line[col["id"]], "ts": ts, "user": user, "pc": line[col["pc"]],
                   "activity": line[col["activity"]] if kind != "file" else "Copy",
                   "filename": line[col["filename"]] if kind == "file" else None}


def load_events(root: Path, users: set[str] | None = None, until: datetime | None = None,
                directory: dict[str, dict] | None = None) -> list[dict]:
    """События выбранных пользователей в хронологическом порядке, уже разложенные по сессиям."""
    events: list[dict] = []
    for kind in KINDS:
        events += _rows(_find(root, f"{kind}.csv"), kind, users, until)
    # При равном времени вход идёт первым, выход — последним: иначе действия «выпадут» из сессии.
    order = {"Logon": 0, "Logoff": 2}
    events.sort(key=lambda e: (e["ts"], order.get(e["activity"], 1)))
    directory = directory or {}
    open_sessions: dict[tuple[str, str], str] = {}
    for e in events:
        key = (e["user"], e["pc"])
        if e["activity"] == "Logon":
            open_sessions[key] = f"cert-{e['id'].strip('{}')}"
        # Действие без открытого входа (журнал начался позже входа) — отдельная сессия на день.
        e["session_id"] = open_sessions.get(key) or f"cert-{e['user']}-{e['pc']}-{e['ts']:%Y%m%d}"
        if e["activity"] == "Logoff":
            open_sessions.pop(key, None)
        e.update(directory.get(e["user"], {}))
        e["source"] = "cert"
        e["ts"] = e["ts"].isoformat()
    return events


def users_in(root: Path) -> list[str]:
    """Все пользователи датасета (по справочнику LDAP)."""
    return sorted(load_directory(root))
