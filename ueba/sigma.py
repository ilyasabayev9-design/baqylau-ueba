"""Выгрузка индикаторов UEBA в правила Sigma (https://sigmahq.io).

Sigma — открытый формат детектирующих правил, не привязанный к конкретной SIEM:
одно правило конвертируется в запрос OpenSearch, Elastic, Splunk и других систем.
Здесь индикаторы из detectors.py описаны как правила Sigma, чтобы ту же логику
можно было перенести в SIEM организации.

Что переносится и что нет:

  * «точные» правила — индикатор целиком выражается условием по полям события или
    корреляцией Sigma (счётчик событий, число разных значений, порядок событий);
  * «статическая часть» — у индикатора есть абсолютный порог и поведенческий
    (отклонение от личного профиля). Sigma знает только про поля событий, поэтому
    в правило попадает абсолютный порог, а сравнение с профилем остаётся в UEBA;
  * не переносятся индикаторы, которые без профиля пользователя не имеют смысла
    (новое устройство, нетипичное время, оценка ML-ансамбля).

Пороги берутся из detectors.py — правила нельзя «забыть обновить»: выгрузка
(scripts/export_sigma.py) всегда отражает текущую логику детекции.
Имена полей — Elastic Common Schema, как в индексе OpenSearch (indexer.py).
"""
from __future__ import annotations

import uuid

import yaml

from shared import settings

from . import detectors, risk
from .detectors import INDICATORS, MITRE

NAMESPACE = uuid.UUID("6f1d0c1e-2b0a-5c59-9d4e-7a1b0c3d5e11")   # идентификаторы правил стабильны между выгрузками
AUTHOR = "Baqylau UEBA (дипломный проект)"
RULES_DATE = "2026-11-13"
LOGSOURCE = {"product": "uniportal", "service": "audit"}
SESSION_SPAN = "8h"       # «за сессию»: группировка по идентификатору сессии в окне длиннее любой сессии
HOME_COUNTRIES = [c.strip().upper() for c in settings.env("SIGMA_HOME_COUNTRIES", "KZ").split(",") if c.strip()]

EXACT, STATIC = "exact", "static"
FIDELITY_TITLES = {EXACT: "точное", STATIC: "статическая часть"}

_PROFILE_NOTE = (
    "\n\nПравило выражает только статическую часть индикатора. В UEBA порог дополнительно сравнивается с "
    "личным профилем пользователя (отклонение не менее {z:g} σ от его обычного поведения), поэтому в SIEM "
    "правило будет чаще срабатывать на сотрудниках с большим штатным объёмом работы.")


def _id(indicator: str, part: str = "rule") -> str:
    return str(uuid.uuid5(NAMESPACE, f"{indicator}:{part}"))


def _tags(indicator: str) -> list[str]:
    techniques = INDICATORS[indicator][2]
    tactics = list(dict.fromkeys(MITRE[t][1] for t in techniques))
    return [f"attack.{t.lower().replace(' ', '-')}" for t in tactics] + [f"attack.{t.lower()}" for t in techniques]


def _references(indicator: str) -> list[str]:
    return [f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/" for t in INDICATORS[indicator][2]]


def _head(indicator: str, title: str, description: str, fidelity: str, part: str = "rule",
          profile_note: bool = True) -> dict:
    period = {rule["indicator"] for rule in detectors.PERIOD_RULES.values()}
    note = _PROFILE_NOTE.format(z=detectors.Z_PERIOD if indicator in period else detectors.Z_SPIKE)
    return {
        "title": title, "id": _id(indicator, part), "status": "experimental",
        "description": f"Индикатор UEBA «{INDICATORS[indicator][0]}». {description}"
                       + (note if fidelity == STATIC and profile_note else ""),
        "references": _references(indicator), "author": AUTHOR, "date": RULES_DATE, "tags": _tags(indicator),
    }


def _tail(indicator: str, fidelity: str, falsepositives: list[str]) -> dict:
    points = INDICATORS[indicator][1]
    return {"falsepositives": falsepositives, "level": risk.severity(points),
            "ueba": {"indicator": indicator, "risk_points": points, "fidelity": fidelity}}


def _event(indicator: str, title: str, description: str, fidelity: str, detection: dict,
           falsepositives: list[str]) -> list[dict]:
    """Правило по одному событию. Чем оно отличается от индикатора, сказано в самом описании."""
    return [{**_head(indicator, title, description, fidelity, profile_note=False), "logsource": LOGSOURCE,
             "detection": detection, **_tail(indicator, fidelity, falsepositives)}]


def _base(indicator: str, part: str, title: str, detection: dict) -> dict:
    """Вспомогательное правило: отбирает события, которые считает корреляция. Само алертов не создаёт."""
    return {"title": f"{title} ({indicator}: {part})", "id": _id(indicator, part),
            "name": f"ueba_{indicator}_{part}", "status": "experimental",
            "description": f"Вспомогательное правило для корреляции «{INDICATORS[indicator][0]}»: отбор событий.",
            "author": AUTHOR, "date": RULES_DATE, "logsource": LOGSOURCE, "detection": detection,
            "level": "informational"}


def _correlation(indicator: str, title: str, description: str, fidelity: str, correlation: dict,
                 falsepositives: list[str], part: str = "rule", name: str | None = None) -> dict:
    doc = _head(indicator, title, description, fidelity, part)
    if name:
        doc = {"title": doc["title"], "id": doc["id"], "name": name, **{k: v for k, v in doc.items() if k not in ("title", "id")}}
    return {**doc, "correlation": correlation, **_tail(indicator, fidelity, falsepositives)}


def _action(*actions: str) -> dict:
    return {"selection": {"event.action": actions[0] if len(actions) == 1 else list(actions)}, "condition": "selection"}


def _build() -> dict[str, dict]:
    week, day = detectors.PERIOD_RULES["week"], detectors.PERIOD_RULES["day"]
    minutes = f"{detectors.WINDOW // 60}m"
    rules: dict[str, dict] = {}

    def put(indicator: str, fidelity: str, docs: list[dict]) -> None:
        rules[indicator] = {"fidelity": fidelity, "docs": docs}

    # --- Аутентификация ------------------------------------------------------
    put("failed_burst", EXACT, [
        _base("failed_burst", "failures", "UniPortal Failed Login", _action("login_failed")),
        _correlation("failed_burst", "UniPortal Multiple Failed Logins For One Account",
                     f"{detectors.FAILED_BURST} и более неудачных входов в одну учётную запись за {minutes}.", EXACT,
                     {"type": "event_count", "rules": ["ueba_failed_burst_failures"], "group-by": ["user.name"],
                      "timespan": minutes, "condition": {"gte": detectors.FAILED_BURST}},
                     ["Пользователь забыл пароль после его смены", "Сохранённый в браузере устаревший пароль"]),
    ])
    put("brute_success", EXACT, [
        _base("brute_success", "failures", "UniPortal Failed Login", _action("login_failed")),
        _correlation("brute_success", "UniPortal Failed Login Burst", "Серия неудачных входов (первая часть цепочки).",
                     EXACT, {"type": "event_count", "rules": ["ueba_brute_success_failures"], "group-by": ["user.name"],
                             "timespan": minutes, "condition": {"gte": detectors.FAILED_BURST}},
                     ["Пользователь забыл пароль"], part="burst", name="ueba_brute_success_burst"),
        _base("brute_success", "success", "UniPortal Successful Login", _action("login_success")),
        _correlation("brute_success", "UniPortal Successful Login After Failed Login Burst",
                     f"Успешный вход в учётную запись сразу после серии из {detectors.FAILED_BURST} и более неудачных "
                     f"попыток (в пределах {minutes}).", EXACT,
                     {"type": "temporal_ordered", "rules": ["ueba_brute_success_burst", "ueba_brute_success_success"],
                      "group-by": ["user.name"], "timespan": minutes},
                     ["Пользователь вспомнил пароль после нескольких ошибок"]),
    ])
    put("password_spray", EXACT, [
        _base("password_spray", "failures", "UniPortal Failed Login", _action("login_failed")),
        _correlation("password_spray", "UniPortal Password Spraying From One Address",
                     f"С одного адреса за {minutes} неудачные входы в {detectors.SPRAY_USERS} и более разных учётных "
                     "записей. Субъект алерта — IP-адрес, а не пользователь.", EXACT,
                     {"type": "value_count", "rules": ["ueba_password_spray_failures"], "group-by": ["source.ip"],
                      "timespan": minutes, "condition": {"field": "user.name", "gte": detectors.SPRAY_USERS}},
                     ["Общий выходной адрес (NAT, прокси) большого числа сотрудников"]),
    ])
    put("spray_success", EXACT, [
        _base("spray_success", "failures", "UniPortal Failed Login", _action("login_failed")),
        _correlation("spray_success", "UniPortal Password Spraying Attempt", "Подбор пароля по многим учётным записям "
                     "(первая часть цепочки).", EXACT,
                     {"type": "value_count", "rules": ["ueba_spray_success_failures"], "group-by": ["source.ip"],
                      "timespan": minutes, "condition": {"field": "user.name", "gte": detectors.SPRAY_USERS - 1}},
                     ["Общий выходной адрес"], part="spray", name="ueba_spray_success_spray"),
        _base("spray_success", "success", "UniPortal Successful Login", _action("login_success")),
        _correlation("spray_success", "UniPortal Successful Login From Password Spraying Address",
                     f"Успешный вход с адреса, с которого в предыдущие {minutes} подбирали пароль к нескольким "
                     "учётным записям.", EXACT,
                     {"type": "temporal_ordered", "rules": ["ueba_spray_success_spray", "ueba_spray_success_success"],
                      "group-by": ["source.ip"], "timespan": minutes},
                     ["Общий выходной адрес, с которого кто-то из сотрудников ошибался в пароле"]),
    ])
    put("new_geo", STATIC, _event(
        "new_geo", "UniPortal Login From Unexpected Country",
        f"Успешный вход из страны вне списка привычных для организации ({', '.join(HOME_COUNTRIES)}). В UEBA список "
        "стран индивидуален для каждого пользователя и строится по его истории; здесь он общий и задаётся вручную "
        "(переменная SIGMA_HOME_COUNTRIES).", STATIC,
        {"selection": {"event.action": "login_success"},
         "filter_home": {"source.geo.country_iso_code": HOME_COUNTRIES},
         "condition": "selection and not filter_home"},
        ["Командировка или отпуск сотрудника", "Вход через зарубежный VPN"]))

    # --- Выгрузка данных в пределах сессии -----------------------------------
    def per_session(indicator: str, title: str, description: str, detection: dict, correlation: dict,
                    falsepositives: list[str]) -> None:
        put(indicator, STATIC, [
            _base(indicator, "events", title + " (event)", detection),
            _correlation(indicator, title, description, STATIC,
                         {"rules": [f"ueba_{indicator}_events"], "group-by": ["labels.session_id"],
                          "timespan": SESSION_SPAN, **correlation}, falsepositives),
        ])

    per_session("mass_download", "UniPortal Mass File Download In One Session",
                f"{detectors.MIN_DOWNLOADS} и более скачиваний файлов за одну сессию.", _action("file_download"),
                {"type": "event_count", "condition": {"gte": detectors.MIN_DOWNLOADS}},
                ["Подготовка отчётности", "Перенос рабочих материалов на новое рабочее место"])
    per_session("volume_spike", "UniPortal Large Data Volume Downloaded In One Session",
                f"За одну сессию выгружено {detectors.MIN_MB_OUT} МБ и более (скачивание файлов и экспорт реестра).",
                _action("file_download", "students_export"),
                {"type": "value_sum", "condition": {"field": "http.response.body.bytes",
                                                    "gte": detectors.MIN_MB_OUT * 1_000_000}},
                ["Скачивание архива или видеоматериалов курса"])
    per_session("sensitive_spike", "UniPortal Burst Of Confidential Resource Access",
                f"{detectors.MIN_SENSITIVE} и более успешных обращений к ресурсам с грифом «конфиденциально» "
                "за одну сессию.",
                {"selection": {"labels.sensitivity": "confidential", "event.outcome": "success"},
                 "filter_denied": {"event.action": "access_denied"}, "condition": "selection and not filter_denied"},
                {"type": "event_count", "condition": {"gte": detectors.MIN_SENSITIVE}},
                ["Плановая работа бухгалтерии, кадров или офиса регистратора с конфиденциальными документами"])
    per_session("bulk_records", "UniPortal Bulk Record Export In One Session",
                f"За одну сессию просмотрено или выгружено {detectors.MIN_RECORDS} и более записей "
                "(карточки студентов, экспорт реестра).",
                {"selection": {"portal.resource.records|gte": 1},
                 "filter_denied": {"event.action": "access_denied"}, "condition": "selection and not filter_denied"},
                {"type": "value_sum", "condition": {"field": "portal.resource.records", "gte": detectors.MIN_RECORDS}},
                ["Формирование ведомостей и отчётов деканатом или офисом регистратора"])
    put("automation", STATIC, [
        _base("automation", "events", "UniPortal Session Event", {"selection": {"labels.session_id|exists": True},
                                                                  "condition": "selection"}),
        _correlation("automation", "UniPortal Automated Activity In A User Session",
                     f"{detectors.AUTOMATION_EVENTS} и более действий в одной сессии за "
                     f"{detectors.AUTOMATION_EVENTS // detectors.AUTOMATION_RATE} минуты — быстрее, чем работает "
                     "человек.", STATIC,
                     {"type": "event_count", "rules": ["ueba_automation_events"], "group-by": ["labels.session_id"],
                      "timespan": f"{detectors.AUTOMATION_EVENTS // detectors.AUTOMATION_RATE}m",
                      "condition": {"gte": detectors.AUTOMATION_EVENTS}},
                     ["Браузерное расширение или скрипт, согласованный с ИТ-службой"]),
    ])
    put("discovery", EXACT, [
        _base("discovery", "denied", "UniPortal Access Denied", _action("access_denied")),
        _correlation("discovery", "UniPortal Repeated Access Denied In One Session",
                     f"{detectors.DISCOVERY_DENIED} и более отказов в доступе за одну сессию: попытки открыть "
                     "ресурсы вне своих полномочий.", EXACT,
                     {"type": "event_count", "rules": ["ueba_discovery_denied"], "group-by": ["labels.session_id"],
                      "timespan": SESSION_SPAN, "condition": {"gte": detectors.DISCOVERY_DENIED}},
                     ["Сотруднику недавно сменили роль, и старые закладки больше не открываются"]),
    ])

    # --- Накопительные индикаторы --------------------------------------------
    for period, rule, span, title in ((day, "daily_volume", "1d", "UniPortal High Daily Download Count For One User"),
                                      (week, "slow_exfiltration", "7d", "UniPortal Slow Data Exfiltration In Small Portions")):
        minimum = period["minimum"]["downloads"]
        put(rule, STATIC, [
            _base(rule, "downloads", "UniPortal File Download", _action("file_download")),
            _correlation(rule, title,
                         f"{minimum} и более скачиваний одним пользователем за {period['title']} — абсолютный минимум "
                         "накопительного индикатора. В UEBA дополнительно учитываются объём в МБ, обращения к "
                         "конфиденциальным данным и выгруженные записи, а сессии с собственным алертом исключаются.",
                         STATIC, {"type": "event_count", "rules": [f"ueba_{rule}_downloads"], "group-by": ["user.name"],
                                  "timespan": span, "condition": {"gte": minimum}},
                         ["Сотрудники, для которых такой объём работы с документами штатный (бухгалтерия, кадры)"]),
        ])

    # --- Привилегии ----------------------------------------------------------
    put("admin_grant", EXACT, _event(
        "admin_grant", "UniPortal Administrator Role Granted",
        "Учётной записи выдана роль администратора портала. В UEBA вес выше, если пользователь выдал права сам себе.",
        EXACT, {"selection": {"event.action": "role_change", "portal.details.new_role": "admin"},
                "condition": "selection"},
        ["Плановое назначение нового администратора по заявке"]))
    put("account_created", STATIC, _event(
        "account_created", "UniPortal User Account Created",
        "Создана учётная запись портала. UEBA поднимает алерт, только если создание произошло в нетипичном контексте "
        "(время, устройство, частота привилегированных действий); правило Sigma фиксирует сам факт создания.",
        STATIC, _action("user_create"), ["Приём новых сотрудников на работу"]))
    return rules


NOT_EXPORTED = {
    "new_device": "нужен личный профиль: список устройств, с которых пользователь входил раньше",
    "new_city": "нужен личный профиль: список привычных городов пользователя",
    "new_network": "нужен личный профиль: список привычных подсетей пользователя",
    "unusual_time": "нужен личный профиль: распределение активности пользователя по часам и дням недели",
    "privileged_unusual": "порог задаётся только отклонением от профиля, абсолютной части нет",
    "privilege_gained": "то же событие, что и «Выдача прав администратора», но субъект алерта — получатель прав",
    "ml_anomaly": "оценка ансамбля ML-моделей, правилами по полям события не выражается",
    "removable_first": "нужен личный профиль: пользовался ли сотрудник съёмными носителями раньше",
    "removable_spike": "источник — события конечных точек (датасет CERT), в журнале портала их нет; "
                       "порог задаётся отклонением от профиля",
}

RULES = _build()
assert set(RULES) | set(NOT_EXPORTED) == set(INDICATORS), "каждый индикатор должен быть либо выгружен, либо объяснён"


class _Dumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)      # списки с отступом, как принято в правилах Sigma


def _str(dumper: yaml.SafeDumper, value: str):
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="|" if "\n" in value else None)


_Dumper.add_representer(str, _str)


def render(indicator: str) -> str:
    """Текст правила (нескольких YAML-документов, если это корреляция)."""
    return "---\n".join(yaml.dump(doc, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=110, indent=4)
                        for doc in RULES[indicator]["docs"])


def filename(indicator: str) -> str:
    return f"ueba_{indicator}.yml"


def catalog() -> list[dict]:
    """Все индикаторы: выгруженные — с текстом правила, остальные — с причиной."""
    items = []
    for key, (title, points, techniques, _group) in INDICATORS.items():
        item = {"indicator": key, "title": title, "points": points, "mitre": techniques, "exported": key in RULES}
        if key in RULES:
            main = RULES[key]["docs"][-1]
            item.update(fidelity=RULES[key]["fidelity"], fidelity_title=FIDELITY_TITLES[RULES[key]["fidelity"]],
                        sigma_title=main["title"], sigma_id=main["id"], level=main["level"],
                        kind="correlation" if "correlation" in main else "event", file=filename(key),
                        yaml=render(key))
        else:
            item["reason"] = NOT_EXPORTED[key]
        items.append(item)
    return items

