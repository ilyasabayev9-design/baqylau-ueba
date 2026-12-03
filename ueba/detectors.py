"""Индикаторы аномального поведения.

Каждый индикатор — объяснимое правило поверх профиля пользователя (или оценка
ML-ансамбля). Индикатор не является вердиктом: он лишь добавляет очки риска,
а решение принимается по суммарному риску субъекта (см. risk.py). Такой
гибридный подход снижает alert fatigue и оставляет аналитику понятное «почему».

Соответствие техникам MITRE ATT&CK указано для каждого индикатора.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from shared import settings

from . import features, risk, store

MITRE = {
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1005": ("Data from Local System", "Collection"),
    "T1213": ("Data from Information Repositories", "Collection"),
    "T1020": ("Automated Exfiltration", "Exfiltration"),
    "T1030": ("Data Transfer Size Limits", "Exfiltration"),
    "T1052.001": ("Exfiltration Over Physical Medium: USB", "Exfiltration"),
}
# T1041 (Exfiltration Over C2 Channel) из ТЗ намеренно не используется: выгрузка
# идёт через штатный веб-интерфейс портала, а канала управления (C2) стенд не моделирует.

# key: (заголовок, очки риска, техники ATT&CK, группа)
INDICATORS: dict[str, tuple[str, float, list[str], str]] = {
    "new_device": ("Вход с нового устройства", 15, ["T1078"], "context"),
    "new_geo": ("Вход из новой страны", 25, ["T1078"], "context"),
    "new_city": ("Вход из нового города", 12, ["T1078"], "context"),
    "new_network": ("Вход из необычной сети", 8, ["T1078"], "context"),
    "unusual_time": ("Вход в нетипичное время", 12, ["T1078"], "context"),
    "failed_burst": ("Серия неудачных входов", 15, ["T1110"], "credential"),
    "brute_success": ("Успешный вход после серии неудачных", 25, ["T1110", "T1078"], "credential"),
    "password_spray": ("Подбор пароля по многим учётным записям", 30, ["T1110.003"], "credential"),
    "spray_success": ("Успешный вход с адреса, участвовавшего в подборе", 35, ["T1110.003", "T1078"], "credential"),
    "mass_download": ("Массовое скачивание файлов", 30, ["T1020"], "exfiltration"),
    "volume_spike": ("Аномальный объём выгруженных данных", 20, ["T1020"], "exfiltration"),
    "sensitive_spike": ("Всплеск обращений к конфиденциальным данным", 25, ["T1213", "T1005"], "exfiltration"),
    "bulk_records": ("Массовая выгрузка записей", 20, ["T1213"], "exfiltration"),
    "automation": ("Признаки автоматизированной активности", 15, ["T1020"], "exfiltration"),
    "removable_first": ("Первое использование съёмного носителя", 15, ["T1052.001"], "exfiltration"),
    "removable_spike": ("Всплеск подключений съёмных носителей", 20, ["T1052.001"], "exfiltration"),
    "daily_volume": ("Суточный объём выгрузки выше обычного", 20, ["T1213"], "exfiltration"),
    "slow_exfiltration": ("Накопительная выгрузка малыми порциями (7 суток)", 30, ["T1030", "T1213"], "exfiltration"),
    "discovery": ("Серия отказов в доступе (разведка прав)", 15, ["T1087", "T1083"], "discovery"),
    "privileged_unusual": ("Нетипичные привилегированные действия", 30, ["T1098"], "privilege"),
    "admin_grant": ("Выдача прав администратора", 20, ["T1098"], "privilege"),
    "privilege_gained": ("Учётной записи выданы права администратора", 20, ["T1098", "T1078"], "privilege"),
    "account_created": ("Создание учётной записи в нетипичном контексте", 15, ["T1136"], "privilege"),
    "ml_anomaly": ("ML: аномальное поведение в сессии", 35, [], "ml"),
}

P_TIME = 0.005        # доля активности в этот час/день недели ниже порога → нетипичное время
NOVELTY_HABIT = 0.1   # новое устройство / сеть / место не аномалия, если так начинается ≥ 10 % сессий пользователя
Z_SPIKE = 3.5         # порог z-оценки для объёмных индикаторов
FAILED_BURST = 5      # неудачных входов за 10 минут
# Абсолютные минимумы объёмных индикаторов сессии (вместе с отклонением Z_SPIKE от профиля)
MIN_DOWNLOADS = 10    # скачиваний
MIN_MB_OUT = 80       # МБ
MIN_SENSITIVE = 5     # обращений к конфиденциальным ресурсам
MIN_RECORDS = 100     # записей
AUTOMATION_EVENTS = 20   # действий в сессии…
AUTOMATION_RATE = 10     # …со скоростью не ниже стольких в минуту
DISCOVERY_DENIED = 3     # отказов в доступе за сессию
MIN_REMOVABLE = 3        # подключений съёмных носителей за сессию
SPRAY_USERS = 4       # разных УЗ с одного адреса за 10 минут
WINDOW = 600

# Накопительные индикаторы. Показатель окна считается превышенным, если он одновременно
#   * не меньше абсолютного минимума (отсекает «в 5 раз больше нуля»),
#   * отклонился от личной истории таких окон на Z_PERIOD σ,
#   * превысил личный исторический максимум в PERIOD_OVER_MAX раз.
# Индикатор срабатывает, когда превышены хотя бы два показателя сразу либо один, но сильно
# (`strong`: σ и кратность максимума). Недельные суммы обычного сотрудника заметно «гуляют»,
# и одиночное умеренное превышение даёт ложные срабатывания. Окно должно быть набрано за
# несколько сессий: одну сессию оценивают сессионные индикаторы.
Z_PERIOD = 3.0
PERIOD_OVER_MAX = 1.25
PERIOD_RULES = {
    "week": {"indicator": "slow_exfiltration", "title": "7 суток", "min_sessions": 3, "dedup": 7 * 86400,
             "strong": (4.0, 2.0),
             "minimum": {"downloads": 20, "mb_out": 150, "sensitive": 15, "records": 300, "removable": 10}},
    "day": {"indicator": "daily_volume", "title": "сутки", "min_sessions": 2, "dedup": 86400,
            "strong": (Z_PERIOD, PERIOD_OVER_MAX),
            "minimum": {"downloads": 10, "mb_out": 100, "sensitive": 8, "records": 200, "removable": 5}},
}
SLOW_POINTS_MAX = 60  # недельный индикатор в одиночку может довести риск до High (инцидент)


@dataclass
class Detection:
    indicator: str
    subject_type: str
    subject_id: str
    description: str
    points: float | None = None
    score: float | None = None
    evidence: dict = field(default_factory=dict)
    dedup_seconds: float | None = None    # для накопительных индикаторов: один алерт за период

    @property
    def title(self) -> str:
        return INDICATORS[self.indicator][0]

    @property
    def weight(self) -> float:
        return self.points if self.points is not None else INDICATORS[self.indicator][1]

    @property
    def mitre(self) -> list[dict]:
        return [{"id": t, "name": MITRE[t][0], "tactic": MITRE[t][1]} for t in INDICATORS[self.indicator][2]]


def _hours(baseline: dict) -> str:
    lo, hi = baseline.get("work_hours", [9, 18])
    return f"{int(lo):02d}:{int(lo % 1 * 60):02d}–{int(hi):02d}:{int(hi % 1 * 60):02d}"


def run(row: dict, ctx) -> list[Detection]:
    """Проверить событие `row` в контексте `ctx` (см. pipeline.Context)."""
    out: list[Detection] = []
    user, action = row["user"], row["action"]

    def add(indicator: str, description: str, *, subject: tuple[str, str] | None = None,
            points: float | None = None, score: float | None = None, dedup: float | None = None,
            **evidence) -> None:
        st, sid = subject or ("user", user)
        out.append(Detection(indicator, st, sid, description, points, score, evidence, dedup))

    # --- Аутентификация: подбор паролей ------------------------------------
    if action == "login_failed":
        if row.get("ip"):
            victims = store.failed_users_from_ip(row["ip"], row["ts"] - WINDOW, row["ts"])
            if len(victims) >= SPRAY_USERS:
                add("password_spray",
                    f"С адреса {row['ip']} за 10 минут неудачные входы в {len(victims)} учётных записей.",
                    subject=("ip", row["ip"]), ip=row["ip"], users=sorted(victims)[:30], accounts=len(victims))
        if ctx.known_user and ctx.n_failed >= FAILED_BURST:
            add("failed_burst", f"{ctx.n_failed} неудачных входов за 10 минут (адрес {row.get('ip')}).",
                failed=ctx.n_failed, ip=row.get("ip"))
        return out

    baseline, c, z, raw = ctx.baseline, ctx.ctx, ctx.z, ctx.raw
    if baseline is None:
        return out

    # --- Контекст входа -----------------------------------------------------
    if action == "login_success":
        device, net, geo_key = row.get("device") or "", c["net"], c["geo"]
        country = geo_key.split("/")[0]
        known_countries = {g.split("/")[0] for g in baseline["geos"]}
        habit = baseline.get("novelty") or {}
        roams = {k: habit.get(k, 0.0) >= NOVELTY_HABIT for k in ("device", "net", "geo")}
        if ctx.mature and device not in baseline["devices"] and not roams["device"]:
            add("new_device", f"Устройство {device or '—'} ранее не использовалось этим пользователем "
                              f"(известных устройств: {len(baseline['devices'])}).",
                device=device, known=sorted(baseline["devices"])[:6])
        if country not in known_countries:
            add("new_geo", f"Вход из {row.get('city')} ({country}); привычные локации: "
                           f"{', '.join(sorted(baseline['geos'])[:4])}.",
                geo=geo_key, ip=row.get("ip"), net=net)
        elif geo_key not in baseline["geos"] and not roams["geo"]:
            add("new_city", f"Вход из города {row.get('city')}; привычные локации: "
                            f"{', '.join(sorted(baseline['geos'])[:4])}.",
                geo=geo_key, ip=row.get("ip"), net=net)
        elif ctx.mature and net not in baseline["nets"] and not roams["net"]:
            add("new_network", f"Подсеть {net} ранее не встречалась у этого пользователя.",
                net=net, ip=row.get("ip"))
        if c["p_hour"] < P_TIME or c["p_dow"] < P_TIME:
            when = f"{c['hour']:02d}:00" + (", выходной" if c["weekday"] >= 5 else "")
            add("unusual_time", f"Вход в {when}; обычное время активности {_hours(baseline)}.",
                hour=c["hour"], weekday=c["weekday"], p_hour=round(c["p_hour"], 4))
        if ctx.n_failed >= FAILED_BURST:
            add("brute_success", f"Успешный вход сразу после {ctx.n_failed} неудачных попыток.",
                failed=ctx.n_failed, ip=row.get("ip"))
        if row.get("ip"):
            victims = store.failed_users_from_ip(row["ip"], row["ts"] - WINDOW, row["ts"])
            if len(set(victims) - {user}) >= SPRAY_USERS - 1:
                add("spray_success", f"Вход с адреса {row['ip']}, с которого только что подбирали пароль "
                                     f"к {len(victims)} учётным записям.", ip=row["ip"], accounts=len(victims))

    # --- Объёмные показатели сессии ----------------------------------------
    typical = baseline.get("typical", {})

    def norm(name: str) -> str:
        median, p95 = typical.get(name, [0, 0])
        return f"обычно {median:g}, 95-й перцентиль {p95:g}"

    if raw["n_downloads"] >= MIN_DOWNLOADS and z["n_downloads"] >= Z_SPIKE:
        add("mass_download", f"{raw['n_downloads']} скачиваний за сессию ({norm('n_downloads')}).",
            observed=raw["n_downloads"], z=round(z["n_downloads"], 1))
    if raw["mb_out"] >= MIN_MB_OUT and z["mb_out"] >= Z_SPIKE:
        median = typical.get("mb_out", [0, 0])[0]
        add("volume_spike", f"Выгружено {raw['mb_out']:.0f} МБ за сессию (обычно {median:.1f} МБ).",
            observed=raw["mb_out"], z=round(z["mb_out"], 1))
    if raw["n_sensitive"] >= MIN_SENSITIVE and z["n_sensitive"] >= Z_SPIKE:
        add("sensitive_spike", f"{raw['n_sensitive']} обращений к конфиденциальным ресурсам "
                               f"({norm('n_sensitive')}).",
            observed=raw["n_sensitive"], z=round(z["n_sensitive"], 1))
    if raw["n_records"] >= MIN_RECORDS and z["n_records"] >= Z_SPIKE:
        add("bulk_records", f"Просмотрено/выгружено {raw['n_records']} записей ({norm('n_records')}).",
            observed=raw["n_records"], z=round(z["n_records"], 1))
    if raw["n_events"] >= AUTOMATION_EVENTS and raw["rate"] >= AUTOMATION_RATE and z["rate"] >= Z_SPIKE:
        add("automation", f"{raw['n_events']} действий со скоростью {raw['rate']:.0f} в минуту — "
                          f"быстрее, чем работает человек.",
            observed=round(raw["rate"], 1), z=round(z["rate"], 1))
    if row["action"] == "device_connect":
        usual = typical.get("n_removable", [0, 0])
        if ctx.mature and usual[1] == 0 and baseline["stats"].get("n_removable", [0, 0])[0] == 0:
            add("removable_first", "Пользователь подключил съёмный носитель, хотя за весь период обучения "
                                   "не делал этого ни разу.", observed=raw["n_removable"])
        if raw["n_removable"] >= MIN_REMOVABLE and z["n_removable"] >= Z_SPIKE:
            add("removable_spike", f"{raw['n_removable']} подключений съёмных носителей за сессию "
                                   f"({norm('n_removable')}).",
                observed=raw["n_removable"], z=round(z["n_removable"], 1))
    if raw["n_denied"] >= DISCOVERY_DENIED:
        add("discovery", f"{raw['n_denied']} отказов в доступе за сессию: попытки открыть ресурсы "
                         f"вне своих полномочий.", observed=raw["n_denied"])

    # --- Привилегированные действия ----------------------------------------
    if row["category"] == "iam":
        if z["n_privileged"] >= 3.0:
            add("privileged_unusual",
                f"Действие «{action}» над учётной записью {row.get('target_user') or '—'}: "
                f"{raw['n_privileged']} привилегированных действий за сессию ({norm('n_privileged')}).",
                observed=raw["n_privileged"], action=action, target=row.get("target_user"))
        suspicious = c["p_hour"] < P_TIME or c["device_rarity"] >= 0.75 or c["geo_rarity"] >= 0.75 \
            or z["n_privileged"] >= 3.0
        if action == "role_change" and row.get("new_role") == "admin":
            target = row.get("target_user") or ""
            add("admin_grant", f"Пользователь выдал права администратора учётной записи {target}.",
                points=40 if target == user else None, target=target)
            if target and target != user:
                add("privilege_gained", f"Права администратора выданы пользователем {user}.",
                    subject=("user", target), granted_by=user)
        if action == "user_create" and suspicious:
            add("account_created", f"Создана учётная запись {row.get('target_user') or '—'} в нетипичном "
                                   f"контексте (время, устройство или частота действий).",
                target=row.get("target_user"))

    # --- ML-ансамбль --------------------------------------------------------
    if ctx.ml and ctx.ml["ensemble"] >= settings.ML_ALERT_THRESHOLD:
        s = ctx.ml["ensemble"]
        top = ", ".join(i["label"] for i in ctx.explain[:3]) or "совокупность признаков"
        add("ml_anomaly", f"Оценка аномальности {s:.2f} (порог {settings.ML_ALERT_THRESHOLD}). "
                          f"Главные отклонения: {top}.",
            points=round(INDICATORS["ml_anomaly"][1] * min(1.0, s), 1), score=round(s, 3),
            models={k: round(v, 3) for k, v in ctx.ml.items()})

    # --- Накопительные показатели: сутки и 7 суток ---------------------------
    # Проверяются последними: если по событию уже есть сессионный алерт уровня Medium и выше
    # (включая ML), сессия учтена им и из окон исключается.
    if ctx.window and not any(risk.severity(d.weight) != "low" for d in out):
        for period, rule in PERIOD_RULES.items():
            totals, z_period = ctx.window[period], ctx.window["z_" + period]
            stats = ctx.window["periods"][period]
            if totals["sessions"] < rule["min_sessions"]:
                continue
            exceeded = [m for m in features.WINDOW_METRICS
                        if totals[m] >= rule["minimum"][m] and z_period[m] >= Z_PERIOD
                        and totals[m] >= PERIOD_OVER_MAX * stats[m][4]]
            z_strong, over_strong = rule["strong"]
            strong = [m for m in exceeded if z_period[m] >= z_strong and totals[m] >= over_strong * stats[m][4]]
            if len(exceeded) < 2 and not strong:
                continue
            lead = max(exceeded, key=lambda m: z_period[m])
            t_from = row["ts"] - features.WEEK_SECONDS if period == "week" else features.day_start(row["ts"])
            points = None
            if period == "week":
                points = round(min(SLOW_POINTS_MAX, INDICATORS["slow_exfiltration"][1]
                                   + 10 * (z_period[lead] - Z_PERIOD)), 1)
            add(rule["indicator"],
                f"За {rule['title']} в {totals['sessions']} сессиях: {features.WINDOW_LABELS[lead]} — "
                f"{totals[lead]:g} (обычно {stats[lead][2]:g}, максимум за историю {stats[lead][4]:g}). "
                "Ни одна из этих сессий не превысила сессионных порогов.",
                points=points, dedup=rule["dedup"], observed=totals[lead], z=round(z_period[lead], 1),
                metric=features.WINDOW_LABELS[lead], period=rule["title"], sessions=totals["sessions"],
                typical=stats[lead][2], history_max=stats[lead][4],
                totals={features.WINDOW_LABELS[m]: totals[m] for m in features.WINDOW_METRICS},
                exceeded=[features.WINDOW_LABELS[m] for m in exceeded],
                window_from=t_from, window_to=row["ts"],
                session_ids=store.window_sessions(user, t_from, row["ts"], row["id"])[:80])
    return out
