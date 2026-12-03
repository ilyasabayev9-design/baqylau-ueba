"""Risk Engine — динамический риск субъекта (пользователя или сущности).

Каждый активный алерт вносит «очки риска» (points). Вклад затухает
экспоненциально с периодом полураспада RISK_HALF_LIFE_HOURS, а сумма
переводится в шкалу 0–100 насыщающей функцией:

    S     = Σ points_i · 0.5 ^ (возраст_i / T½)
    risk  = 100 · (1 − e^(−S / K))

Так один слабый индикатор даёт низкий риск, а совпадение нескольких
независимых индикаторов быстро поднимает его до High / Critical. Со временем
риск сам снижается, если новых отклонений нет.
"""
from __future__ import annotations

import math

from shared import settings

from . import db

LEVELS = [(30, "low"), (60, "medium"), (80, "high"), (100, "critical")]
LEVEL_TITLES = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
ACTIVE_STATUSES = ("new", "ack")


def level(score: float) -> str:
    """Уровни из ТЗ: 0–30 Low, 31–60 Medium, 61–80 High, 81–100 Critical."""
    value = round(score)
    for bound, name in LEVELS:
        if value <= bound:
            return name
    return "critical"


def access_mode(score: float) -> str:
    """Решение адаптивного доступа по риску субъекта: allow / restrict / deny (см. portal/trust.py)."""
    value = round(score)
    if value >= settings.ACCESS_DENY_RISK:
        return "deny"
    if value >= settings.ACCESS_RESTRICT_RISK:
        return "restrict"
    return "allow"


def severity(points: float) -> str:
    """Критичность отдельного алерта по его весу."""
    if points < 13:
        return "low"
    if points < 25:
        return "medium"
    if points < 35:
        return "high"
    return "critical"


def aggregate(weighted_points: float) -> float:
    return 100.0 * (1.0 - math.exp(-weighted_points / settings.RISK_SATURATION))


def decay(age_seconds: float) -> float:
    return 0.5 ** (max(age_seconds, 0.0) / (settings.RISK_HALF_LIFE_HOURS * 3600))


def _horizon(now: float) -> float:
    return now - settings.RISK_HALF_LIFE_HOURS * 3600 * 10


def score(subject_type: str, subject_id: str, now: float) -> float:
    rows = db.get().execute(
        "SELECT points, updated FROM alerts WHERE subject_type=? AND subject_id=? "
        "AND status IN ('new','ack') AND updated>=? AND updated<=?",
        (subject_type, subject_id, _horizon(now), now + 1)).fetchall()
    return aggregate(sum(r["points"] * decay(now - r["updated"]) for r in rows))


def scores(now: float, subject_type: str | None = None) -> dict[tuple[str, str], dict]:
    """Текущий риск всех субъектов с активными алертами."""
    sql = ("SELECT subject_type, subject_id, points, updated, indicator FROM alerts "
           "WHERE status IN ('new','ack') AND updated>=?")
    params: list = [_horizon(now)]
    if subject_type:
        sql += " AND subject_type=?"
        params.append(subject_type)
    acc: dict[tuple[str, str], dict] = {}
    for r in db.get().execute(sql, params).fetchall():
        item = acc.setdefault((r["subject_type"], r["subject_id"]), {"sum": 0.0, "alerts": 0, "indicators": {}})
        weighted = r["points"] * decay(now - r["updated"])
        item["sum"] += weighted
        item["alerts"] += 1
        item["indicators"][r["indicator"]] = item["indicators"].get(r["indicator"], 0.0) + weighted
    for item in acc.values():
        item["risk"] = round(aggregate(item.pop("sum")), 1)
        item["level"] = level(item["risk"])
        item["indicators"] = [k for k, _ in sorted(item["indicators"].items(), key=lambda kv: -kv[1])[:4]]
    return acc


def record(subject_type: str, subject_id: str, now: float, value: float) -> None:
    """Сохранить точку истории риска, если значение заметно изменилось."""
    conn = db.get()
    last = conn.execute(
        "SELECT score FROM risk_history WHERE subject_type=? AND subject_id=? ORDER BY id DESC LIMIT 1",
        (subject_type, subject_id)).fetchone()
    if last is None or abs(last["score"] - value) >= 0.5:
        conn.execute("INSERT INTO risk_history(subject_type, subject_id, ts, score) VALUES(?,?,?,?)",
                     (subject_type, subject_id, now, round(value, 1)))
