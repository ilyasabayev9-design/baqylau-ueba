"""Имитация времени события для демонстраций.

Защита диплома может проходить в любое время суток, а сценарию нужен, например,
«ночной вход». Поэтому в демо-режиме метка времени события сдвигается на целое
число часов назад так, чтобы попасть в нужный интервал. Сдвиг постоянен в
пределах сессии, поэтому порядок и интервалы между событиями сохраняются.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from shared.settings import TZ

KINDS = {
    "work": "Рабочее время (типичное)",
    "real": "Реальное текущее время",
    "evening": "Поздний вечер (22:00)",
    "night": "Ночь (03:00)",
}


def _fits(kind: str, t: datetime) -> bool:
    if kind == "work":
        return t.weekday() < 5 and 10 <= t.hour < 17
    if kind == "evening":
        return t.hour == 22
    if kind == "night":
        return t.hour == 3
    return True


def shifted_now(kind: str, now: datetime | None = None) -> datetime:
    """Ближайший к `now` момент в прошлом (с шагом 1 час), попадающий в интервал `kind`."""
    now = now or datetime.now(TZ)
    if kind not in KINDS or kind == "real":
        return now
    for hours in range(0, 24 * 8):
        t = now - timedelta(hours=hours)
        if _fits(kind, t):
            return t
    return now


def shift_seconds(kind: str, now: datetime | None = None) -> float:
    now = now or datetime.now(TZ)
    return (shifted_now(kind, now) - now).total_seconds()
