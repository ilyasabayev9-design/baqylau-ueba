"""Адаптивный доступ: портал исполняет решение UEBA о доверии к пользователю.

Идея Zero Trust (NIST SP 800-207): доверие к субъекту не выдаётся один раз при
входе, а пересматривается непрерывно. UEBA выступает источником решения — она
знает текущий риск пользователя, — а портал его исполняет:

  * allow    — риск Low/Medium: работа без ограничений;
  * restrict — риск High: сессия остаётся, но выгрузка данных, конфиденциальные
               документы и изменения недоступны;
  * deny     — риск Critical: сессия завершается, вход невозможен, пока аналитик
               не разберёт инцидент или риск не снизится сам.

Если UEBA недоступна, портал продолжает работать без ограничений (fail-open):
для учебного портала доступность важнее; для критичных систем выбирают обратное.
"""
from __future__ import annotations

import logging
import threading
import time

import httpx

from shared import settings

log = logging.getLogger("portal.trust")

CACHE_SECONDS = 2.0      # решение переспрашивается не чаще, чем раз в 2 с на пользователя
ALLOW = {"mode": "allow", "risk": 0.0, "level": "low", "source": "disabled"}

_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()
_client = httpx.Client(timeout=1.5)
_reported_down = False


def _fetch(username: str) -> dict:
    response = _client.get(f"{settings.UEBA_URL}/api/v1/access/{username}",
                           headers={"X-API-Key": settings.INGEST_API_KEY})
    response.raise_for_status()
    return response.json()


def decision(username: str) -> dict:
    """Текущее решение о доступе для пользователя: {"mode", "risk", "level", "source"}."""
    global _reported_down
    if not settings.ADAPTIVE_ACCESS:
        return ALLOW
    now = time.monotonic()
    with _lock:
        cached = _cache.get(username)
        if cached and now - cached[0] < CACHE_SECONDS:
            return cached[1]
    try:
        data = _fetch(username)
        result = {"mode": data["mode"], "risk": data["risk"], "level": data["level"], "source": "ueba"}
        _reported_down = False
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        if not _reported_down:
            log.warning("UEBA access decision unavailable (%s): portal works without restrictions",
                        exc.__class__.__name__)
            _reported_down = True
        result = {**ALLOW, "source": "unavailable"}
    with _lock:
        _cache[username] = (now, result)
    return result


def forget(username: str | None = None) -> None:
    """Сбросить кэш решений (после блокировки/разблокировки и в тестах)."""
    with _lock:
        if username is None:
            _cache.clear()
        else:
            _cache.pop(username, None)
