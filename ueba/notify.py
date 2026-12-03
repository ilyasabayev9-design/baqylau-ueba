"""Уведомления об инцидентах во внешние каналы.

Алерты видны в консоли, но дежурный аналитик не смотрит в неё постоянно. Поэтому
при открытии инцидента (риск субъекта достиг High) и при его эскалации до Critical
формируется уведомление и отправляется в настроенные каналы:

  * webhook  — POST с JSON на NOTIFY_WEBHOOK_URL (Slack/Mattermost-совместимое поле
               `text` плюс структурированные данные инцидента);
  * telegram — сообщение ботом (NOTIFY_TELEGRAM_TOKEN, NOTIFY_TELEGRAM_CHAT).

Если каналы не настроены, уведомление всё равно записывается в журнал (канал
«console») — так на стенде видно, что и когда было бы отправлено.

Доставка отделена от детекции: запись в таблицу `notifications` делается в той же
транзакции, что и инцидент, а отправляет её фоновый поток с повторами. Недоступный
канал не тормозит конвейер и не теряет уведомление. Секреты (токен бота, адрес
webhook) в журнал и в тексты ошибок не попадают.
"""
from __future__ import annotations

import logging
import threading
import time

import httpx

from shared import settings

from . import db, risk
from .detectors import INDICATORS

log = logging.getLogger("ueba.notify")

MAX_ATTEMPTS = 3
REALTIME_WINDOW = 600     # уведомляем только о событиях «сейчас»; воспроизведение истории молчит
KINDS = {"opened": "открыт инцидент", "escalated": "инцидент достиг уровня Critical"}
SUBJECTS = {"user": "пользователь", "ip": "IP-адрес"}


def channels() -> list[str]:
    found = []
    if settings.NOTIFY_WEBHOOK_URL.startswith(("http://", "https://")):
        found.append("webhook")
    if settings.NOTIFY_TELEGRAM_TOKEN and settings.NOTIFY_TELEGRAM_CHAT:
        found.append("telegram")
    return found


def message(incident_id: int, kind: str, subject_type: str, subject_id: str, title: str, peak: float,
            indicators: list[str]) -> str:
    names = [INDICATORS[i][0] for i in indicators if i in INDICATORS][:6]
    return "\n".join([
        f"UEBA: {KINDS[kind]} #{incident_id} — {title}",
        f"Субъект: {subject_id} ({SUBJECTS.get(subject_type, subject_type)})",
        f"Риск: {round(peak)} из 100 ({risk.LEVEL_TITLES[risk.level(peak)]})",
        "Индикаторы: " + ("; ".join(names) or "—"),
        f"{settings.UEBA_PUBLIC_URL}/#/incidents/{incident_id}",
    ])


def enqueue(incident_id: int, kind: str, subject_type: str, subject_id: str, title: str, peak: float,
            indicators: list[str], now: float) -> int:
    """Поставить уведомление в очередь (без commit — фиксирует вызывающий код вместе с инцидентом)."""
    if abs(time.time() - now) > REALTIME_WINDOW:
        return 0
    text = message(incident_id, kind, subject_type, subject_id, title, peak, indicators)
    conn = db.get()
    targets = channels()
    for channel in targets or ["console"]:
        conn.execute(
            "INSERT INTO notifications(created, incident_id, kind, channel, status, text) VALUES(?,?,?,?,?,?)",
            (now, incident_id, kind, channel, "pending" if targets else "logged", text))
    return len(targets) or 1


def _send(client: httpx.Client, row) -> None:
    if row["channel"] == "webhook":
        response = client.post(settings.NOTIFY_WEBHOOK_URL, json={
            "text": row["text"], "event": f"incident_{row['kind']}", "incident_id": row["incident_id"],
            "source": "baqylau-ueba"})
    elif row["channel"] == "telegram":
        response = client.post(
            f"https://api.telegram.org/bot{settings.NOTIFY_TELEGRAM_TOKEN}/sendMessage",
            json={"chat_id": settings.NOTIFY_TELEGRAM_CHAT, "text": row["text"], "disable_web_page_preview": True})
    else:
        raise ValueError(f"unknown channel {row['channel']}")
    if response.status_code >= 300:
        raise RuntimeError(f"канал ответил {response.status_code}")


def deliver_pending(client: httpx.Client | None = None) -> int:
    """Отправить уведомления из очереди. Возвращает число успешно доставленных."""
    conn = db.get()
    rows = conn.execute("SELECT * FROM notifications WHERE status='pending' ORDER BY id LIMIT 20").fetchall()
    if not rows:
        return 0
    own = client is None
    client = client or httpx.Client(timeout=8)
    sent = 0
    try:
        for row in rows:
            try:
                _send(client, row)
                conn.execute("UPDATE notifications SET status='sent', sent=?, attempts=attempts+1, error=NULL "
                             "WHERE id=?", (time.time(), row["id"]))
                sent += 1
            except Exception as exc:
                # В текст ошибки идёт только класс исключения или код ответа: в сообщениях httpx
                # встречается адрес запроса, а в нём — токен бота.
                reason = str(exc) if isinstance(exc, RuntimeError) else exc.__class__.__name__
                attempts = row["attempts"] + 1
                conn.execute("UPDATE notifications SET attempts=?, status=?, error=? WHERE id=?",
                             (attempts, "failed" if attempts >= MAX_ATTEMPTS else "pending", reason, row["id"]))
                log.warning("notification #%d via %s not delivered (attempt %d): %s",
                            row["id"], row["channel"], attempts, reason)
            conn.commit()
    finally:
        if own:
            client.close()
    return sent


def for_incident(incident_id: int) -> list[dict]:
    return [dict(r) for r in db.get().execute(
        "SELECT id, created, kind, channel, status, attempts, sent, error, text FROM notifications "
        "WHERE incident_id=? ORDER BY id", (incident_id,))]


class Sender:
    """Фоновый поток доставки."""

    def __init__(self, interval: float = 2.0) -> None:
        self._interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="notify-sender", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                deliver_pending()
            except Exception:
                log.exception("notification delivery failed")
            self._stop.wait(self._interval)
