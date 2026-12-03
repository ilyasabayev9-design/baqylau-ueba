"""Журнал аудита портала и его доставка в UEBA.

Каждое значимое действие пользователя записывается в локальный файл
data/portal_audit.jsonl и отправляется в UEBA (POST /api/v1/ingest).
Отправка идёт из фонового потока: недоступность UEBA не должна мешать
работе портала. В Kafka события публикует API приёма UEBA (он же шлюз для
источников), поэтому самому порталу клиент Kafka не нужен.
"""
from __future__ import annotations

import json
import logging
import queue
import threading
import time

import httpx

from shared import settings

log = logging.getLogger("portal.audit")

_queue: queue.Queue = queue.Queue(maxsize=10_000)
_started = False
_lock = threading.Lock()
_file_lock = threading.Lock()


def _worker() -> None:
    client = httpx.Client(timeout=5)
    while True:
        batch = [_queue.get()]
        while len(batch) < 100:
            try:
                batch.append(_queue.get_nowait())
            except queue.Empty:
                break
        for attempt in range(3):
            try:
                r = client.post(f"{settings.UEBA_URL}/api/v1/ingest", json={"events": batch},
                                headers={"X-API-Key": settings.INGEST_API_KEY})
                if r.status_code < 500:
                    if r.status_code >= 400:
                        log.warning("UEBA rejected the batch: %s %s", r.status_code, r.text[:200])
                    break
            except httpx.HTTPError as exc:
                log.warning("UEBA unreachable (%s), attempt %d", exc.__class__.__name__, attempt + 1)
            time.sleep(1.5 * (attempt + 1))


def emit(event: dict) -> None:
    global _started
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    with _file_lock, open(settings.DATA_DIR / "portal_audit.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
    with _lock:
        if not _started:
            threading.Thread(target=_worker, name="audit-shipper", daemon=True).start()
            _started = True
    try:
        _queue.put_nowait(event)
    except queue.Full:
        log.error("audit queue is full, event kept only in the local journal")
