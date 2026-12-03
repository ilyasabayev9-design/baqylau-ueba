"""Поисковый индекс событий в OpenSearch (EVENT_INDEX=opensearch).

Роли хранилищ разделены:

  * SQLite    — оперативное состояние детектора: события текущих сессий, профили,
                алерты, инциденты. Конвейеру нужна транзакционность и чтение
                «сразу после записи», поэтому признаки считаются по нему.
  * OpenSearch — долговременный индекс ECS-документов для поиска и расследований
                (threat hunting): `ueba-events-ГГГГ.ММ`, шаблон индекса с ECS-маппингом.

Доставка в индекс идёт по схеме «outbox»: фоновый поток читает из SQLite события
с id больше отметки (watermark) и отправляет их пачками через _bulk. Идентификатор
документа равен id события, поэтому повторная отправка ничего не дублирует, а при
недоступности OpenSearch события не теряются — индекс догонит после восстановления.

Клиент — httpx поверх REST API: зависимость уже есть в проекте, а запросы видны
целиком (удобно для проверки и для тестов без запущенного кластера).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
import uuid
from datetime import datetime, timezone

import httpx

from shared import settings

from . import db, store

log = logging.getLogger("ueba.indexer")

META_WATERMARK = "os_indexed_id"      # id последнего события, попавшего в индекс
META_PURGE = "os_purge_after"         # отложенная чистка: удалить документы с id больше этого
META_STAND = "stand_id"               # случайный идентификатор этой базы: чей индекс лежит в OpenSearch
MAPPING_VERSION = 2                   # увеличивается при изменении MAPPINGS: индекс перестраивается сам
BULK_SIZE = 1000

_KW = {"type": "keyword", "ignore_above": 1024}
_KW_TEXT = {**_KW, "fields": {"text": {"type": "text"}}}

# Явный маппинг по ECS 8.x. dynamic=false: поля, которых здесь нет, остаются в
# _source, но не индексируются — произвольные ключи из событий не могут раздуть
# маппинг (mapping explosion).
MAPPINGS = {
    "dynamic": False,
    "properties": {
        "@timestamp": {"type": "date"},
        "ecs": {"properties": {"version": _KW}},
        "event": {"properties": {
            "id": _KW, "kind": _KW, "category": _KW, "type": _KW, "action": _KW, "outcome": _KW,
            "code": _KW, "module": _KW, "dataset": _KW, "ingested": {"type": "date"}}},
        "user": {"properties": {
            "name": _KW, "full_name": _KW_TEXT, "roles": _KW,
            "group": {"properties": {"name": _KW}}, "target": {"properties": {"name": _KW}}}},
        "related": {"properties": {"user": _KW, "ip": {"type": "ip"}}},
        "source": {"properties": {
            "ip": {"type": "ip"},
            "geo": {"properties": {"country_iso_code": _KW, "country_name": _KW, "city_name": _KW}}}},
        "network": {"properties": {"name": _KW}},
        "device": {"properties": {"id": _KW}},
        "host": {"properties": {"name": _KW}},
        "user_agent": {"properties": {"original": _KW_TEXT}},
        "url": {"properties": {"path": _KW}},
        "file": {"properties": {"name": _KW, "path": _KW, "size": {"type": "long"}}},
        "http": {"properties": {"response": {"properties": {"body": {"properties": {"bytes": {"type": "long"}}}}}}},
        "labels": {"properties": {"session_id": _KW, "sensitivity": _KW}},
        "portal": {"properties": {
            "resource": {"properties": {"type": _KW, "id": _KW, "name": _KW, "records": {"type": "long"}}},
            # Из произвольных «деталей» события индексируется только то, по чему ищут правила
            # (новая роль при смене роли); остальные ключи остаются в _source.
            "details": {"properties": {"new_role": _KW}}}},
        "winlog": {"properties": {"event_id": {"type": "long"}, "logon": {"properties": {"type": _KW}}}},
        # Служебное пространство имён UEBA: id события в оперативном хранилище, строка для
        # поиска по подстроке и плоское представление события для таблицы в консоли.
        "ueba": {"properties": {
            "id": {"type": "long"},
            "search": {"type": "keyword", "ignore_above": 8000},
            "row": {"type": "object", "enabled": False}}},
    },
}

_SEARCH_FIELDS = ("user", "role", "dept", "action", "outcome", "ip", "device", "country", "city",
                  "res_type", "res_id", "res_name", "sensitivity", "target_user", "session", "source")


class IndexUnavailable(RuntimeError):
    """OpenSearch недоступен или отклонил запрос."""


def _index_month(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y.%m")


def _wildcard_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


class OpenSearchIndex:
    backend = "opensearch"
    PROBE_SECONDS = 10.0

    def __init__(self, url: str, prefix: str = "ueba-events", *, auth: tuple[str, str] | None = None,
                 verify: bool = True, transport: httpx.BaseTransport | None = None) -> None:
        self.url = url.rstrip("/")
        self.prefix = prefix
        self.pattern = f"{prefix}-*"
        self._client = httpx.Client(base_url=self.url, auth=auth, verify=verify, timeout=10, transport=transport)
        self._lock = threading.Lock()       # синхронизация и чистка — строго по очереди
        self._template_ready = False
        self._probed_at = 0.0
        self.healthy = False
        self.last_error: str | None = None

    # --- Низкий уровень -----------------------------------------------------
    def _request(self, method: str, path: str, *, ok: tuple[int, ...] = (200, 201), **kwargs) -> httpx.Response:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise IndexUnavailable(f"{exc.__class__.__name__}: {self.url}") from exc
        if response.status_code not in ok:
            raise IndexUnavailable(f"{method} {path} → {response.status_code}: {response.text[:300]}")
        return response

    def _fail(self, exc: IndexUnavailable) -> None:
        if self.healthy or self.last_error is None:     # не повторять одно и то же в журнале
            log.warning("OpenSearch unavailable: %s", exc)
        self.healthy, self.last_error = False, str(exc)
        self._template_ready = False

    # --- Индексы и шаблон ---------------------------------------------------
    def ensure_template(self) -> None:
        if self._template_ready:
            return
        self._request("PUT", f"/_index_template/{self.prefix}", json={
            "index_patterns": [self.pattern], "priority": 200,
            "_meta": {"stand_id": self._signature(), "description": "UEBA: события в формате ECS"},
            "template": {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
                         "mappings": MAPPINGS}})
        self._template_ready = True

    @staticmethod
    def _stand_id() -> str:
        stand = db.meta_get(META_STAND)
        if not stand:
            stand = uuid.uuid4().hex
            db.meta_set(META_STAND, stand)
        return stand

    def _signature(self) -> str:
        """Чей это индекс и по какой версии маппинга он построен."""
        return f"{self._stand_id()}/m{MAPPING_VERSION}"

    def _owner(self) -> str | None:
        """Идентификатор базы, по которой построен индекс (записан в шаблоне индекса)."""
        response = self._request("GET", f"/_index_template/{self.prefix}", ok=(200, 404))
        if response.status_code == 404:
            return None
        templates = response.json().get("index_templates") or [{}]
        return ((templates[0].get("index_template") or {}).get("_meta") or {}).get("stand_id")

    def reset(self) -> None:
        """Удалить все индексы событий (при первичном наполнении стенда)."""
        found = self._request("GET", f"/_cat/indices/{self.pattern}", params={"format": "json", "h": "index"},
                              ok=(200, 404))
        names = [item["index"] for item in found.json()] if found.status_code == 200 else []
        if names:
            self._request("DELETE", "/" + ",".join(names), ok=(200, 404))
            log.info("OpenSearch indices dropped: %s", ", ".join(names))
        self._template_ready = False

    def _purge(self, after_id: int) -> None:
        self._request("POST", f"/{self.pattern}/_delete_by_query",
                      params={"refresh": "true", "conflicts": "proceed", "ignore_unavailable": "true"},
                      json={"query": {"range": {"ueba.id": {"gt": after_id}}}})

    def _count(self) -> int:
        response = self._request("GET", f"/{self.pattern}/_count", params={"ignore_unavailable": "true"})
        return int(response.json().get("count", 0))

    # --- Доставка событий (outbox) ------------------------------------------
    @staticmethod
    def document(row: dict) -> dict:
        """ECS-документ события + служебный блок `ueba` для консоли."""
        doc = json.loads(row["doc"])
        flat = {k: v for k, v in row.items() if k != "doc"}
        words = [str(flat[k]) for k in _SEARCH_FIELDS if flat.get(k) not in (None, "")]
        full_name = (doc.get("user") or {}).get("full_name")
        if full_name:
            words.append(full_name)
        doc["ueba"] = {"id": flat["id"], "search": " ".join(words).lower(), "row": flat}
        return doc

    def _bulk(self, rows: list[dict]) -> int:
        lines = []
        for row in rows:
            lines.append(json.dumps({"index": {"_index": f"{self.prefix}-{_index_month(row['ts'])}",
                                               "_id": str(row["id"])}}))
            lines.append(json.dumps(self.document(row), ensure_ascii=False))
        response = self._request("POST", "/_bulk", content=("\n".join(lines) + "\n").encode("utf-8"),
                                 headers={"Content-Type": "application/x-ndjson"})
        body = response.json()
        failed = [item["index"] for item in body.get("items", []) if item.get("index", {}).get("status", 200) >= 300]
        if failed:
            # Документ, отвергнутый маппингом, повторять бессмысленно: фиксируем и идём дальше,
            # иначе один «плохой» документ остановил бы индексацию навсегда.
            log.error("OpenSearch rejected %d of %d documents, first: %s", len(failed), len(rows),
                      json.dumps(failed[0].get("error"), ensure_ascii=False)[:300])
        return len(failed)

    def sync(self, max_batches: int | None = None) -> int:
        """Отправить в индекс события, которых там ещё нет. Возвращает их число."""
        with self._lock:
            try:
                return self._sync(max_batches)
            except IndexUnavailable as exc:
                self._fail(exc)
                return 0

    def _sync(self, max_batches: int | None) -> int:
        mark = db.meta_get(META_WATERMARK)
        if mark is None or not self.healthy or time.monotonic() - self._probed_at >= self.PROBE_SECONDS:
            # Проверка связи и принадлежности индекса. Индекс строится заново, если:
            #   * эта база ещё не синхронизировалась (первый запуск, стенд наполнен заново);
            #   * в OpenSearch лежит индекс другой базы (один кластер на два стенда) или он
            #     построен по прежней версии маппинга;
            #   * индекс пуст, хотя события уже отправлялись (том OpenSearch пересоздан).
            # Без периодической проверки простаивающий индексатор этого бы не заметил.
            foreign = self._owner() != self._signature()
            empty = mark is not None and int(mark) > 0 and self._count() == 0
            self._probed_at = time.monotonic()
            if mark is None or foreign or empty:
                if mark is not None and int(mark) > 0:
                    log.info("OpenSearch index is %s: rebuilding from the operational store",
                             "from another database" if foreign else "empty")
                self.reset()
                db.meta_set(META_PURGE, "")
                db.meta_set(META_WATERMARK, "0")
                mark = "0"
        purge = db.meta_get(META_PURGE)
        if purge:
            self._purge(int(purge))
            db.meta_set(META_PURGE, "")
        self.ensure_template()
        if not self.healthy:
            log.info("OpenSearch connected: %s (indices %s)", self.url, self.pattern)
        self.healthy, self.last_error = True, None      # связь есть; дальше — только догоняющая индексация
        watermark, total, batches = int(mark), 0, 0
        while max_batches is None or batches < max_batches:
            rows = store.events_after(watermark, BULK_SIZE)
            if not rows:
                break
            self._bulk(rows)
            watermark = rows[-1]["id"]
            db.meta_set(META_WATERMARK, str(watermark))
            total += len(rows)
            batches += 1
        return total

    def rewind(self, event_id: int) -> None:
        """События с id больше event_id удалены из оперативного хранилища («сброс стенда»):
        запланировать их удаление из индекса и переиндексацию с этой отметки."""
        with self._lock:
            mark = db.meta_get(META_WATERMARK)
            if mark is None:
                return
            db.meta_set(META_PURGE, str(event_id))
            db.meta_set(META_WATERMARK, str(min(int(mark), event_id)))

    # --- Поиск --------------------------------------------------------------
    def search(self, *, user: str | None = None, action: str | None = None, ip: str | None = None,
               session: str | None = None, q: str | None = None, since: float | None = None,
               limit: int = 200) -> list[dict]:
        """Поиск по индексу; результат в том же виде, что и store.search()."""
        filters: list[dict] = []
        for field, value in (("user.name", user), ("event.action", action), ("labels.session_id", session)):
            if value:
                filters.append({"term": {field: value}})
        if ip:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                return []           # поле source.ip имеет тип ip: нестрогий ввод дал бы ошибку запроса
            filters.append({"term": {"source.ip": ip}})
        if since:
            filters.append({"range": {"@timestamp": {"gte": int(since * 1000), "format": "epoch_millis"}}})
        if q:
            filters.append({"wildcard": {"ueba.search": {"value": f"*{_wildcard_escape(q.lower())}*"}}})
        body = {
            "size": max(1, min(int(limit), 1000)),
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
            "sort": [{"@timestamp": "desc"}, {"ueba.id": "desc"}],
            "_source": ["ueba.row"],
        }
        return [hit["_source"]["ueba"]["row"] for hit in self._search(body)]

    def _search(self, body: dict) -> list[dict]:
        try:
            response = self._request("POST", f"/{self.pattern}/_search", json=body,
                                     params={"ignore_unavailable": "true"})
        except IndexUnavailable as exc:
            self._fail(exc)         # консоль сразу покажет, что поиск идёт по оперативному хранилищу
            raise
        return response.json()["hits"]["hits"]

    def get_doc(self, event_id: int) -> dict | None:
        hits = self._search({"size": 1, "query": {"term": {"ueba.id": event_id}}})
        if not hits:
            return None
        doc = hits[0]["_source"]
        doc.pop("ueba", None)
        return doc

    def stats(self) -> dict:
        mark = int(db.meta_get(META_WATERMARK) or 0)
        return {"backend": self.backend, "healthy": self.healthy, "indexed": mark,
                "pending": max(0, store.max_event_id() - mark), "indices": self.pattern,
                "error": self.last_error}

    def close(self) -> None:
        self._client.close()


class Indexer:
    """Фоновый поток, который держит индекс в актуальном состоянии."""

    def __init__(self, index: OpenSearchIndex) -> None:
        self.index = index
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="os-indexer", daemon=True)
        self._thread.start()

    def wake(self) -> None:
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.index.close()

    def _run(self) -> None:
        while not self._stop.is_set():
            sent = self.index.sync(max_batches=20)
            if sent == 0:
                # Событий нет — ждём сигнала от конвейера; при недоступном OpenSearch опрашиваем реже.
                self._wake.wait(1.0 if self.index.healthy else 5.0)
            self._wake.clear()


def from_settings() -> OpenSearchIndex | None:
    if settings.EVENT_INDEX == "sqlite":
        return None
    if settings.EVENT_INDEX != "opensearch":
        raise ValueError(f"EVENT_INDEX={settings.EVENT_INDEX!r}: ожидается sqlite или opensearch")
    auth = (settings.OPENSEARCH_USER, settings.OPENSEARCH_PASSWORD) if settings.OPENSEARCH_USER else None
    return OpenSearchIndex(settings.OPENSEARCH_URL, settings.OPENSEARCH_INDEX_PREFIX, auth=auth,
                           verify=settings.OPENSEARCH_VERIFY_TLS)
