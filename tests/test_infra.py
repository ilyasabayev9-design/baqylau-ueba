"""Тесты инфраструктурных адаптеров: шина Kafka и индекс OpenSearch.

Брокер и кластер здесь не нужны: вместо клиентов Kafka подставляются заглушки,
а OpenSearch имитируется транспортом httpx (проверяются и запросы, и логика
доставки). Работа с настоящими Kafka и OpenSearch проверяется на стенде
docker compose — см. README.
"""
import fnmatch
import json
import threading
import time

import httpx
import pytest

from ueba import db, indexer, store
from ueba.bus import BusUnavailable, InMemoryBus, KafkaBus
from ueba.pipeline import Pipeline

TOPIC = "ueba.raw-events"


# --- Kafka -----------------------------------------------------------------

class FakeRecord:
    def __init__(self, value: bytes) -> None:
        self.value = value


class FakeConsumer:
    def __init__(self, batches: list[list[bytes]]) -> None:
        self.batches = list(batches)
        self.commits = 0
        self.closed = False
        self.broker_down = False

    def poll(self, timeout_ms: int = 0, max_records: int | None = None) -> dict:
        if self.batches:
            return {("partition", 0): [FakeRecord(v) for v in self.batches.pop(0)]}
        time.sleep(0.01)
        return {}

    def commit(self) -> None:
        self.commits += 1

    def assignment(self) -> set:
        return {"p0"}

    def end_offsets(self, partitions: list, timeout_ms: int | None = None) -> dict:
        if self.broker_down:
            raise TimeoutError("broker does not answer")
        return {p: 7 for p in partitions}

    def position(self, partition) -> int:
        return 4

    def close(self) -> None:
        self.closed = True


class FakeFuture:
    def add_errback(self, fn):
        return self


class FakeProducer:
    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes, bytes | None]] = []
        self.flushed = 0

    def send(self, topic, value=None, key=None):
        self.sent.append((topic, value, key))
        return FakeFuture()

    def flush(self, timeout=None) -> None:
        self.flushed += 1

    def close(self, timeout=None) -> None:
        pass


def _wait(condition, timeout: float = 3.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return False


def _encode(*messages) -> list[bytes]:
    return [json.dumps(m).encode() for m in messages]


def test_kafka_publish_serializes_json_and_keys_by_user():
    producer = FakeProducer()
    bus = KafkaBus("broker:9092", "group", producer_factory=lambda: producer)
    bus.publish(TOPIC, {"username": "A.Sadykova", "action": "login_success", "note": "привет"})
    bus.publish(TOPIC, {"action": "page_view"})
    bus.flush()
    (topic, value, key), (_, _, no_key) = producer.sent
    assert topic == TOPIC and key == b"a.sadykova" and no_key is None       # ключ = пользователь → порядок в разделе
    assert json.loads(value)["note"] == "привет"
    assert producer.flushed == 1


def test_kafka_publish_reports_unavailable_broker():
    def no_broker():
        raise ConnectionError("no brokers")

    bus = KafkaBus("broker:9092", "group", producer_factory=no_broker)
    with pytest.raises(BusUnavailable):
        bus.publish(TOPIC, {"username": "u"})


def test_kafka_consumer_commits_only_after_the_handler():
    consumer = FakeConsumer([_encode({"n": 1}, {"n": 2}) + [b"not json", b"[1, 2]"], _encode({"n": 3})])
    created, seen = [], []
    bus = KafkaBus("broker:9092", "group", consumer_factory=lambda topic: consumer, topic_creator=created.append)
    bus.subscribe(TOPIC, lambda batch: seen.append((list(batch), consumer.commits)))
    bus.start()
    assert _wait(lambda: len(seen) == 2 and consumer.commits == 2)
    bus.stop()
    assert created == [TOPIC]
    assert seen[0] == ([{"n": 1}, {"n": 2}], 0)       # смещение ещё не зафиксировано, когда пачка обрабатывается
    assert seen[1] == ([{"n": 3}], 1)
    assert bus.skipped == 2                           # мусор не роняет потребителя
    assert bus.depth(TOPIC) == 3                      # отставание: 7 − 4
    assert consumer.closed and bus.health()["kind"] == "kafka"


def test_kafka_consumer_survives_handler_errors_and_reconnects():
    consumer = FakeConsumer([_encode({"n": 1}), _encode({"n": 2})])
    attempts, seen = [], []

    def factory(topic):
        attempts.append(topic)
        if len(attempts) == 1:
            raise ConnectionError("broker is starting")
        return consumer

    def handler(batch):
        seen.append(batch[0]["n"])
        if batch[0]["n"] == 1:
            raise RuntimeError("boom")

    bus = KafkaBus("broker:9092", "group", consumer_factory=factory, topic_creator=lambda t: None)
    bus.RETRY_SECONDS = 0.01
    bus.subscribe(TOPIC, handler)
    bus.start()
    assert bus.health()["connected"] is False or len(attempts) > 1
    assert _wait(lambda: seen == [1, 2] and consumer.commits == 2)
    bus.stop()
    assert len(attempts) == 2 and bus.health()["connected"] is True


def test_kafka_health_follows_broker_availability():
    consumer = FakeConsumer([])
    bus = KafkaBus("broker:9092", "group", consumer_factory=lambda topic: consumer, topic_creator=lambda t: None)
    bus.subscribe(TOPIC, lambda batch: None)
    bus.start()
    assert _wait(lambda: bus.health()["connected"])
    consumer.broker_down = True          # poll() при этом продолжает молча возвращать пустоту
    assert _wait(lambda: not bus.health()["connected"], timeout=4)
    consumer.broker_down = False
    assert _wait(lambda: bus.health()["connected"], timeout=4)
    bus.stop()


def test_memory_bus_reports_overflow():
    bus = InMemoryBus(max_queue=1)
    bus.publish(TOPIC, {"n": 1})
    bus._queue(TOPIC).put = lambda *a, **k: (_ for _ in ()).throw(__import__("queue").Full())
    with pytest.raises(BusUnavailable):
        bus.publish(TOPIC, {"n": 2})


# --- OpenSearch ------------------------------------------------------------

def _dig(doc: dict, path: str):
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


class FakeOpenSearch:
    """Минимальная имитация REST API OpenSearch для httpx.MockTransport."""

    def __init__(self) -> None:
        self.docs: dict[tuple[str, str], dict] = {}
        self.templates: dict[str, dict] = {}
        self.down = False
        self.searches: list[dict] = []
        self.lock = threading.Lock()

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _matches(self, doc: dict, clause: dict) -> bool:
        kind, body = next(iter(clause.items()))
        field, value = next(iter(body.items()))
        if kind == "term":
            found = _dig(doc, field)
            return value in found if isinstance(found, list) else found == value
        if kind == "range":
            ts = doc["ueba"]["row"]["ts"] * 1000 if field == "@timestamp" else _dig(doc, field)
            return ts >= value["gte"] if "gte" in value else ts > value["gt"]
        if kind == "wildcard":
            pattern = value["value"].replace("\\*", "[*]").replace("\\?", "[?]").replace("\\\\", "\\")
            return fnmatch.fnmatchcase(_dig(doc, field), pattern)
        raise AssertionError(f"unexpected clause {clause}")

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("connection refused", request=request)
        path, method = request.url.path, request.method
        with self.lock:
            if path.startswith("/_cat/indices/"):
                return httpx.Response(200, json=[{"index": i} for i in sorted({i for i, _ in self.docs})])
            if path.startswith("/_index_template/"):
                name = path.rsplit("/", 1)[1]
                if method == "GET":
                    if name not in self.templates:
                        return httpx.Response(404, json={"error": "index_template_missing_exception"})
                    return httpx.Response(200, json={"index_templates": [
                        {"name": name, "index_template": self.templates[name]}]})
                self.templates[name] = json.loads(request.content)
                return httpx.Response(200, json={"acknowledged": True})
            if method == "DELETE":
                names = set(path.lstrip("/").split(","))
                self.docs = {k: v for k, v in self.docs.items() if k[0] not in names}
                return httpx.Response(200, json={"acknowledged": True})
            if path == "/_bulk":
                lines = request.content.decode().strip().split("\n")
                for meta, doc in zip(lines[::2], lines[1::2]):
                    action = json.loads(meta)["index"]
                    self.docs[(action["_index"], action["_id"])] = json.loads(doc)
                return httpx.Response(200, json={"errors": False, "items": [{"index": {"status": 201}}] * (len(lines) // 2)})
            if path.endswith("/_count"):
                return httpx.Response(200, json={"count": len(self.docs)})
            body = json.loads(request.content)
            if path.endswith("/_delete_by_query"):
                keep = {k: v for k, v in self.docs.items() if not self._matches(v, body["query"])}
                deleted, self.docs = len(self.docs) - len(keep), keep
                return httpx.Response(200, json={"deleted": deleted})
            if path.endswith("/_search"):
                self.searches.append(body)
                query = body["query"]
                clauses = query["bool"]["filter"] if "bool" in query else [] if "match_all" in query else [query]
                hits = [d for d in self.docs.values() if all(self._matches(d, c) for c in clauses)]
                hits.sort(key=lambda d: (d["ueba"]["row"]["ts"], d["ueba"]["id"]), reverse=True)
                return httpx.Response(200, json={"hits": {"hits": [{"_source": d} for d in hits[:body["size"]]]}})
        return httpx.Response(400, json={"error": f"unsupported {method} {path}"})


def _event(i: int, user: str = "a.nurlanov", **extra) -> dict:
    return {"source": "portal", "ts": f"2026-11-0{1 + i % 5}T10:{i % 60:02d}:00+05:00", "action": "file_download",
            "username": user, "full_name": "Айдос Нурланов", "role": "teacher", "department": "Кафедра ИТ",
            "ip": "10.10.1.21", "device_id": "WS-101", "session_id": f"s-{user}",
            "resource": {"type": "file", "id": f"doc-{i}", "name": f"Ведомость_{i}.xlsx", "bytes": 1000}, **extra}


@pytest.fixture()
def stand(tmp_path):
    db.configure(tmp_path / "ueba.db")
    db.init()
    pipeline = Pipeline()
    pipeline.process_batch([_event(i) for i in range(5)] + [_event(9, user="o.volkova", ip="203.0.113.7")], detect=False)
    fake = FakeOpenSearch()
    index = indexer.OpenSearchIndex("http://opensearch:9200", transport=fake.transport())
    yield pipeline, fake, index
    index.close()


def test_redelivered_events_are_stored_once(stand):
    pipeline, _, _ = stand
    again = pipeline.process_batch([_event(0), _event(1), _event(40)], detect=False)
    assert again == {"stored": 1, "rejected": 0, "duplicates": 2, "alerts": 0}
    assert db.get().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 7
    assert pipeline.stats["duplicates"] == 2


def test_database_of_previous_version_is_migrated(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, ingested REAL NOT NULL, "
                "source TEXT, category TEXT, action TEXT, outcome TEXT, user TEXT, role TEXT, dept TEXT, session TEXT, "
                "ip TEXT, device TEXT, country TEXT, city TEXT, res_type TEXT, res_id TEXT, res_name TEXT, "
                "sensitivity TEXT, bytes INTEGER, records INTEGER, target_user TEXT, doc TEXT NOT NULL)")
    old.execute("INSERT INTO events(ts, ingested, user, doc) VALUES(1, 1, 'old', '{}')")
    old.commit()
    old.close()
    db.configure(path)
    db.init()
    result = Pipeline().process_batch([_event(1), _event(1)], detect=False)
    assert result["stored"] == 1 and result["duplicates"] == 1 and store.max_event_id() == 2


def test_sync_indexes_every_event_once(stand):
    _, fake, index = stand
    assert index.sync() == 6 and index.healthy
    assert index.sync() == 0                                         # повторный проход ничего не дублирует
    assert sorted(int(i) for _, i in fake.docs) == [1, 2, 3, 4, 5, 6]     # _id документа = id события
    assert {name for name, _ in fake.docs} == {"ueba-events-2026.11"}
    template = fake.templates["ueba-events"]
    assert template["index_patterns"] == ["ueba-events-*"]
    assert template["template"]["mappings"]["dynamic"] is False       # произвольные поля не раздувают маппинг
    doc = fake.docs[("ueba-events-2026.11", "1")]
    assert doc["ecs"]["version"] and doc["user"]["name"] == "a.nurlanov" and doc["source"]["ip"] == "10.10.1.21"
    assert "айдос нурланов" in doc["ueba"]["search"] and doc["ueba"]["row"]["id"] == 1
    assert index.stats()["pending"] == 0 and index.stats()["indexed"] == 6


def test_events_are_not_lost_while_opensearch_is_down(stand):
    pipeline, fake, index = stand
    fake.down = True
    assert index.sync() == 0 and not index.healthy and index.last_error
    assert db.meta_get(indexer.META_WATERMARK) is None               # отметка не сдвинулась
    pipeline.process_batch([_event(20)], detect=False)
    fake.down = False
    assert index.sync() == 7 and index.healthy and len(fake.docs) == 7


def test_new_database_replaces_stale_indices(stand):
    _, fake, index = stand
    fake.docs[("ueba-events-2025.01", "999")] = {"ueba": {"id": 999, "row": {"ts": 0.0}, "search": ""}}
    index.sync()
    assert ("ueba-events-2025.01", "999") not in fake.docs and len(fake.docs) == 6


def test_empty_index_is_rebuilt_after_reconnect(stand):
    _, fake, index = stand
    index.sync()
    fake.docs.clear()                    # том OpenSearch пересоздан: индекс пуст, а отметка в SQLite осталась
    assert index.sync() == 0             # между проверками связи простаивающий индексатор этого не видит
    index.PROBE_SECONDS = 0              # …но очередная проверка обнаруживает пустой индекс
    assert index.sync() == 6 and len(fake.docs) == 6


def test_two_databases_do_not_mix_in_one_cluster(stand, tmp_path):
    _, fake, index = stand
    first = db.path()
    index.sync()
    db.configure(tmp_path / "other.db")                     # второй стенд смотрит на тот же OpenSearch
    db.init()
    Pipeline().process_batch([_event(50, user="o.volkova"), _event(51, user="o.volkova")], detect=False)
    other = indexer.OpenSearchIndex("http://opensearch:9200", transport=fake.transport())
    assert other.sync() == 2 and {d["user"]["name"] for d in fake.docs.values()} == {"o.volkova"}
    other.close()
    db.configure(first)                                     # первый стенд вернулся: индекс теперь чужой
    back = indexer.OpenSearchIndex("http://opensearch:9200", transport=fake.transport())
    assert back.sync() == 6 and len(fake.docs) == 6
    assert [r["id"] for r in back.search()] == [r["id"] for r in store.search()]
    back.close()


def test_rewind_purges_removed_events_and_reindexes(stand):
    pipeline, fake, index = stand
    index.sync()
    conn = db.get()
    conn.execute("DELETE FROM events WHERE id>4")                    # «сброс стенда» к отметке 4
    conn.commit()
    index.rewind(4)
    pipeline.process_batch([_event(30)], detect=False)
    assert index.sync() == 1
    assert sorted(int(i) for _, i in fake.docs) == [1, 2, 3, 4, 7]


def test_search_matches_the_sqlite_search(stand):
    _, fake, index = stand
    index.sync()

    def same(**params):
        found = index.search(**params)
        assert [r["id"] for r in found] == [r["id"] for r in store.search(**params)], params
        return found

    assert len(same()) == 6
    assert len(same(user="o.volkova")) == 1
    assert len(same(ip="10.10.1.21", action="file_download")) == 5
    assert len(same(session="s-a.nurlanov", limit=2)) == 2
    assert len(same(q="Ведомость_3")) == 1
    assert same(q="100%") == [] and same(q="*") == []                # спецсимволы — это текст, а не шаблон
    assert index.search(ip="10.10.1.21' OR 1=1") == []               # некорректный IP не уходит в запрос
    row = same(user="o.volkova")[0]
    assert row["country"] == "NL" and row["device"] == "WS-101" and row["res_name"] == "Ведомость_9.xlsx"
    assert fake.searches[-1]["_source"] == ["ueba.row"]


def test_get_doc_returns_plain_ecs_document(stand):
    _, _, index = stand
    index.sync()
    doc = index.get_doc(6)
    assert doc["user"]["name"] == "o.volkova" and "ueba" not in doc
    assert doc == store.get_doc(6)
    assert index.get_doc(404) is None


def test_search_raises_when_opensearch_is_down(stand):
    _, fake, index = stand
    index.sync()
    fake.down = True
    with pytest.raises(indexer.IndexUnavailable):
        index.search(user="o.volkova")
    assert not index.healthy and index.stats()["error"]
    fake.down = False
    index.sync()
    assert index.healthy and index.search(user="o.volkova")
