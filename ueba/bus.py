"""Шина событий между приёмом и обработкой.

Источники публикуют сырые события в топик, конвейер читает их пачками.
Реализаций две, контракт у них общий (EventBus):

  * InMemoryBus — очередь в памяти процесса, для автономного стенда и тестов;
  * KafkaBus    — Apache Kafka (EVENT_BUS=kafka): продюсер в API приёма,
                  потребитель с группой и ручной фиксацией смещений в конвейере.

Конвейеру всё равно, какая шина подставлена: выбор делает create_bus() по настройкам.
"""
from __future__ import annotations

import json
import logging
import queue
import threading
import time
from typing import Any, Callable, Protocol

from shared import settings

log = logging.getLogger("ueba.bus")

TOPIC_RAW = "ueba.raw-events"

Handler = Callable[[list[dict]], None]


class BusUnavailable(RuntimeError):
    """Шина не приняла сообщение (брокер недоступен, очередь переполнена)."""


class EventBus(Protocol):
    kind: str

    def publish(self, topic: str, message: dict) -> None: ...
    def flush(self) -> None: ...
    def subscribe(self, topic: str, handler: Handler) -> None: ...
    def start(self) -> None: ...
    def stop(self) -> None: ...
    def depth(self, topic: str) -> int: ...
    def health(self) -> dict: ...


class InMemoryBus:
    kind = "memory"

    def __init__(self, batch_size: int = 200, max_queue: int = 100_000) -> None:
        self._queues: dict[str, queue.Queue] = {}
        self._handlers: dict[str, Handler] = {}
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._batch_size = batch_size
        self._max_queue = max_queue

    def _queue(self, topic: str) -> queue.Queue:
        return self._queues.setdefault(topic, queue.Queue(maxsize=self._max_queue))

    def publish(self, topic: str, message: dict) -> None:
        try:
            self._queue(topic).put(message, timeout=5)
        except queue.Full:
            raise BusUnavailable("очередь событий переполнена") from None

    def flush(self) -> None:
        pass

    def subscribe(self, topic: str, handler: Handler) -> None:
        self._queue(topic)
        self._handlers[topic] = handler

    def depth(self, topic: str) -> int:
        return self._queue(topic).qsize()

    def health(self) -> dict:
        return {"kind": self.kind, "connected": True}

    def start(self) -> None:
        for topic, handler in self._handlers.items():
            thread = threading.Thread(target=self._consume, args=(topic, handler),
                                      name=f"bus-{topic}", daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=3)

    def _consume(self, topic: str, handler: Handler) -> None:
        q = self._queue(topic)
        while not self._stop.is_set():
            try:
                batch = [q.get(timeout=0.3)]
            except queue.Empty:
                continue
            while len(batch) < self._batch_size:
                try:
                    batch.append(q.get_nowait())
                except queue.Empty:
                    break
            try:
                handler(batch)
            except Exception:  # обработчик не должен останавливать потребителя
                log.exception("handler failed on topic %s (batch of %d)", topic, len(batch))


class KafkaBus:
    """Шина поверх Apache Kafka (клиент kafka-python).

    Гарантия доставки — «не менее одного раза»: смещение фиксируется только
    после того, как обработчик отработал пачку. Если процесс упадёт между
    записью в хранилище и фиксацией смещения, пачка будет прочитана повторно.
    Ключ сообщения — имя пользователя, поэтому события одного пользователя
    попадают в один раздел и сохраняют порядок при любом числе разделов.

    Недоступность брокера не роняет сервис: потребитель переподключается,
    а publish() бросает BusUnavailable — API приёма отвечает источнику 503,
    и тот повторяет отправку.
    """
    kind = "kafka"
    RETRY_SECONDS = 3.0

    def __init__(self, bootstrap: str, group: str, *, batch_size: int = 200, partitions: int = 1,
                 producer_factory: Callable[[], Any] | None = None,
                 consumer_factory: Callable[[str], Any] | None = None,
                 topic_creator: Callable[[str], None] | None = None) -> None:
        self.bootstrap = [s.strip() for s in bootstrap.split(",") if s.strip()]
        self.group = group
        self._batch_size = batch_size
        self._partitions = partitions
        self._producer_factory = producer_factory or self._new_producer
        self._consumer_factory = consumer_factory or self._new_consumer
        self._topic_creator = topic_creator or self._create_topic
        self._producer: Any = None
        self._producer_lock = threading.Lock()
        self._handlers: dict[str, Handler] = {}
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._lag: dict[str, int] = {}
        self._lag_at: dict[str, float] = {}
        self._connected: dict[str, bool] = {}
        self.skipped = 0            # сообщения, которые не удалось разобрать как JSON-объект

    # --- Клиенты Kafka (импорт отложен: без EVENT_BUS=kafka библиотека не нужна) ---
    def _new_producer(self) -> Any:
        from kafka import KafkaProducer
        return KafkaProducer(bootstrap_servers=self.bootstrap, client_id="ueba-ingest", acks="all",
                             retries=3, linger_ms=5, max_block_ms=5000, request_timeout_ms=10_000)

    def _new_consumer(self, topic: str) -> Any:
        from kafka import KafkaConsumer
        return KafkaConsumer(topic, bootstrap_servers=self.bootstrap, group_id=self.group,
                             client_id="ueba-pipeline", enable_auto_commit=False,
                             auto_offset_reset="earliest",
                             # Потребитель один: после сбоя группа должна собраться заново
                             # за секунды, а не за 45 с по умолчанию.
                             session_timeout_ms=10_000, heartbeat_interval_ms=3_000)

    def _create_topic(self, topic: str) -> None:
        from kafka.admin import KafkaAdminClient, NewTopic
        from kafka.errors import TopicAlreadyExistsError
        admin = KafkaAdminClient(bootstrap_servers=self.bootstrap, client_id="ueba-admin")
        try:
            admin.create_topics([NewTopic(topic, num_partitions=self._partitions, replication_factor=1)])
            log.info("Kafka topic created: %s (%d partition(s))", topic, self._partitions)
        except TopicAlreadyExistsError:
            pass
        finally:
            admin.close()

    # --- Публикация ---------------------------------------------------------
    def _get_producer(self) -> Any:
        with self._producer_lock:
            if self._producer is None:
                self._producer = self._producer_factory()
            return self._producer

    @staticmethod
    def _key(message: dict) -> bytes | None:
        name = message.get("username") or message.get("TargetUserName")
        return str(name).lower().encode("utf-8") if name else None

    def publish(self, topic: str, message: dict) -> None:
        try:
            future = self._get_producer().send(
                topic, value=json.dumps(message, ensure_ascii=False).encode("utf-8"), key=self._key(message))
            future.add_errback(lambda exc: log.error("Kafka delivery failed: %s", exc))
        except Exception as exc:
            raise BusUnavailable(f"Kafka недоступна: {exc.__class__.__name__}") from exc

    def flush(self) -> None:
        """Дождаться подтверждения брокером всех отправленных сообщений."""
        if self._producer is None:
            return
        try:
            self._producer.flush(timeout=5)
        except Exception as exc:
            raise BusUnavailable(f"Kafka не подтвердила запись: {exc.__class__.__name__}") from exc

    # --- Потребление --------------------------------------------------------
    def subscribe(self, topic: str, handler: Handler) -> None:
        self._handlers[topic] = handler

    def start(self) -> None:
        for topic, handler in self._handlers.items():
            thread = threading.Thread(target=self._consume, args=(topic, handler),
                                      name=f"kafka-{topic}", daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=5)
        if self._producer is not None:
            try:
                self._producer.close(timeout=3)
            except Exception:
                log.debug("producer close failed", exc_info=True)

    def depth(self, topic: str) -> int:
        """Отставание потребителя (consumer lag): сколько сообщений ещё не обработано."""
        return self._lag.get(topic, 0)

    def health(self) -> dict:
        return {"kind": self.kind, "connected": bool(self._connected) and all(self._connected.values()),
                "bootstrap": ",".join(self.bootstrap), "group": self.group}

    def _connect(self, topic: str) -> Any:
        try:
            self._topic_creator(topic)
        except Exception as exc:    # топик может создать и сам брокер (auto.create.topics.enable)
            log.debug("topic creation skipped: %s", exc)
        return self._consumer_factory(topic)

    def _consume(self, topic: str, handler: Handler) -> None:
        consumer = None
        self._connected[topic] = False
        while not self._stop.is_set():
            if consumer is None:
                try:
                    consumer = self._connect(topic)
                    self._connected[topic] = True
                    log.info("Kafka consumer connected: topic=%s group=%s", topic, self.group)
                except Exception as exc:
                    log.warning("Kafka unavailable (%s), retry in %.0f s", exc.__class__.__name__, self.RETRY_SECONDS)
                    self._stop.wait(self.RETRY_SECONDS)
                    continue
            try:
                polled = consumer.poll(timeout_ms=300, max_records=self._batch_size)
            except Exception:
                log.exception("Kafka poll failed, reconnecting")
                self._close(consumer)
                consumer, self._connected[topic] = None, False
                self._stop.wait(self.RETRY_SECONDS)
                continue
            batch = self._decode(polled)
            if batch:
                try:
                    handler(batch)
                except Exception:   # «ядовитая» пачка не должна блокировать топик навсегда
                    log.exception("handler failed on topic %s (batch of %d)", topic, len(batch))
            if polled:
                try:
                    consumer.commit()
                except Exception as exc:
                    log.warning("Kafka offset commit failed (%s): the batch may be re-delivered", exc)
            self._update_lag(consumer, topic)
        if consumer is not None:
            self._close(consumer)

    def _decode(self, polled: dict) -> list[dict]:
        batch = []
        for records in polled.values():
            for record in records:
                try:
                    message = json.loads(record.value)
                except (ValueError, TypeError):
                    message = None
                if isinstance(message, dict):
                    batch.append(message)
                else:
                    self.skipped += 1
        return batch

    def _update_lag(self, consumer: Any, topic: str) -> None:
        now = time.monotonic()
        if now - self._lag_at.get(topic, 0.0) < 1.0:
            return
        self._lag_at[topic] = now
        try:
            partitions = list(consumer.assignment())
            if partitions:
                ends = consumer.end_offsets(partitions, timeout_ms=2000)
                self._lag[topic] = sum(max(0, ends[p] - consumer.position(p)) for p in partitions)
            if not self._connected.get(topic):
                log.info("Kafka is reachable again (topic %s)", topic)
            self._connected[topic] = True
        except Exception as exc:
            # poll() при пропавшем брокере молча возвращает пустоту, поэтому доступность
            # определяется здесь: запрос смещений к брокеру не прошёл — связи нет.
            if self._connected.get(topic):
                log.warning("Kafka is unreachable (%s), waiting for the broker", exc.__class__.__name__)
            self._connected[topic] = False

    @staticmethod
    def _close(consumer: Any) -> None:
        try:
            consumer.close()
        except Exception:
            log.debug("consumer close failed", exc_info=True)


def create_bus() -> EventBus:
    if settings.EVENT_BUS == "kafka":
        return KafkaBus(settings.KAFKA_BOOTSTRAP, settings.KAFKA_GROUP, partitions=settings.KAFKA_PARTITIONS)
    if settings.EVENT_BUS != "memory":
        raise ValueError(f"EVENT_BUS={settings.EVENT_BUS!r}: ожидается memory или kafka")
    return InMemoryBus()
