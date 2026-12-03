"""Замер производительности конвейера обнаружения (раздел 3.8 пояснительной записки).

Обучение на 28 сутках синтетической истории, затем проверочные 14 суток подаются
пачками по BATCH событий, как их передаёт потребитель Kafka. Замеряются время
обучения, пропускная способность и время обработки одной пачки.

Запуск:  python -m scripts.benchmark
"""
from __future__ import annotations

import random
import statistics
import sys
import time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from demo import behavior  # noqa: E402
from scripts.evaluate import END, SEED, TEST_DAYS, TRAIN_DAYS, fresh_db  # noqa: E402
from ueba.pipeline import Pipeline  # noqa: E402

BATCH = 100


def main() -> None:
    fresh_db("bench.db")
    rng = random.Random(SEED)
    history = behavior.history(END, TRAIN_DAYS + TEST_DAYS, rng)
    cut_iso = (END - timedelta(days=TEST_DAYS)).isoformat(timespec="milliseconds")
    train = [e for e in history if e["ts"] <= cut_iso]
    test = [e for e in history if e["ts"] > cut_iso]

    pipeline = Pipeline()
    t = time.perf_counter()
    pipeline.process_batch(train, detect=False)
    load_s = time.perf_counter() - t
    t = time.perf_counter()
    pipeline.train(now=(END - timedelta(days=TEST_DAYS)).timestamp(), days=TRAIN_DAYS)
    train_s = time.perf_counter() - t

    per_batch = []
    t0 = time.perf_counter()
    for i in range(0, len(test), BATCH):
        t = time.perf_counter()
        pipeline.process_batch(test[i:i + BATCH], replay=True)
        per_batch.append((time.perf_counter() - t) * 1000 / len(test[i:i + BATCH]))
    total = time.perf_counter() - t0

    per_batch.sort()
    print(f"обучающих событий: {len(train)}, загрузка без обнаружения: {load_s:.1f} с ({len(train) / load_s:.0f} соб./с)")
    print(f"обучение профилей и моделей: {train_s:.1f} с")
    print(f"проверочных событий: {len(test)}, обработка с обнаружением: {total:.1f} с "
          f"({len(test) / total:.0f} соб./с)")
    print(f"время на событие, мс: медиана {statistics.median(per_batch):.2f}, "
          f"95-й процентиль {per_batch[int(len(per_batch) * 0.95)]:.2f}, максимум {per_batch[-1]:.2f}")


if __name__ == "__main__":
    main()
