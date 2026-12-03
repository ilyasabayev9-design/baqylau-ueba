"""Первичное наполнение стенда.

  1. Создаёт .env со случайными ключами API (если файла ещё нет).
  2. Пересоздаёт базы портала и UEBA.
  3. Генерирует 30 суток нормальной активности 24 сотрудников.
  4. Первые 23 суток — обучение (профили + модели); последние 7 суток
     проигрываются через конвейер детекции «как в жизни», вместе с несколькими
     историческими происшествиями, чтобы консоль не была пустой.
  5. Переобучает модели на всей истории и ставит метку для «сброса стенда».
  6. Если включён EVENT_INDEX=opensearch — строит поисковый индекс заново.

Запуск:  python -m scripts.seed
         python -m scripts.seed --if-empty   (ничего не делать, если стенд уже наполнен)
"""
from __future__ import annotations

import json
import random
import secrets
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared import settings  # noqa: E402

HISTORY_DAYS = 30
REPLAY_DAYS = 7


def ensure_env() -> None:
    env = settings.ENV_FILE
    if env.exists():
        return
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text(
        "# Создано scripts/seed.py. Секреты локального стенда — не публикуйте этот файл.\n"
        f"UEBA_INGEST_API_KEY={secrets.token_urlsafe(24)}\n"
        f"PORTAL_INTERNAL_API_KEY={secrets.token_urlsafe(24)}\n"
        "DEMO_MODE=1\n", encoding="utf-8")
    print("  .env создан (ключи API сгенерированы)")


def wipe() -> None:
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("ueba.db", "portal.db"):
        for suffix in ("", "-wal", "-shm"):
            (settings.DATA_DIR / (name + suffix)).unlink(missing_ok=True)
    (settings.DATA_DIR / "ueba.model.joblib").unlink(missing_ok=True)
    (settings.DATA_DIR / "portal_audit.jsonl").unlink(missing_ok=True)


def past_incidents(now: datetime, rng: random.Random) -> list[dict]:
    """Происшествия прошлой недели: компрометация УЗ, нетипичная (но легитимная)
    массовая выгрузка и безобидный вход с нового ноутбука."""
    from demo import behavior, org

    def day(days_ago: int, hour: float) -> datetime:
        base = (now - timedelta(days=days_ago)).replace(hour=0, minute=0, second=0, microsecond=0)
        while hour >= 9 and base.weekday() >= 5:   # дневные сценарии — только в будни
            base -= timedelta(days=1)
        return base + timedelta(hours=hour)

    events = behavior.account_takeover(org.USERS_BY_NAME["g.tulegenova"], day(5, 2.7), rng)
    events += behavior.insider_exfiltration(org.USERS_BY_NAME["o.volkova"], day(3, 15.2), rng)
    laptop = dict(org.USERS_BY_NAME["y.li"], home_device="NB-NEW-0731", home_ip="198.51.100.201")
    events += behavior.normal_session(laptop, day(2, 11.1), rng, remote=True)
    return events


def close_past_cases(pipeline) -> None:
    """Оформить исторические происшествия так, как это сделал бы аналитик."""
    from ueba import alerts, db

    conn = db.get()
    scripts = {
        "g.tulegenova": ("true_positive", [
            "Сотрудница подтвердила: ночью в систему не входила, за рубежом не находится.",
            "Пароль сброшен, активные сессии завершены. Рекомендовано включить MFA для кафедры.",
        ]),
        "o.volkova": ("benign", [
            "Выгрузка согласована с руководителем офиса регистратора: подготовка годового отчёта.",
        ]),
    }
    for user, (verdict, notes) in scripts.items():
        incident = conn.execute("SELECT * FROM incidents WHERE subject_id=? ORDER BY id DESC LIMIT 1", (user,)).fetchone()
        if incident is None:
            continue
        t = incident["updated"]
        case_id = alerts.create_case(incident["id"], author="analyst", now=t + 900)
        alerts.update_case(case_id, "analyst", assignee="analyst", status="in_progress", now=t + 1200)
        for i, text in enumerate(notes):
            alerts.add_note(case_id, "analyst", text, now=t + 3600 + i * 1800)
        alerts.update_case(case_id, "analyst", status="closed", verdict=verdict,
                           baselines=pipeline.baselines, now=t + 3 * 3600)
    for row in conn.execute("SELECT id, updated FROM alerts WHERE subject_id='y.li' AND status='new' AND session IN "
                            "(SELECT session FROM alerts WHERE subject_id='y.li' AND indicator='new_device')").fetchall():
        alerts.set_alert_status(row["id"], "false_positive", pipeline.baselines, now=row["updated"] + 5400)


def build_search_index() -> None:
    """Перестроить индекс OpenSearch по только что наполненной базе."""
    from ueba import indexer

    index = indexer.from_settings()
    if index is None:
        return
    sent = index.sync()
    if index.healthy:
        print(f"  OpenSearch: проиндексировано {sent} событий ({index.pattern})")
    else:
        print(f"  OpenSearch недоступен ({index.last_error}) — индекс будет построен при запуске UEBA")
    index.close()


def main() -> None:
    started = time.time()
    if "--if-empty" in sys.argv and (settings.DATA_DIR / "ueba.db").exists():
        ensure_env()
        print("Стенд уже наполнен — пропуск (для наполнения заново запустите без --if-empty)")
        return
    print("Наполнение стенда UEBA")
    ensure_env()
    wipe()

    from demo import behavior
    from portal import db as portal_db
    from ueba import db
    from ueba.pipeline import Pipeline

    portal_db.init()
    print("  портал: учётные записи, студенты, документы созданы")

    db.init()
    rng = random.Random(20261112)
    now = datetime.now(settings.TZ)
    history = behavior.history(now, HISTORY_DAYS, rng)
    cut = now - timedelta(days=REPLAY_DAYS)
    cut_iso = cut.isoformat(timespec="milliseconds")
    old = [e for e in history if e["ts"] <= cut_iso]
    recent = [e for e in history if e["ts"] > cut_iso] + past_incidents(now, rng)
    recent.sort(key=lambda e: e["ts"])
    print(f"  сгенерировано событий: {len(history)} за {HISTORY_DAYS} суток")

    pipeline = Pipeline()
    pipeline.process_batch(old, detect=False)
    info = pipeline.train(now=cut.timestamp())
    print(f"  обучение на первых {HISTORY_DAYS - REPLAY_DAYS} сутках: {info['samples']} примеров, {info['users']} профилей")

    result = pipeline.process_batch(recent, replay=True)
    conn = db.get()
    n_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    n_incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    print(f"  воспроизведено {result['stored']} событий последних {REPLAY_DAYS} суток: "
          f"{n_alerts} алертов, {n_incidents} инцидентов")
    close_past_cases(pipeline)

    info = pipeline.train()
    print(f"  переобучение на всей истории: {info['samples']} примеров "
          f"(исключено подозрительных сессий: {info['excluded_sessions']})")

    marks = {t: conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {t}").fetchone()[0]
             for t in ("events", "alerts", "incidents", "cases", "case_notes", "risk_history")}
    db.meta_set("seed_marker", json.dumps(marks))
    db.meta_set("seeded_at", str(time.time()))
    build_search_index()
    print(f"Готово за {time.time() - started:.1f} с. Запуск стенда: python run.py")


if __name__ == "__main__":
    main()
