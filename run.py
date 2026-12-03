"""Запуск стенда одной командой:  python run.py

Поднимает два сервиса:
  * UniPortal (учебный портал, источник событий)  — http://127.0.0.1:8000
  * Baqylau UEBA (API + SOC-консоль)              — http://127.0.0.1:8100
При первом запуске автоматически наполняет стенд (scripts/seed.py).

Ключи:
  --reseed          наполнить стенд заново
  --infra           события идут через Apache Kafka и индексируются в OpenSearch;
                    оба поднимаются в Docker (docker compose up -d --wait).
                    Без ключа стенд автономный: очередь в памяти и SQLite.
  --service NAME    запустить только один сервис: ueba или portal
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

INFRA = "--infra" in sys.argv
if INFRA:   # до импорта настроек: ключ командной строки важнее значений из .env
    os.environ["EVENT_BUS"] = "kafka"
    os.environ["EVENT_INDEX"] = "opensearch"

from shared import settings  # noqa: E402

SERVICES = {"ueba": ("ueba.api:app", settings.UEBA_PORT), "portal": ("portal.app:app", settings.PORTAL_PORT)}


def start_infrastructure() -> None:
    print("  Запуск Kafka и OpenSearch в Docker (первый раз — до нескольких минут)…")
    try:
        subprocess.run(["docker", "compose", "up", "-d", "--wait"], cwd=settings.ROOT, check=True)
    except FileNotFoundError:
        sys.exit("Docker не найден. Установите Docker Desktop или запустите стенд без ключа --infra.")
    except subprocess.CalledProcessError:
        sys.exit("Не удалось поднять Kafka и OpenSearch. Запущен ли Docker Desktop?")


def main() -> None:
    only = sys.argv[sys.argv.index("--service") + 1] if "--service" in sys.argv[:-1] else None
    if only and only not in SERVICES:
        sys.exit(f"Неизвестный сервис {only!r}: ожидается ueba или portal")
    if INFRA and not only:
        start_infrastructure()
    if "--reseed" in sys.argv or not (settings.DATA_DIR / "ueba.db").exists():
        subprocess.run([sys.executable, "-m", "scripts.seed"], cwd=settings.ROOT, check=True)

    def serve(name: str) -> subprocess.Popen:
        target, port = SERVICES[name]
        return subprocess.Popen([sys.executable, "-m", "uvicorn", target, "--host", settings.BIND_HOST,
                                 "--port", str(port), "--log-level", "info" if only else "warning"],
                                cwd=settings.ROOT)

    services = [serve(name) for name in ([only] if only else SERVICES)]
    if not only:
        print(f"\n  Портал сотрудника : http://127.0.0.1:{settings.PORTAL_PORT}")
        print(f"  SOC-консоль UEBA  : http://127.0.0.1:{settings.UEBA_PORT}")
        print(f"  Документация API  : http://127.0.0.1:{settings.UEBA_PORT}/docs")
    kafka = settings.EVENT_BUS == "kafka"
    opensearch = settings.EVENT_INDEX == "opensearch"
    print(f"  Шина событий      : {'Apache Kafka, ' + settings.KAFKA_BOOTSTRAP if kafka else 'очередь в памяти'}")
    print(f"  Поиск по событиям : {'OpenSearch, ' + settings.OPENSEARCH_URL if opensearch else 'SQLite'}")
    print("  Учётные данные стенда — в README.md. Остановка: Ctrl+C\n")
    try:
        while all(p.poll() is None for p in services):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for p in services:
            p.terminate()


if __name__ == "__main__":
    main()
