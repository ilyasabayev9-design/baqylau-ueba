"""Общие настройки стенда. Читаются обоими сервисами (портал и UEBA).

Значения берутся из переменных окружения; файл .env в корне проекта
подхватывается автоматически (его создаёт scripts/seed.py).
"""
from __future__ import annotations

import os
from datetime import timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"'))


def env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


# Файл с секретами стенда. В контейнерах он лежит на общем томе данных
# (UEBA_ENV_FILE=/data/.env), чтобы ключи пережили пересоздание контейнеров.
ENV_FILE = Path(env("UEBA_ENV_FILE", str(ROOT / ".env")))
_load_dotenv(ENV_FILE)

DATA_DIR = Path(env("UEBA_DATA_DIR", str(ROOT / "data")))
REPORTS_DIR = ROOT / "reports"

# Локальное время организации (Казахстан, UTC+5). Используется для признаков
# «час входа» и «день недели».
TZ = timezone(timedelta(hours=float(env("LOCAL_TZ_OFFSET_HOURS", "5"))))

# Демо-режим: включает панель имитации контекста входа в портале и симулятор атак.
DEMO_MODE = env("DEMO_MODE", "1") == "1"

PORTAL_PORT = int(env("PORTAL_PORT", "8000"))
UEBA_PORT = int(env("UEBA_PORT", "8100"))
PORTAL_URL = env("PORTAL_URL", f"http://127.0.0.1:{PORTAL_PORT}")
UEBA_URL = env("UEBA_URL", f"http://127.0.0.1:{UEBA_PORT}")
# Адрес портала для ссылок в браузере аналитика. В Docker отличается от PORTAL_URL:
# сервисы обращаются друг к другу по именам контейнеров, а браузер — через localhost.
PORTAL_PUBLIC_URL = env("PORTAL_PUBLIC_URL", PORTAL_URL)
# Адрес, на котором слушают сервисы (в контейнере — 0.0.0.0).
BIND_HOST = env("BIND_HOST", "127.0.0.1")

# --- Инфраструктура: шина событий и поисковый индекс ----------------------
# memory — очередь в памяти процесса (автономный стенд); kafka — Apache Kafka.
EVENT_BUS = env("EVENT_BUS", "memory").lower()
KAFKA_BOOTSTRAP = env("KAFKA_BOOTSTRAP", "127.0.0.1:9092")
KAFKA_GROUP = env("KAFKA_GROUP", "ueba-pipeline")
KAFKA_PARTITIONS = int(env("KAFKA_PARTITIONS", "1"))
# sqlite — поиск по событиям в SQLite; opensearch — ECS-документы дополнительно
# индексируются в OpenSearch, и поиск (threat hunting) идёт по нему.
EVENT_INDEX = env("EVENT_INDEX", "sqlite").lower()
OPENSEARCH_URL = env("OPENSEARCH_URL", "http://127.0.0.1:9200")
OPENSEARCH_USER = env("OPENSEARCH_USER", "")
OPENSEARCH_PASSWORD = env("OPENSEARCH_PASSWORD", "")
OPENSEARCH_VERIFY_TLS = env("OPENSEARCH_VERIFY_TLS", "1") == "1"
OPENSEARCH_INDEX_PREFIX = env("OPENSEARCH_INDEX_PREFIX", "ueba-events")

# Ключ, которым источники событий подписывают запросы к /api/v1/ingest.
INGEST_API_KEY = env("UEBA_INGEST_API_KEY", "dev-ingest-key")
# Ключ, которым UEBA вызывает действия реагирования в портале (блокировка УЗ).
PORTAL_INTERNAL_API_KEY = env("PORTAL_INTERNAL_API_KEY", "dev-portal-key")

# --- Параметры риск-модели -------------------------------------------------
RISK_HALF_LIFE_HOURS = float(env("RISK_HALF_LIFE_HOURS", "24"))
RISK_SATURATION = float(env("RISK_SATURATION", "60"))
# Порог выбран по таблице «Выбор порога ансамбля» в reports/evaluation.md: компромисс полноты и ложных срабатываний.
ML_ALERT_THRESHOLD = float(env("ML_ALERT_THRESHOLD", "0.7"))
BASELINE_DAYS = int(env("BASELINE_DAYS", "30"))

# --- Адаптивный доступ (Zero Trust) ---------------------------------------
# Портал спрашивает у UEBA решение по пользователю и ограничивает его действия.
ADAPTIVE_ACCESS = env("ADAPTIVE_ACCESS", "1") == "1"
ACCESS_RESTRICT_RISK = float(env("ACCESS_RESTRICT_RISK", "61"))   # High: выгрузка и изменения запрещены
ACCESS_DENY_RISK = float(env("ACCESS_DENY_RISK", "81"))           # Critical: сессия завершается, вход запрещён

# --- Уведомления об инцидентах --------------------------------------------
# Каналы включаются, когда заданы их параметры; без них уведомления пишутся только в журнал.
NOTIFY_WEBHOOK_URL = env("NOTIFY_WEBHOOK_URL", "")
NOTIFY_TELEGRAM_TOKEN = env("NOTIFY_TELEGRAM_TOKEN", "")
NOTIFY_TELEGRAM_CHAT = env("NOTIFY_TELEGRAM_CHAT", "")
# Адрес консоли для ссылок в уведомлениях
UEBA_PUBLIC_URL = env("UEBA_PUBLIC_URL", f"http://127.0.0.1:{UEBA_PORT}")

# --- SOC-консоль -----------------------------------------------------------
# Демо-учётка аналитика. Создаётся при первом запуске UEBA, если аналитиков ещё нет.
SOC_USER = env("SOC_USER", "analyst")
SOC_PASSWORD = env("SOC_PASSWORD", "Soc-Demo-2026")
SOC_SESSION_HOURS = 8
