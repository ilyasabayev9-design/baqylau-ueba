"""Тесты работают с временным каталогом данных и не трогают базы стенда."""
import os
import sys
import tempfile
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="ueba-tests-")
os.environ["UEBA_DATA_DIR"] = _TMP
os.environ["UEBA_URL"] = "http://127.0.0.1:9"        # UEBA в тестах портала недоступна намеренно
os.environ["UEBA_INGEST_API_KEY"] = "test-ingest-key"
os.environ["PORTAL_INTERNAL_API_KEY"] = "test-portal-key"
os.environ["DEMO_MODE"] = "1"
os.environ["ADAPTIVE_ACCESS"] = "0"      # решение UEBA в тестах портала подставляется явно
os.environ["EVENT_BUS"] = "memory"        # тесты не зависят от Kafka и OpenSearch,
os.environ["EVENT_INDEX"] = "sqlite"      # даже если они включены в .env стенда

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
