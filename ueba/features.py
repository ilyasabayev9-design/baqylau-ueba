"""Извлечение признаков (Feature Extraction).

Единица анализа — пользовательская сессия «на текущий момент»: при каждом новом
событии признаки пересчитываются по всем событиям сессии. Это позволяет
оценивать поведение в реальном времени, не дожидаясь завершения сессии.

Вектор признаков состоит из двух частей:
  * контекст входа — насколько редки для ЭТОГО пользователя час, день недели,
    устройство, подсеть и геолокация (0 — привычно, 1 — никогда не встречалось);
  * объёмные показатели сессии, приведённые к z-оценке относительно
    индивидуального профиля пользователя (log1p-шкала).

Нормировка на собственный профиль позволяет обучать одну общую модель для всех
пользователей: бухгалтер, скачивающий 5 ведомостей, и преподаватель с тем же
числом получают разные z-оценки.
"""
from __future__ import annotations

import math
from datetime import datetime

from shared.settings import TZ

from . import geo

IAM_ACTIONS = {"role_change", "password_reset", "user_create", "special_privileges_assigned"}

COUNT_FEATURES = ["n_events", "n_file_access", "n_downloads", "mb_out", "n_distinct_res",
                  "n_sensitive", "n_records", "n_privileged", "n_denied", "n_new_res",
                  "n_failed", "session_min", "rate", "n_removable"]
CONTEXT_FEATURES = ["hour_rarity", "dow_rarity", "device_rarity", "net_rarity", "geo_rarity"]
FEATURES = CONTEXT_FEATURES + [f"z_{name}" for name in COUNT_FEATURES]

LABELS = {
    "hour_rarity": "нетипичный час активности",
    "dow_rarity": "нетипичный день недели",
    "device_rarity": "редкое устройство",
    "net_rarity": "редкая сеть",
    "geo_rarity": "редкая геолокация",
    "n_events": "число событий в сессии",
    "n_file_access": "обращений к файлам",
    "n_downloads": "скачиваний",
    "mb_out": "объём выгруженных данных, МБ",
    "n_distinct_res": "уникальных ресурсов",
    "n_sensitive": "обращений к конфиденциальным ресурсам",
    "n_records": "просмотренных/выгруженных записей",
    "n_privileged": "привилегированных действий",
    "n_denied": "отказов в доступе",
    "n_new_res": "ранее не использовавшихся ресурсов",
    "n_failed": "неудачных входов перед сессией",
    "session_min": "длительность сессии, мин",
    "rate": "событий в минуту",
    "n_removable": "подключений съёмных носителей",
}

Z_FLOOR = 0.35      # нижняя граница σ: защищает от деления на ~0 у редких признаков
Z_CLIP = (-3.0, 12.0)


def raw_counts(events: list[dict], n_failed: int, known_resources: set[str] | frozenset[str]) -> dict:
    """Абсолютные показатели сессии по её событиям (в хронологическом порядке)."""
    n_file = n_dl = n_sens = n_rec = n_priv = n_den = n_usb = 0
    bytes_out = 0
    resources: set[str] = set()
    new: set[str] = set()
    for e in events:
        action = e["action"]
        if action in ("file_view", "file_download"):
            n_file += 1
        if action == "file_download":
            n_dl += 1
        if action in ("file_download", "students_export"):
            bytes_out += e.get("bytes") or 0
        if action == "access_denied":
            n_den += 1
        else:
            n_rec += e.get("records") or 0
            if e.get("sensitivity") == "confidential" and e.get("outcome") == "success":
                n_sens += 1
        if action in IAM_ACTIONS:
            n_priv += 1
        if action == "device_connect":
            n_usb += 1
        rid = e.get("res_id")
        if rid and e.get("res_type") != "page":
            resources.add(rid)
            if rid not in known_resources:
                new.add(rid)
    minutes = (events[-1]["ts"] - events[0]["ts"]) / 60.0
    return {
        "n_events": len(events), "n_file_access": n_file, "n_downloads": n_dl, "mb_out": round(bytes_out / 1e6, 3),
        "n_distinct_res": len(resources), "n_sensitive": n_sens, "n_records": n_rec,
        "n_privileged": n_priv, "n_denied": n_den, "n_new_res": len(new), "n_failed": n_failed,
        "session_min": minutes, "rate": len(events) / max(minutes, 1.0), "n_removable": n_usb,
    }


def rarity(p: float) -> float:
    """Редкость значения по его доле в профиле: p=1 → 0, p≤1e-4 → 1 (лог. шкала)."""
    return min(1.0, -math.log10(max(p, 1e-4)) / 4.0)


def context(row: dict, baseline: dict) -> dict:
    """Контекстные признаки события относительно профиля пользователя."""
    local = datetime.fromtimestamp(row["ts"], TZ)
    sessions = max(baseline.get("n_sessions", 0), 1)
    geo_key = f"{row.get('country') or 'ZZ'}/{row.get('city') or '—'}"
    net = geo.subnet(row.get("ip"))
    p_hour = baseline["hour_hist"][local.hour]
    p_dow = baseline["dow_hist"][local.weekday()]
    # Вероятность значения не ниже привычной для пользователя доли «новизны»: для того, кто
    # половину сессий начинает с нового компьютера, очередной новый компьютер — не редкость.
    novelty = baseline.get("novelty") or {}
    p_device = max(baseline["devices"].get(row.get("device") or "", 0) / sessions, novelty.get("device", 0.0))
    p_net = max(baseline["nets"].get(net, 0) / sessions, novelty.get("net", 0.0))
    p_geo = max(baseline["geos"].get(geo_key, 0) / sessions, novelty.get("geo", 0.0))
    return {
        "hour": local.hour, "weekday": local.weekday(), "net": net, "geo": geo_key,
        "p_hour": p_hour, "p_dow": p_dow, "p_device": p_device, "p_net": p_net, "p_geo": p_geo,
        "hour_rarity": rarity(p_hour), "dow_rarity": rarity(p_dow),
        "device_rarity": rarity(p_device), "net_rarity": rarity(p_net), "geo_rarity": rarity(p_geo),
    }


def zscores(raw: dict, baseline: dict) -> dict:
    stats = baseline["stats"]
    out = {}
    for name in COUNT_FEATURES:
        mean, std = stats.get(name, (0.0, 0.0))
        z = (math.log1p(raw[name]) - mean) / max(std, Z_FLOOR)
        out[name] = min(max(z, Z_CLIP[0]), Z_CLIP[1])
    return out


def vectorize(ctx: dict, z: dict) -> list[float]:
    return [ctx[name] for name in CONTEXT_FEATURES] + [z[name] for name in COUNT_FEATURES]


# --- Накопительные признаки (между сессиями) --------------------------------
#
# Сессионные признаки не видят нарушителя, который дробит выгрузку на много
# коротких сессий: каждая из них выглядит обычной. Поэтому те же объёмные
# показатели дополнительно накапливаются по пользователю за календарные сутки
# и за скользящие 7 суток и сравниваются с его собственной историей таких окон.

WINDOW_METRICS = ["downloads", "mb_out", "sensitive", "records", "removable"]
WINDOW_LABELS = {
    "downloads": "скачиваний",
    "mb_out": "объём выгрузки (МБ)",
    "sensitive": "обращений к конфиденциальным ресурсам",
    "records": "просмотренных/выгруженных записей",
    "removable": "подключений съёмных носителей",
}
WEEK_SECONDS = 7 * 86400
WINDOW_Z_FLOOR = 0.25   # суммы за период устойчивее сессионных, нижняя граница σ меньше


def day_start(ts: float) -> float:
    """Начало местных календарных суток, в которые произошло событие."""
    local = datetime.fromtimestamp(ts, TZ)
    return local.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def window_counts(events: list[dict]) -> dict:
    """Накопительные показатели по набору событий (те же определения, что в raw_counts)."""
    downloads = sensitive = records = removable = 0
    bytes_out = 0
    sessions = set()
    for e in events:
        action = e["action"]
        if action == "file_download":
            downloads += 1
        if action == "device_connect":
            removable += 1
        if action in ("file_download", "students_export"):
            bytes_out += e.get("bytes") or 0
        if action != "access_denied":
            records += e.get("records") or 0
            if e.get("sensitivity") == "confidential" and e.get("outcome") == "success":
                sensitive += 1
        if e.get("session"):
            sessions.add(e["session"])
    return {"downloads": downloads, "mb_out": round(bytes_out / 1e6, 3), "sensitive": sensitive,
            "records": records, "removable": removable, "sessions": len(sessions)}


def affects_window(row: dict) -> bool:
    """Меняет ли событие накопительные показатели (иначе пересчитывать окна незачем)."""
    return bool(row["action"] in ("file_download", "device_connect") or row.get("bytes") or row.get("records")
                or row.get("sensitivity") == "confidential")


def window_z(raw: dict, stats: dict) -> dict:
    """z-оценки показателей окна относительно личной истории таких же окон (log1p-шкала)."""
    out = {}
    for name in WINDOW_METRICS:
        mean, std = stats[name][0], stats[name][1]
        z = (math.log1p(raw[name]) - mean) / max(std, WINDOW_Z_FLOOR)
        out[name] = min(max(z, Z_CLIP[0]), Z_CLIP[1])
    return out


def explain(ctx: dict, z: dict, raw: dict, baseline: dict, top: int = 5) -> list[dict]:
    """Признаки, сильнее всего отклонившиеся от профиля, — для объяснения алерта."""
    items = []
    for name in CONTEXT_FEATURES:
        if ctx[name] >= 0.5:
            # Для контекстных признаков «отклонение» — редкость, приведённая к шкале σ (1.0 → 8).
            items.append({"feature": name, "label": LABELS[name], "deviation": round(ctx[name] * 8, 2),
                          "observed": "не встречалось" if ctx[name] >= 0.99 else "редко", "typical": None})
    typical = baseline.get("typical", {})
    for name in COUNT_FEATURES:
        if z[name] >= 2.0:
            items.append({"feature": name, "label": LABELS[name], "deviation": round(z[name], 2),
                          "observed": round(raw[name], 2), "typical": typical.get(name, [0, 0])[0]})
    items.sort(key=lambda i: -i["deviation"])
    return items[:top]
