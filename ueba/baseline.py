"""Baseline Engine — индивидуальные профили нормального поведения.

Для каждого пользователя по истории событий рассчитываются:
  * типичное время работы (распределение активности по часам и дням недели);
  * привычные устройства, подсети и геолокации, а также то, насколько для пользователя
    привычна сама новизна (доля сессий с нового устройства, из новой сети, из нового места);
  * набор ресурсов, к которым пользователь обращался ранее;
  * статистика объёмных показателей сессии (среднее и σ в log1p-шкале);
  * статистика тех же показателей за сутки и за скользящие 7 суток — основа
    для обнаружения выгрузки малыми порциями;
  * частота входов.

Для пользователей без достаточной истории используется профиль группы
(peer group) — подразделения.
"""
from __future__ import annotations

import bisect
import json
import math
import statistics
import time
from collections import Counter, defaultdict
from datetime import datetime

from shared.settings import TZ

from . import db, features, geo

MIN_SESSIONS = 5          # меньше — профиль считается незрелым, берётся профиль отдела
BURN_IN_SECONDS = 7 * 86400
FAILED_WINDOW = 600       # окно учёта неудачных входов перед сессией, с
MIN_PERIOD_DAYS = 8       # меньше активных дней — история суток/недель слишком коротка
NOVELTY_WARMUP = 5        # первые сессии истории: всё «новое», в долю новизны не идут


def peer_key(dept: str | None) -> str:
    return f"@dept:{dept or '-'}"


def _smooth(counts: list[int]) -> list[float]:
    """Доли по часам с круговым сглаживанием: соседние часы считаются близкими."""
    total = sum(counts) or 1
    p = [c / total for c in counts]
    n = len(p)
    return [0.2 * p[(i - 1) % n] + 0.6 * p[i] + 0.2 * p[(i + 1) % n] for i in range(n)]


def _stats(finals: list[dict]) -> tuple[dict, dict]:
    stats, typical = {}, {}
    for name in features.COUNT_FEATURES:
        values = [f[name] for f in finals]
        logs = [math.log1p(v) for v in values]
        mean = statistics.fmean(logs) if logs else 0.0
        std = statistics.pstdev(logs) if len(logs) > 1 else 0.0
        stats[name] = [round(mean, 4), round(std, 4)]
        ordered = sorted(values) or [0]
        typical[name] = [round(ordered[len(ordered) // 2], 2),
                         round(ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))], 2)]
    return stats, typical


def _period_values(events: list[dict]) -> tuple[list[dict], list[dict]]:
    """Суммы показателей по активным суткам и по 7-суточным окнам, заканчивающимся в эти сутки."""
    by_day: dict = defaultdict(list)
    for e in events:
        if e.get("session"):
            by_day[datetime.fromtimestamp(e["ts"], TZ).date()].append(e)
    days = sorted(by_day)
    totals = {d: features.window_counts(by_day[d]) for d in days}
    # Первые шесть суток истории дают неполное окно; если данных хватает, они не учитываются.
    full = [d for d in days if (d - days[0]).days >= 6] if days else []
    week_days = full if len(full) >= MIN_PERIOD_DAYS else days
    weekly = [{m: sum(totals[x][m] for x in days if 0 <= (d - x).days <= 6) for m in features.WINDOW_METRICS}
              for d in week_days]
    return [totals[d] for d in days], weekly


def _period_stats(values: list[dict]) -> dict:
    """По каждому показателю: [среднее, σ] в log1p-шкале, затем медиана, 95-й перцентиль и максимум."""
    out = {}
    for name in features.WINDOW_METRICS:
        ordered = sorted(v[name] for v in values)
        logs = [math.log1p(v) for v in ordered]
        out[name] = [round(statistics.fmean(logs), 4), round(statistics.pstdev(logs), 4) if len(logs) > 1 else 0.0,
                     round(ordered[len(ordered) // 2], 2),
                     round(ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))], 2), round(ordered[-1], 2)]
    return out


def _periods(daily: list[dict], weekly: list[dict]) -> dict | None:
    if len(daily) < MIN_PERIOD_DAYS or not weekly:
        return None
    return {"day": _period_stats(daily), "week": _period_stats(weekly), "days": len(daily), "weeks": len(weekly)}


def _session_key(row: dict) -> tuple[str, str, str]:
    return (row.get("device") or "", geo.subnet(row.get("ip")),
            f"{row.get('country') or 'ZZ'}/{row.get('city') or '—'}")


def build(rows: list[dict], exclude_sessions: frozenset[str] = frozenset()) -> tuple[dict, list]:
    """Построить профили по событиям `rows` (отсортированы по времени).

    Возвращает (профили, обучающие примеры). Пример — пара (событие, показатели
    сессии на момент этого события); из них затем формируется матрица признаков.
    Признак «новые ресурсы» считается причинно: ресурс нов, если пользователь не
    обращался к нему ДО начала сессии. Первые дни истории (burn-in) в обучение
    не идут — иначе «новым» оказалось бы всё подряд.
    """
    by_user: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if r.get("user") and r.get("session") not in exclude_sessions:
            by_user[r["user"]].append(r)
    if not rows:
        return {}, []
    t_min, t_max = rows[0]["ts"], rows[-1]["ts"]
    burn = t_min + min(BURN_IN_SECONDS, 0.25 * (t_max - t_min))

    baselines: dict[str, dict] = {}
    samples: list[tuple[dict, dict]] = []
    peers: dict[str, dict] = {}

    for user, events in by_user.items():
        sessions: dict[str, list[dict]] = {}
        failed_ts: list[float] = []
        for e in events:
            if e.get("session"):
                sessions.setdefault(e["session"], []).append(e)
            elif e["action"] == "login_failed":
                failed_ts.append(e["ts"])
        if len(sessions) < MIN_SESSIONS:
            continue

        hour_counts, dow_counts, hours = [0] * 24, [0] * 7, []
        days = set()
        for e in events:
            local = datetime.fromtimestamp(e["ts"], TZ)
            hour_counts[local.hour] += 1
            dow_counts[local.weekday()] += 1
            hours.append(local.hour + local.minute / 60)
            days.add(local.date())

        devices, nets, geos, ips = Counter(), Counter(), Counter(), Counter()
        known: set[str] = set()
        finals_all, finals_late, user_samples = [], [], []
        fresh = {"device": 0, "net": 0, "geo": 0}
        for index, session_events in enumerate(sessions.values()):
            first = session_events[0]
            device, net, geo_key = _session_key(first)
            if index >= NOVELTY_WARMUP:
                fresh["device"] += device not in devices
                fresh["net"] += net not in nets
                fresh["geo"] += geo_key not in geos
            devices[device] += 1
            nets[net] += 1
            geos[geo_key] += 1
            ips[first.get("ip") or ""] += 1
            snapshot = frozenset(known)
            t0 = first["ts"]
            lo = bisect.bisect_left(failed_ts, t0 - FAILED_WINDOW)
            late = t0 >= burn
            raw = {}
            for i, e in enumerate(session_events):
                n_failed = bisect.bisect_right(failed_ts, e["ts"]) - lo
                if late or i == len(session_events) - 1:
                    raw = features.raw_counts(session_events[: i + 1], n_failed, snapshot)
                if late:
                    user_samples.append((e, raw))
            finals_all.append(raw)
            if late:
                finals_late.append(raw)
            known.update(e["res_id"] for e in session_events
                         if e.get("res_id") and e.get("res_type") != "page")

        finals = finals_late if len(finals_late) >= 3 else finals_all
        stats, typical = _stats(finals)
        daily, weekly = _period_values(events)
        hours.sort()
        last = events[-1]
        doc = {
            "user": user, "dept": last.get("dept"), "role": last.get("role"), "maturity": "mature",
            "n_sessions": len(sessions), "n_events": len(events),
            "first_ts": events[0]["ts"], "last_ts": last["ts"], "active_days": len(days),
            "logins_per_day": round(len(sessions) / max(len(days), 1), 2),
            "hour_counts": hour_counts, "hour_hist": _smooth(hour_counts),
            "dow_counts": dow_counts, "dow_hist": [c / max(sum(dow_counts), 1) for c in dow_counts],
            "work_hours": [round(hours[int(len(hours) * 0.05)], 2), round(hours[int(len(hours) * 0.95)], 2)],
            "devices": dict(devices), "nets": dict(nets), "geos": dict(geos),
            # Доля сессий, начатых с ещё не встречавшегося устройства / сети / места. У сотрудника с одним
            # рабочим местом она около нуля; у администратора, обходящего сотни компьютеров, — большая.
            "novelty": {k: round(v / (len(sessions) - NOVELTY_WARMUP), 4) if len(sessions) > 2 * NOVELTY_WARMUP else 0.0
                        for k, v in fresh.items()},
            "ips": dict(ips.most_common(8)),
            "known_resources": sorted(known),
            "stats": stats, "typical": typical, "periods": _periods(daily, weekly),
        }
        baselines[user] = doc
        samples += user_samples

        peer = peers.setdefault(peer_key(doc["dept"]), {
            "hour": [0] * 24, "dow": [0] * 7, "devices": Counter(), "nets": Counter(),
            "geos": Counter(), "known": set(), "finals": [], "sessions": 0, "events": 0,
            "daily": [], "weekly": []})
        peer["hour"] = [a + b for a, b in zip(peer["hour"], hour_counts)]
        peer["dow"] = [a + b for a, b in zip(peer["dow"], dow_counts)]
        peer["devices"] += devices
        peer["nets"] += nets
        peer["geos"] += geos
        peer["known"] |= known
        peer["finals"] += finals
        peer["daily"] += daily
        peer["weekly"] += weekly
        peer["sessions"] += len(sessions)
        peer["events"] += len(events)

    for key, peer in peers.items():
        stats, typical = _stats(peer["finals"])
        baselines[key] = {
            "user": key, "dept": key.split(":", 1)[1], "role": None, "maturity": "peer",
            "n_sessions": peer["sessions"], "n_events": peer["events"],
            "hour_counts": peer["hour"], "hour_hist": _smooth(peer["hour"]),
            "dow_counts": peer["dow"], "dow_hist": [c / max(sum(peer["dow"]), 1) for c in peer["dow"]],
            "devices": dict(peer["devices"]), "nets": dict(peer["nets"]), "geos": dict(peer["geos"]),
            "ips": {}, "known_resources": sorted(peer["known"]), "stats": stats, "typical": typical,
            "periods": _periods(peer["daily"], peer["weekly"]),
        }
    for doc in baselines.values():
        prepare(doc)
    return baselines, samples


def prepare(doc: dict) -> dict:
    """Добавить в профиль производные структуры, которые не хранятся в JSON."""
    doc["known"] = frozenset(doc.get("known_resources", []))
    return doc


def save_all(baselines: dict[str, dict]) -> None:
    conn = db.get()
    conn.execute("DELETE FROM baselines")
    now = time.time()
    for user, doc in baselines.items():
        payload = {k: v for k, v in doc.items() if k != "known"}
        conn.execute("INSERT INTO baselines(user, updated, doc) VALUES(?,?,?)",
                     (user, now, json.dumps(payload, ensure_ascii=False)))
    conn.commit()


def save_one(doc: dict) -> None:
    conn = db.get()
    payload = {k: v for k, v in doc.items() if k != "known"}
    conn.execute("INSERT INTO baselines(user, updated, doc) VALUES(?,?,?) "
                 "ON CONFLICT(user) DO UPDATE SET updated=excluded.updated, doc=excluded.doc",
                 (doc["user"], time.time(), json.dumps(payload, ensure_ascii=False)))
    conn.commit()


def load_all() -> dict[str, dict]:
    rows = db.get().execute("SELECT user, doc FROM baselines").fetchall()
    return {r["user"]: prepare(json.loads(r["doc"])) for r in rows}


def learn_context(doc: dict, device: str | None, net: str | None, geo_key: str | None) -> None:
    """Обратная связь аналитика: после вердикта «ложное срабатывание» устройство,
    сеть и геолокация из алерта добавляются в профиль как привычные."""
    weight = max(1, round(doc.get("n_sessions", 0) * 0.05))
    if device:
        doc["devices"][device] = doc["devices"].get(device, 0) + weight
    if net:
        doc["nets"][net] = doc["nets"].get(net, 0) + weight
    if geo_key:
        doc["geos"][geo_key] = doc["geos"].get(geo_key, 0) + weight
