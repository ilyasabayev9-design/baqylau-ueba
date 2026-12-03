"""Оценка UEBA на CERT Insider Threat Dataset r4.2 (данные, которых система не видела при разработке).

Методика:
  * берутся все размеченные инсайдеры (70) и случайная выборка обычных сотрудников;
  * первые TRAIN_DAYS суток — обучение (инсайдеры в r4.2 начинают действовать позже);
  * дальше история проигрывается по порядку шагами по STEP_DAYS суток: детекция идёт
    моделью, обученной только на прошлом, после каждого шага профили и модели
    переобучаются на последних WINDOW_DAYS сутках (как при эксплуатации);
  * вердиктов аналитика нет: ложные срабатывания никто не снимает, профили на них не доучиваются;
  * пороги и веса индикаторов — те же, что подобраны на синтетическом стенде, под CERT не подгонялись.

Инсайдер считается обнаруженным, если в его размеченный период риск достиг уровня High (≥ 61),
то есть был бы открыт инцидент.

Запуск:  python -m scripts.evaluate_cert --data <каталог датасета> [--normal-users 200] [--until 2010-12-31]
Каталог можно задать и переменной CERT_DIR. Результат: reports/cert_evaluation.md и .json.
"""
from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shared import settings  # noqa: E402
from ueba import cert, db  # noqa: E402
from ueba.detectors import INDICATORS  # noqa: E402
from ueba.pipeline import Pipeline  # noqa: E402

TRAIN_DAYS, STEP_DAYS, WINDOW_DAYS = 60, 30, 60
BATCH = 2000
HIGH = 61
SCENARIOS = {
    1: "вход в нерабочее время, съёмный носитель, выгрузка на wikileaks",
    2: "поиск работы у конкурента и вынос данных на съёмном носителе",
    3: "администратор: кейлоггер, вход под учётной записью руководителя, рассылка",
}


def epoch(moment: datetime) -> float:
    return moment.replace(tzinfo=settings.TZ).timestamp()


def fresh_db(name: str) -> None:
    path = settings.DATA_DIR / name
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    path.with_suffix(".model.joblib").unlink(missing_ok=True)
    db.configure(path)
    db.init()


def run(root: Path, normal_users: int = 200, seed: int = 7, until: datetime | None = None,
        db_name: str = "cert_eval.db", progress=print) -> dict:
    started = time.time()
    directory = cert.load_directory(root)
    insiders = cert.load_insiders(root)
    insider_of = {i.user: i for i in insiders}
    normals = sorted(set(directory) - set(insider_of))
    rng = random.Random(seed)
    sample = normals if not normal_users or normal_users >= len(normals) else rng.sample(normals, normal_users)
    users = set(sample) | set(insider_of)
    progress(f"Чтение датасета: {len(insider_of)} инсайдеров и {len(sample)} обычных сотрудников из {len(directory)}…")
    events = cert.load_events(root, users, until, directory)
    if not events:
        raise SystemExit("в датасете не найдено событий выбранных пользователей")
    first = datetime.fromisoformat(events[0]["ts"])
    last = datetime.fromisoformat(events[-1]["ts"])
    cut = first.replace(hour=0, minute=0, second=0) + timedelta(days=TRAIN_DAYS)
    progress(f"Событий: {len(events)} ({first:%d.%m.%Y} — {last:%d.%m.%Y}); обучение до {cut:%d.%m.%Y}")

    fresh_db(db_name)
    logging.disable(logging.WARNING)
    pipeline = Pipeline()
    cut_iso = cut.isoformat()
    train = [e for e in events if e["ts"] <= cut_iso]
    for i in range(0, len(train), 20000):
        pipeline.process_batch(train[i:i + 20000], detect=False)
    pipeline.train(now=epoch(cut), days=TRAIN_DAYS)

    test = [e for e in events if e["ts"] > cut_iso]
    step_end, position, retrains = cut + timedelta(days=STEP_DAYS), 0, 1
    while position < len(test):
        end_iso = step_end.isoformat()
        chunk_end = position
        while chunk_end < len(test) and test[chunk_end]["ts"] <= end_iso:
            chunk_end += 1
        for i in range(position, chunk_end, BATCH):
            pipeline.process_batch(test[i:min(i + BATCH, chunk_end)], replay=True)
        position = chunk_end
        progress(f"  обработано до {min(step_end, last):%d.%m.%Y}: {position} из {len(test)} событий "
                 f"({time.time() - started:.0f} с)")
        if position < len(test):
            try:
                pipeline.train(now=epoch(step_end), days=WINDOW_DAYS)
                retrains += 1
            except RuntimeError:
                pass
        step_end += timedelta(days=STEP_DAYS)
    logging.disable(logging.NOTSET)
    return measure(events, test, insiders, sample, cut, last, retrains, len(directory), time.time() - started)


def measure(events: list[dict], test: list[dict], insiders: list, sample: list[str], cut: datetime, last: datetime,
            retrains: int, population: int, seconds: float) -> dict:
    conn = db.get()
    cut_ts, last_ts = epoch(cut), epoch(last) + 1
    malicious_ids = set().union(*(i.event_ids for i in insiders)) if insiders else set()
    insider_users = {i.user for i in insiders}

    session_user: dict[str, str] = {}
    malicious_sessions: set[str] = set()
    active_days: dict[str, set] = defaultdict(set)
    kinds = Counter()
    for e in test:
        session_user[e["session_id"]] = e["user"]
        active_days[e["user"]].add(e["ts"][:10])
        if e["id"] in malicious_ids:
            malicious_sessions.add(e["session_id"])
            kinds[e["kind"]] += 1

    alerts = conn.execute("SELECT subject_id, indicator, severity, session, created FROM alerts "
                          "WHERE subject_type='user'").fetchall()
    flagged_sessions = {a["session"] for a in alerts if a["severity"] != "low" and a["session"]}
    risk_rows = conn.execute("SELECT subject_id, ts, score FROM risk_history WHERE subject_type='user' "
                             "ORDER BY ts").fetchall()
    risk_of: dict[str, list] = defaultdict(list)
    for r in risk_rows:
        risk_of[r["subject_id"]].append((r["ts"], r["score"]))

    def window(i) -> tuple[float, float]:
        return epoch(i.start), epoch(i.end) + 86400

    by_scenario = {}
    in_window_alerts, detected_users, latencies = Counter(), 0, []
    evaluated = [i for i in insiders if epoch(i.start) > cut_ts and epoch(i.start) < last_ts]
    for scenario in sorted({i.scenario for i in evaluated}):
        group = [i for i in evaluated if i.scenario == scenario]
        high = medium = 0
        peaks = []
        for i in group:
            t0, t1 = window(i)
            scores = [(t, s) for t, s in risk_of.get(i.user, []) if t0 <= t <= t1]
            peak = max((s for _, s in scores), default=0.0)
            peaks.append(peak)
            own = [a for a in alerts if a["subject_id"] == i.user and t0 <= a["created"] <= t1]
            for a in own:
                in_window_alerts[a["indicator"]] += 1
            medium += any(a["severity"] != "low" for a in own)
            if round(peak) >= HIGH:
                high += 1
                latencies.append((min(t for t, s in scores if round(s) >= HIGH) - t0) / 86400)
        detected_users += high
        by_scenario[scenario] = {"title": SCENARIOS.get(scenario, ""), "insiders": len(group), "high": high,
                                 "medium_alert": medium, "median_peak": round(median(peaks), 1) if peaks else 0.0}

    # Ложные срабатывания: обычные сотрудники, у которых риск доходил до High.
    def high_days(user: str, skip: tuple[float, float] | None = None) -> set:
        days = set()
        for t, s in risk_of.get(user, []):
            if round(s) >= HIGH and not (skip and skip[0] <= t <= skip[1]):
                days.add(datetime.fromtimestamp(t, settings.TZ).date())
        return days

    normal_high = {u: high_days(u) for u in sample}
    fp_users = sum(1 for d in normal_high.values() if d)
    fp_days = sum(len(d) for d in normal_high.values())
    normal_days = sum(len(active_days.get(u, ())) for u in sample)
    months = max((last_ts - cut_ts) / (30 * 86400), 1e-9)
    normal_alerts = Counter(a["indicator"] for a in alerts if a["subject_id"] not in insider_users)
    medium_normal = sum(1 for a in alerts if a["subject_id"] not in insider_users and a["severity"] != "low")

    normal_sessions = {s for s, u in session_user.items() if s not in malicious_sessions}
    tp = len(malicious_sessions & flagged_sessions)
    fp = len(normal_sessions & flagged_sessions)
    precision_users = detected_users / (detected_users + fp_users) if detected_users + fp_users else 0.0
    conn.close()
    return {
        "generated": datetime.now(settings.TZ).isoformat(timespec="seconds"),
        "setup": {"population": population, "insiders_total": len(insiders), "insiders_evaluated": len(evaluated),
                  "normal_users": len(sample), "events": len(events), "test_events": len(test),
                  "period": [events[0]["ts"][:10], events[-1]["ts"][:10]], "train_until": cut.date().isoformat(),
                  "train_days": TRAIN_DAYS, "step_days": STEP_DAYS, "window_days": WINDOW_DAYS,
                  "retrains": retrains, "seconds": round(seconds), "threshold": settings.ML_ALERT_THRESHOLD,
                  "malicious_events_seen": dict(kinds)},
        "by_scenario": by_scenario,
        "users": {"detected": detected_users, "evaluated": len(evaluated),
                  "recall": round(detected_users / len(evaluated), 3) if evaluated else 0.0,
                  "false_users": fp_users, "false_user_share": round(fp_users / len(sample), 3) if sample else 0.0,
                  "precision": round(precision_users, 3),
                  "false_days_per_1000": round(1000 * fp_days / normal_days, 2) if normal_days else 0.0,
                  "median_latency_days": round(median(latencies), 1) if latencies else None,
                  "medium_alerts_per_user_month": round(medium_normal / (len(sample) * months), 2) if sample else 0.0},
        "sessions": {"malicious": len(malicious_sessions), "flagged_malicious": tp,
                     "recall": round(tp / len(malicious_sessions), 3) if malicious_sessions else 0.0,
                     "normal": len(normal_sessions), "flagged_normal": fp,
                     "fpr": round(fp / len(normal_sessions), 4) if normal_sessions else 0.0,
                     "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0},
        "indicators": {"insider_windows": dict(in_window_alerts.most_common()),
                       "normal_users": dict(normal_alerts.most_common())},
    }


def render(r: dict) -> str:
    s, u, ses = r["setup"], r["users"], r["sessions"]
    out = [
        "# Оценка на CERT Insider Threat Dataset r4.2", "",
        f"Сформировано: {r['generated']} (scripts/evaluate_cert.py).", "",
        "## Условия эксперимента", "",
        f"- Данные: CERT r4.2, {s['period'][0]} — {s['period'][1]}; журналы входов, съёмных носителей и копирования "
        "файлов. Веб-журнал и почта не используются.",
        f"- Пользователи: {s['insiders_total']} размеченных инсайдеров и {s['normal_users']} обычных сотрудников "
        f"(случайная выборка из {s['population']}); событий — {s['events']}.",
        f"- Обучение — первые {s['train_days']} суток (до {s['train_until']}); дальше история проигрывается шагами по "
        f"{s['step_days']} суток, после каждого шага профили и модели переобучаются на последних "
        f"{s['window_days']} сутках (переобучений: {s['retrains']}).",
        "- Вердиктов аналитика нет; пороги и веса те же, что на синтетическом стенде, под CERT не подгонялись.",
        f"- В оценку вошли {s['insiders_evaluated']} инсайдеров, чей размеченный период попал в проигранную историю. "
        f"Их помеченные события в использованных журналах: {s['malicious_events_seen'] or 'нет'}.", "",
        "## Обнаружение инсайдеров", "",
        "Инсайдер обнаружен, если в его размеченный период риск достиг High (≥ 61) — был бы открыт инцидент.", "",
        "| Сценарий | Инсайдеров | Риск ≥ High | Есть алерт Medium и выше | Пиковый риск (медиана) |", "|---|---|---|---|---|",
    ]
    for key, b in r["by_scenario"].items():
        out.append(f"| {key}. {b['title']} | {b['insiders']} | {b['high']} | {b['medium_alert']} | {b['median_peak']} |")
    latency = f"{u['median_latency_days']} сут." if u["median_latency_days"] is not None else "—"
    out += [
        "", "| Показатель (уровень пользователей) | Значение |", "|---|---|",
        f"| Обнаружено инсайдеров | {u['detected']} из {u['evaluated']} (полнота {u['recall']:.0%}) |",
        f"| Обычных сотрудников, у которых риск хотя бы раз достиг High | {u['false_users']} из {s['normal_users']} "
        f"({u['false_user_share']:.0%}) |",
        f"| Точность (обнаруженные инсайдеры среди всех пользователей с риском High) | {u['precision']:.0%} |",
        f"| Дней с риском High на 1000 рабочих дней обычного сотрудника | {u['false_days_per_1000']} |",
        f"| Алертов Medium и выше на обычного сотрудника в месяц | {u['medium_alerts_per_user_month']} |",
        f"| От начала размеченного периода до риска High (медиана) | {latency} |",
        "", "## Уровень сессий", "",
        "Вредоносная сессия — сессия, в которую попало хотя бы одно размеченное событие; сессия считается "
        "отмеченной, если по ней есть алерт уровня Medium и выше.", "",
        "| Показатель | Значение |", "|---|---|",
        f"| Вредоносных сессий отмечено | {ses['flagged_malicious']} из {ses['malicious']} (полнота {ses['recall']:.0%}) |",
        f"| Обычных сессий отмечено | {ses['flagged_normal']} из {ses['normal']} (FPR {ses['fpr']:.2%}) |",
        f"| Точность | {ses['precision']:.1%} |",
        "", "## Какие индикаторы срабатывали", "",
        "| Индикатор | В периоды инсайдеров | У обычных сотрудников (за всё время) |", "|---|---|---|",
    ]
    names = list(dict.fromkeys(list(r["indicators"]["insider_windows"]) + list(r["indicators"]["normal_users"])))
    for name in names:
        out.append(f"| {INDICATORS.get(name, (name,))[0]} | {r['indicators']['insider_windows'].get(name, 0)} | "
                   f"{r['indicators']['normal_users'].get(name, 0)} |")
    out += ["", "## Как читать эти цифры", "",
            "- Датасет синтетический, но создан независимо от этой системы, поэтому цифры ближе к реальным, чем на "
            "стенде.",
            "- Часть сценариев проявляется в веб-журнале и почте, которые здесь не используются, — такие действия "
            "система увидеть не может.",
            "- Без вердиктов аналитика профиль не доучивается на ложных срабатываниях, и они повторяются; в "
            "эксплуатации их доля должна быть ниже.",
            f"- Прогон занял {s['seconds']} с."]
    return "\n".join(out) + "\n"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Оценка UEBA на CERT Insider Threat Dataset r4.2")
    parser.add_argument("--data", default=settings.env("CERT_DIR", str(settings.DATA_DIR / "cert")),
                        help="каталог с logon.csv, device.csv, file.csv, LDAP/ и answers/")
    parser.add_argument("--normal-users", type=int, default=200, help="сколько обычных сотрудников взять (0 — всех)")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--until", help="обработать историю только до этой даты (ГГГГ-ММ-ДД)")
    args = parser.parse_args()
    root = Path(args.data)
    if not root.exists():
        print(f"Каталог датасета не найден: {root}\nСкачайте CERT r4.2 (см. README) и укажите путь ключом --data.")
        return 2
    until = datetime.fromisoformat(args.until) + timedelta(days=1) if args.until else None
    report = run(root, args.normal_users, args.seed, until)
    settings.REPORTS_DIR.mkdir(exist_ok=True)
    (settings.REPORTS_DIR / "cert_evaluation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                                               encoding="utf-8")
    (settings.REPORTS_DIR / "cert_evaluation.md").write_text(render(report), encoding="utf-8")
    print(render(report))
    print(f"Отчёт сохранён: {settings.REPORTS_DIR / 'cert_evaluation.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
