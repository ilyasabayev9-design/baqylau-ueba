"""Оценка качества обнаружения (глава «Тестирование» дипломной работы).

Методика:
  * 42 суток синтетической нормальной активности; первые 28 — обучение,
    последние 14 — тест (модель их не видела);
  * в тестовый период внедряются размеченные сценарии атак (5 типов);
  * единица оценки — пользовательская сессия; оценка сессии = максимум оценки
    по её событиям;
  * сравниваются Isolation Forest, LOF, One-Class SVM, их ансамбль,
    автоэнкодер (PyTorch) и гибридный риск-скоринг (индикаторы + ML);
  * отдельный эксперимент — выгрузка малыми порциями: кампании на 5 рабочих
    дней, единица оценки — кампания, а не сессия.

Результат: reports/evaluation.md и reports/evaluation.json.
Запуск:  python -m scripts.evaluate
"""
from __future__ import annotations

import json
import math
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np  # noqa: E402
from sklearn.metrics import average_precision_score, roc_auc_score  # noqa: E402

from demo import behavior, org  # noqa: E402
from shared import settings  # noqa: E402
from ueba import db, ml, store  # noqa: E402
from ueba.pipeline import Pipeline  # noqa: E402

TRAIN_DAYS, TEST_DAYS, PER_SCENARIO, SEED = 28, 14, 15, 7
CAMPAIGNS = 12                      # кампаний «малыми порциями»: половина пользователей
PERIOD_INDICATORS = store.PERIOD_INDICATORS
END = datetime(2026, 11, 6, 20, 0, tzinfo=settings.TZ)   # фиксированная дата — отчёт воспроизводим
ATTACK_HOURS = {"account_takeover": (0, 5), "insider_exfiltration": (10, 16), "stealthy_exfiltration": (10, 15),
                "privilege_escalation": (21, 23), "password_spray": (1, 4)}
MODEL_TITLES = {"iforest": "Isolation Forest", "lof": "Local Outlier Factor", "ocsvm": "One-Class SVM",
                "ensemble": "Ансамбль (IF+LOF+OCSVM)", "autoencoder": "Автоэнкодер (PyTorch)"}


def autoencoder_scores(X_train: np.ndarray, X_test: np.ndarray) -> np.ndarray | None:
    """Плотный автоэнкодер 18→10→4→10→18; оценка аномальности — ошибка восстановления,
    калиброванная так же, как у остальных моделей (медиана → 0, квантиль 99,5 % → 0,5)."""
    try:
        import torch
        from torch import nn
    except ImportError:
        return None
    torch.manual_seed(SEED)
    mean, std = X_train.mean(0), X_train.std(0) + 1e-6
    train = torch.tensor((X_train - mean) / std, dtype=torch.float32)
    test = torch.tensor((X_test - mean) / std, dtype=torch.float32)
    d = train.shape[1]
    net = nn.Sequential(nn.Linear(d, 10), nn.ReLU(), nn.Linear(10, 4), nn.ReLU(),
                        nn.Linear(4, 10), nn.ReLU(), nn.Linear(10, d))
    optimizer = torch.optim.Adam(net.parameters(), lr=3e-3)
    for _ in range(40):
        order = torch.randperm(len(train))
        for i in range(0, len(train), 256):
            batch = train[order[i:i + 256]]
            optimizer.zero_grad()
            nn.functional.mse_loss(net(batch), batch).backward()
            optimizer.step()
    with torch.no_grad():
        err_train = ((net(train) - train) ** 2).mean(1).numpy()
        err_test = ((net(test) - test) ** 2).mean(1).numpy()
    q50, q_hi = np.percentile(err_train, [50, ml.CALIBRATION_QUANTILE])
    return np.clip((err_test - q50) / (2 * max(q_hi - q50, 1e-9)), 0, 1)


def prf(labels: np.ndarray, flagged: np.ndarray) -> dict:
    tp = int((flagged & (labels == 1)).sum())
    fp = int((flagged & (labels == 0)).sum())
    fn = int((~flagged & (labels == 1)).sum())
    tn = int((~flagged & (labels == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3), "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def fresh_db(name: str) -> None:
    path = settings.DATA_DIR / name
    for suffix in ("", "-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    path.with_suffix(".model.joblib").unlink(missing_ok=True)
    db.configure(path)
    db.init()


def slow_campaigns(train_events: list[dict], normal_test: list[dict], cut: datetime) -> dict:
    """Эксперимент «выгрузка малыми порциями».

    Половина пользователей ведёт кампанию: 5 рабочих дней по 3 короткие сессии.
    Остальные работают как обычно — по ним считаются ложные накопительные алерты.
    Сравнивается, что видят сессионные средства (индикаторы сессии и ML) и что
    добавляют накопительные признаки за сутки и 7 суток.
    """
    fresh_db("eval_slow.db")
    rng = random.Random(SEED + 1)
    names = [u["username"] for u in org.USERS]
    rng.shuffle(names)
    attackers = names[:CAMPAIGNS]
    events = list(normal_test)
    campaigns: dict[str, list[dict]] = {}
    for name in attackers:
        t_end = END - timedelta(days=rng.randint(0, 6), hours=rng.uniform(0, 3))
        campaigns[name] = behavior.fragmented_exfiltration(org.USERS_BY_NAME[name], t_end, rng)
        events += campaigns[name]
    events.sort(key=lambda e: e["ts"])

    pipeline = Pipeline()
    pipeline.process_batch(train_events, detect=False)
    pipeline.train(now=cut.timestamp(), days=TRAIN_DAYS)
    pipeline.process_batch(events, replay=True)

    conn = db.get()
    by_session = by_ml = by_period = incidents = 0
    flagged_sessions = total_sessions = 0
    days_to_alert, leaked_share, peaks = [], [], []
    for name, campaign in campaigns.items():
        sessions = {e["session_id"] for e in campaign if e["session_id"]}
        stamps = [datetime.fromisoformat(e["ts"]) for e in campaign]
        days = sorted({t.date() for t in stamps})
        t_first, t_last = min(stamps).timestamp(), max(stamps).timestamp()
        alerts = conn.execute("SELECT indicator, severity, session, created FROM alerts WHERE subject_type='user' "
                              "AND subject_id=?", (name,)).fetchall()
        own = [a for a in alerts if a["session"] in sessions and a["indicator"] not in PERIOD_INDICATORS]
        flagged = {a["session"] for a in own if a["severity"] != "low"}
        total_sessions += len(sessions)
        flagged_sessions += len(flagged)
        by_session += bool(flagged)
        by_ml += any(a["indicator"] == "ml_anomaly" for a in own)
        slow = [a for a in alerts if a["indicator"] == "slow_exfiltration" and t_first <= a["created"] <= t_last + 86400]
        if slow:
            by_period += 1
            fired = min(a["created"] for a in slow)
            days_to_alert.append(days.index(datetime.fromtimestamp(fired, settings.TZ).date()) + 1)
            downloads = [t.timestamp() for t, e in zip(stamps, campaign) if e["action"] == "file_download"]
            leaked_share.append(sum(1 for t in downloads if t <= fired) / len(downloads))
        incidents += conn.execute("SELECT COUNT(*) FROM incidents WHERE subject_id=? AND created BETWEEN ? AND ?",
                                  (name, t_first, t_last + 86400)).fetchone()[0] > 0
        peak = conn.execute("SELECT MAX(score) FROM risk_history WHERE subject_id=? AND ts BETWEEN ? AND ?",
                            (name, t_first, t_last + 86400)).fetchone()[0]
        peaks.append(peak or 0.0)
    false = conn.execute(
        f"SELECT subject_id, indicator FROM alerts WHERE indicator IN (?, ?) AND subject_id NOT IN "
        f"({', '.join('?' * len(attackers))})", (*PERIOD_INDICATORS, *attackers)).fetchall()
    conn.close()
    n = len(campaigns)
    return {
        "campaigns": n, "sessions_per_campaign": round(total_sessions / n, 1),
        "documents_per_campaign": round(sum(sum(1 for e in c if e["action"] == "file_download")
                                            for c in campaigns.values()) / n, 1),
        "session_level": round(by_session / n, 3), "ml": round(by_ml / n, 3),
        "sessions_flagged": round(flagged_sessions / total_sessions, 3),
        "period": round(by_period / n, 3), "incident": round(incidents / n, 3),
        "median_day": float(np.median(days_to_alert)) if days_to_alert else None,
        "median_leaked_share": round(float(np.median(leaked_share)), 3) if leaked_share else None,
        "median_peak_risk": round(float(np.median(peaks)), 1),
        "normal_users": len(names) - n, "false_alerts": len(false),
        "false_users": len({r["subject_id"] for r in false}),
    }


def main() -> None:
    fresh_db("eval.db")
    rng = random.Random(SEED)

    print("Генерация данных…")
    history = behavior.history(END, TRAIN_DAYS + TEST_DAYS, rng)
    cut = END - timedelta(days=TEST_DAYS)
    cut_iso = cut.isoformat(timespec="milliseconds")
    train_events = [e for e in history if e["ts"] <= cut_iso]
    test_events = [e for e in history if e["ts"] > cut_iso]
    normal_test = list(test_events)

    attack_of: dict[str, str] = {}      # session → сценарий
    for name, (h0, h1) in ATTACK_HOURS.items():
        for _ in range(PER_SCENARIO):
            while True:
                day = cut + timedelta(days=rng.randint(1, TEST_DAYS - 1))
                if h0 < 9 or day.weekday() < 5:
                    break
            t0 = day.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(hours=rng.uniform(h0, h1))
            events = behavior.run_scenario(name, t0, rng, rng.choice(org.USERS)["username"])
            for e in events:
                if e["session_id"]:
                    attack_of[e["session_id"]] = name
            test_events += events
    test_events.sort(key=lambda e: e["ts"])

    print("Обучение…")
    pipeline = Pipeline()
    pipeline.process_batch(train_events, detect=False)
    info = pipeline.train(now=cut.timestamp(), days=TRAIN_DAYS)
    _, X_train, _, _ = pipeline.training_matrix(cut.timestamp(), TRAIN_DAYS)

    print("Детекция на тестовом периоде…")
    pipeline.process_batch(test_events, replay=True)
    rows = [r for r in store.events_between(cut.timestamp(), END.timestamp() + 86400) if r["session"]]
    vectors, keep = [], []
    for row in rows:
        ctx = pipeline.context(row)
        if ctx.vector is not None:
            vectors.append(ctx.vector)
            keep.append(row)
    X_test = np.array(vectors)
    scores = {k: np.asarray(v) for k, v in pipeline.model.score(X_test).items()}
    ae = autoencoder_scores(X_train, X_test)
    if ae is not None:
        scores["autoencoder"] = ae

    sessions = sorted({r["session"] for r in keep})
    index = {s: i for i, s in enumerate(sessions)}
    labels = np.array([1 if s in attack_of else 0 for s in sessions])
    session_scores = {name: np.zeros(len(sessions)) for name in scores}
    for j, row in enumerate(keep):
        i = index[row["session"]]
        for name, values in scores.items():
            session_scores[name][i] = max(session_scores[name][i], values[j])

    threshold = settings.ML_ALERT_THRESHOLD
    models = {}
    for name, values in session_scores.items():
        models[name] = {"title": MODEL_TITLES[name], "roc_auc": round(float(roc_auc_score(labels, values)), 4),
                        "pr_auc": round(float(average_precision_score(labels, values)), 4),
                        **prf(labels, values >= threshold)}

    sweep = [{"threshold": t, **prf(labels, session_scores["ensemble"] >= t)}
             for t in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)]

    # Гибридный риск сессии: очки всех её алертов → шкала 0–100 (без затухания).
    points: dict[str, float] = defaultdict(float)
    indicators_normal: Counter = Counter()
    for a in db.get().execute("SELECT session, points, indicator FROM alerts WHERE session IS NOT NULL"):
        points[a["session"]] += a["points"]
        if a["session"] not in attack_of:
            indicators_normal[a["indicator"]] += 1
    risk = np.array([100 * (1 - math.exp(-points.get(s, 0.0) / settings.RISK_SATURATION)) for s in sessions])
    hybrid = {"roc_auc": round(float(roc_auc_score(labels, risk)), 4),
              "pr_auc": round(float(average_precision_score(labels, risk)), 4),
              "medium": prf(labels, np.round(risk) >= 31), "high": prf(labels, np.round(risk) >= 61)}

    by_scenario = {}
    for name in ATTACK_HOURS:
        idx = np.array([i for i, s in enumerate(sessions) if attack_of.get(s) == name])
        by_scenario[name] = {
            "title": behavior.SCENARIOS[name]["title"], "sessions": int(len(idx)),
            "iforest": round(float((session_scores["iforest"][idx] >= threshold).mean()), 3),
            "ensemble": round(float((session_scores["ensemble"][idx] >= threshold).mean()), 3),
            "hybrid_medium": round(float((np.round(risk[idx]) >= 31).mean()), 3),
            "hybrid_high": round(float((np.round(risk[idx]) >= 61).mean()), 3),
            "median_risk": round(float(np.median(risk[idx])), 1),
        }

    report = {
        "generated": datetime.now(settings.TZ).isoformat(timespec="seconds"),
        "setup": {"train_days": TRAIN_DAYS, "test_days": TEST_DAYS, "users": len(org.USERS),
                  "train_events": len(train_events), "test_events": len(test_events),
                  "train_samples": info["samples"], "test_sessions": len(sessions),
                  "attack_sessions": int(labels.sum()), "normal_sessions": int((labels == 0).sum()),
                  "threshold": threshold},
        "models": models, "threshold_sweep": sweep, "hybrid": hybrid, "by_scenario": by_scenario,
        "false_positive_indicators": dict(indicators_normal.most_common()),
    }
    db.get().close()
    print("Эксперимент «выгрузка малыми порциями»…")
    report["slow_campaigns"] = slow_campaigns(train_events, normal_test, cut)
    settings.REPORTS_DIR.mkdir(exist_ok=True)
    (settings.REPORTS_DIR / "evaluation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (settings.REPORTS_DIR / "evaluation.md").write_text(render(report), encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")   # консоль Windows не знает «≥»
    print(render(report))
    print(f"\nОтчёт сохранён: {settings.REPORTS_DIR / 'evaluation.md'}")


def render(r: dict) -> str:
    s = r["setup"]
    out = [
        "# Оценка качества обнаружения", "",
        f"Сформировано: {r['generated']} (scripts/evaluate.py, воспроизводимо: фиксированные дата и seed).", "",
        "## Условия эксперимента", "",
        f"- Пользователей: {s['users']}; обучение — {s['train_days']} суток ({s['train_events']} событий, "
        f"{s['train_samples']} обучающих примеров); тест — {s['test_days']} суток ({s['test_events']} событий).",
        f"- Тестовых сессий: {s['test_sessions']}, из них атакующих — {s['attack_sessions']}, "
        f"нормальных — {s['normal_sessions']}.",
        f"- Порог ML-алерта: {s['threshold']}. Сессия считается обнаруженной, если оценка хотя бы одного её события "
        "превысила порог.",
        "- Данные синтетические (генератор demo/behavior.py); на реальных данных показатели будут ниже.", "",
        "## Сравнение моделей (уровень сессий)", "",
        "| Модель | ROC-AUC | PR-AUC | Precision | Recall | F1 | FPR | TP | FP | FN |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for m in r["models"].values():
        out.append(f"| {m['title']} | {m['roc_auc']:.3f} | {m['pr_auc']:.3f} | {m['precision']:.3f} | "
                   f"{m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.4f} | {m['tp']} | {m['fp']} | {m['fn']} |")
    out += ["", "## Выбор порога ансамбля", "",
            "| Порог | Precision | Recall | F1 | FPR | FP | FN |", "|---|---|---|---|---|---|---|"]
    for m in r["threshold_sweep"]:
        mark = " (рабочий)" if m["threshold"] == s["threshold"] else ""
        out.append(f"| {m['threshold']}{mark} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
                   f"{m['fpr']:.4f} | {m['fp']} | {m['fn']} |")
    h = r["hybrid"]
    out += ["", "## Гибридный риск-скоринг (индикаторы + ML)", "",
            f"ROC-AUC {h['roc_auc']:.3f}, PR-AUC {h['pr_auc']:.3f}.", "",
            "| Порог риска сессии | Precision | Recall | F1 | FPR | TP | FP | FN |", "|---|---|---|---|---|---|---|---|"]
    for key, title in (("medium", "Medium (≥ 31)"), ("high", "High (≥ 61) — порог инцидента")):
        m = h[key]
        out.append(f"| {title} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | {m['fpr']:.4f} | "
                   f"{m['tp']} | {m['fp']} | {m['fn']} |")
    out += ["", "## Доля обнаруженных сессий по сценариям", "",
            "| Сценарий | Сессий | Isolation Forest | Ансамбль | Риск ≥ Medium | Риск ≥ High | Медианный риск |",
            "|---|---|---|---|---|---|---|"]
    for b in r["by_scenario"].values():
        out.append(f"| {b['title']} | {b['sessions']} | {b['iforest']:.0%} | {b['ensemble']:.0%} | "
                   f"{b['hybrid_medium']:.0%} | {b['hybrid_high']:.0%} | {b['median_risk']} |")
    out += ["", "## Анализ ложных срабатываний", "",
            "Алерты, возникшие в нормальных (не атакующих) сессиях тестового периода:", "",
            "| Индикатор | Алертов |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in r["false_positive_indicators"].items()] or ["| — | 0 |"]
    c = r.get("slow_campaigns")
    if c:
        day = f"{c['median_day']:g}-й из 5" if c["median_day"] is not None else "—"
        leaked = f"{c['median_leaked_share']:.0%}" if c["median_leaked_share"] is not None else "—"
        out += [
            "", "## Выгрузка малыми порциями (накопительные признаки)", "",
            f"Отдельный эксперимент на тех же данных: {c['campaigns']} пользователей из {s['users']} ведут кампанию — "
            f"5 рабочих дней, в среднем {c['sessions_per_campaign']:g} коротких сессий и "
            f"{c['documents_per_campaign']:g} конфиденциальных документов; остальные {c['normal_users']} работают "
            "как обычно. Единица оценки — кампания.", "",
            "| Показатель | Значение |", "|---|---|",
            f"| Сессий кампаний с сессионным алертом уровня Medium и выше | {c['sessions_flagged']:.0%} |",
            f"| Кампаний, где такой алерт есть хотя бы в одной сессии | {c['session_level']:.0%} |",
            f"| Кампаний с ML-алертом хотя бы в одной сессии | {c['ml']:.0%} |",
            f"| **Кампаний, обнаруженных накопительным индикатором (7 суток)** | **{c['period']:.0%}** |",
            f"| Кампаний, по которым открыт инцидент (риск ≥ 61) | {c['incident']:.0%} |",
            f"| День кампании, когда сработал накопительный индикатор (медиана) | {day} |",
            f"| Доля документов, выгруженных к этому моменту (медиана) | {leaked} |",
            f"| Пиковый риск пользователя за кампанию (медиана) | {c['median_peak_risk']} |",
            f"| Ложные накопительные алерты у пользователей без кампании | {c['false_alerts']} "
            f"(пользователей: {c['false_users']} из {c['normal_users']}) |",
            "",
            "Накопительный индикатор срабатывает не мгновенно: до алерта часть данных уже выгружена. "
            "Чем больше у сотрудника штатный объём работы с документами, тем позже заметна кампания.",
        ]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    main()
