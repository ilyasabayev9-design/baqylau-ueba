"""Конвейер обработки событий:

    сырое событие → нормализация (ECS) → хранилище → признаки → профиль →
    ML-оценка → индикаторы → алерты → риск → инциденты

Один и тот же код обслуживает и онлайн-поток (по одному событию), и пакетное
воспроизведение истории (replay): во втором случае «текущим временем» для
алертов и затухания риска считается время самого события.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import Counter
from dataclasses import dataclass, field

import numpy as np

from shared import settings

from . import alerts, baseline, db, detectors, features, ml, store
from .normalizer import NormalizationError, flatten, normalize

log = logging.getLogger("ueba.pipeline")

MIN_TRAINING_SAMPLES = 300


@dataclass
class Context:
    """Всё, что известно о событии к моменту детекции."""
    baseline: dict | None
    mature: bool            # есть ли у пользователя собственный зрелый профиль
    known_user: bool
    events: list[dict]
    n_failed: int
    raw: dict | None = None
    ctx: dict | None = None
    z: dict | None = None
    vector: list[float] | None = None
    ml: dict | None = None
    explain: list[dict] = field(default_factory=list)
    window: dict | None = None      # накопительные показатели за сутки и 7 суток


class Pipeline:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.baselines: dict[str, dict] = {}
        self.model: ml.ModelBundle | None = None
        self.stats: Counter = Counter()
        self.started = time.time()

    def reload(self) -> None:
        with self.lock:
            self.baselines = baseline.load_all()
            self.model = ml.load()
            if self.model is not None and self.model.feature_names != features.FEATURES:
                # Модель обучена на другом наборе признаков (база от прежней версии) — переобучаем.
                log.warning("model was trained on a different feature set, retraining")
                self.model = None
                try:
                    self.train()
                except RuntimeError as exc:
                    log.warning("retraining failed: %s", exc)

    # --- Контекст события ---------------------------------------------------
    def context(self, row: dict) -> Context:
        user = row["user"]
        own = self.baselines.get(user)
        profile = own or self.baselines.get(baseline.peer_key(row.get("dept")))
        if row.get("session"):
            events = store.session_events(row["session"], row["ts"], row["id"]) or [row]
        else:
            events = [row]
        t0 = events[0]["ts"]
        n_failed = store.failed_logins(user, t0 - baseline.FAILED_WINDOW, row["ts"])
        ctx = Context(baseline=profile, mature=own is not None,
                      known_user=own is not None or bool(row.get("role")),
                      events=events, n_failed=n_failed)
        if profile is None or row["action"] == "login_failed":
            return ctx
        ctx.raw = features.raw_counts(events, n_failed, profile["known"])
        ctx.ctx = features.context(row, profile)
        ctx.z = features.zscores(ctx.raw, profile)
        ctx.vector = features.vectorize(ctx.ctx, ctx.z)
        ctx.explain = features.explain(ctx.ctx, ctx.z, ctx.raw, profile)
        return ctx

    def attach_window(self, row: dict, ctx: Context) -> None:
        """Накопительные показатели пользователя за сутки и 7 суток на момент события.

        Считаются непосредственно перед детекцией, а не вместе с остальным контекстом:
        из окон исключаются сессии, по которым уже есть алерт, а при пакетной обработке
        алерты предыдущих событий пачки появляются только по ходу детекции.
        """
        periods = ctx.baseline.get("periods") if ctx.baseline and ctx.raw is not None else None
        if not periods or not row.get("session") or not features.affects_window(row):
            return
        if any(m not in periods["day"] for m in features.WINDOW_METRICS):
            return      # профиль от прежней версии: появится после переобучения
        user = row["user"]
        day = store.window_totals(user, features.day_start(row["ts"]), row["ts"], row["id"])
        week = store.window_totals(user, row["ts"] - features.WEEK_SECONDS, row["ts"], row["id"])
        ctx.window = {"day": day, "week": week, "periods": periods,
                      "z_day": features.window_z(day, periods["day"]),
                      "z_week": features.window_z(week, periods["week"])}

    # --- Обработка ----------------------------------------------------------
    def process_batch(self, raws: list[dict], *, replay: bool = False, detect: bool = True) -> dict:
        with self.lock:
            rows, rejected, duplicates = [], 0, 0
            for raw in raws:
                try:
                    doc = normalize(raw)
                except NormalizationError as exc:
                    rejected += 1
                    log.warning("event rejected: %s", str(exc).splitlines()[0])
                    continue
                row = flatten(doc)
                row["id"] = store.insert(row, doc, store.fingerprint(raw))
                if row["id"] is None:       # повторная доставка: событие уже учтено
                    duplicates += 1
                    continue
                rows.append(row)
            store.commit()
            self.stats["events"] += len(rows)
            self.stats["rejected"] += rejected
            self.stats["duplicates"] += duplicates
            if duplicates:
                log.info("duplicate events skipped: %d", duplicates)
            result = {"stored": len(rows), "rejected": rejected, "duplicates": duplicates, "alerts": 0}
            if not detect or self.model is None or not rows:
                return result

            rows.sort(key=lambda r: (r["ts"], r["id"]))
            contexts = [self.context(r) for r in rows]
            scored = [i for i, c in enumerate(contexts) if c.vector is not None]
            if scored:
                scores = self.model.score(np.array([contexts[i].vector for i in scored]))
                for j, i in enumerate(scored):
                    contexts[i].ml = {name: float(values[j]) for name, values in scores.items()}

            for row, ctx in zip(rows, contexts):
                self.attach_window(row, ctx)
                found = detectors.run(row, ctx)
                if not found:
                    continue
                now = row["ts"] if replay else time.time()
                subjects = set()
                for det in found:
                    det.evidence.update({"user": row["user"], "action": row["action"],
                                         "ip": row.get("ip"), "device": row.get("device")})
                    if ctx.ctx:
                        det.evidence.setdefault("geo", ctx.ctx["geo"])
                        det.evidence.setdefault("net", ctx.ctx["net"])
                    if det.indicator == "ml_anomaly":
                        det.evidence["features"] = ctx.explain
                    alerts.upsert(det, row, now)
                    subjects.add((det.subject_type, det.subject_id))
                for subject in subjects:
                    alerts.correlate(*subject, now)
                result["alerts"] += len(found)
            store.commit()
            self.stats["detections"] += result["alerts"]
            return result

    # --- Обучение -----------------------------------------------------------
    def training_matrix(self, now: float, days: int) -> tuple[dict, np.ndarray, list[dict], frozenset]:
        """Профили и матрица признаков по истории за `days` суток до момента `now`."""
        rows = store.events_between(now - days * 86400, now)
        # В обучение не идут сессии с алертом High/Critical и сессии, алерты которых вошли в инцидент.
        # Одиночный алерт Low/Medium, не доросший до инцидента (например, новый компьютер сотрудника),
        # обучению не мешает: иначе без вердикта аналитика профиль никогда не привык бы к новому.
        suspicious = {r["session"] for r in db.get().execute(
            "SELECT DISTINCT session FROM alerts WHERE session IS NOT NULL AND status!='false_positive' "
            "AND (severity IN ('high', 'critical') OR incident_id IS NOT NULL)").fetchall()}
        # Накопительный алерт относится не к одной сессии, а ко всем, давшим вклад в окно.
        for r in db.get().execute(
                "SELECT evidence FROM alerts WHERE indicator IN (?, ?) AND status!='false_positive'",
                store.PERIOD_INDICATORS).fetchall():
            suspicious.update(json.loads(r["evidence"] or "{}").get("session_ids", []))
        excluded = frozenset(suspicious)
        profiles, samples = baseline.build(rows, excluded)
        X = []
        for event, raw in samples:
            profile = profiles[event["user"]]
            X.append(features.vectorize(features.context(event, profile), features.zscores(raw, profile)))
        return profiles, np.array(X, dtype=float).reshape(len(X), len(features.FEATURES)), rows, excluded

    def train(self, now: float | None = None, days: int | None = None) -> dict:
        """Пересчитать профили и переобучить модели на истории за `days` суток.

        Сессии с неснятыми алертами High/Critical и сессии, вошедшие в инцидент, в
        обучение не попадают — иначе действия нарушителя «отравили» бы профиль. Сессии,
        признанные аналитиком ложными срабатываниями, наоборот, участвуют.
        """
        with self.lock:
            now = now or time.time()
            days = days or settings.BASELINE_DAYS
            profiles, X, rows, excluded = self.training_matrix(now, days)
            if len(X) < MIN_TRAINING_SAMPLES:
                raise RuntimeError(f"недостаточно данных для обучения: {len(X)} примеров "
                                   f"(нужно ≥ {MIN_TRAINING_SAMPLES})")
            bundle = ml.ModelBundle().fit(X)
            baseline.save_all(profiles)
            ml.save(bundle)
            self.baselines, self.model = profiles, bundle
            users = sum(1 for p in profiles.values() if p["maturity"] == "mature")
            info = {"trained_at": bundle.trained_at, "samples": len(X), "events": len(rows),
                    "users": users, "excluded_sessions": len(excluded), "days": days}
            db.meta_set("last_training", str(info))
            log.info("training done: %s", info)
            return info
