"""ML Detection Engine — обнаружение аномалий без учителя.

Ансамбль из трёх классических моделей, обучаемых только на нормальном поведении:
  * Isolation Forest      — основная модель (устойчива, не требует масштабирования);
  * Local Outlier Factor  — плотностная модель в режиме novelty detection;
  * One-Class SVM         — граница области нормальных наблюдений.

«Сырые» оценки моделей несопоставимы между собой, поэтому каждая калибруется
по обучающей выборке: медиана → 0, квантиль 99,5 % → 0,5, далее линейно до 1.
Итог — взвешенное среднее; порог алерта задаётся settings.ML_ALERT_THRESHOLD
и подбирается по отчёту scripts/evaluate.py.
"""
from __future__ import annotations

import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from shared import settings

from . import features

MODEL_NAMES = {"iforest": "Isolation Forest", "lof": "Local Outlier Factor", "ocsvm": "One-Class SVM"}
WEIGHTS = {"iforest": 0.5, "lof": 0.25, "ocsvm": 0.25}
MAX_DISTANCE_SAMPLES = 6000   # LOF и OCSVM обучаются на подвыборке (сложность O(n²))
CALIBRATION_QUANTILE = 99.5


def model_path() -> Path:
    from . import db
    return Path(db.path()).with_suffix(".model.joblib")


class ModelBundle:
    def __init__(self) -> None:
        self.trained_at: float | None = None
        self.n_samples = 0
        self.feature_names = list(features.FEATURES)
        self.calibration: dict[str, tuple[float, float]] = {}

    def fit(self, X: np.ndarray, seed: int = 42) -> "ModelBundle":
        X = np.asarray(X, dtype=float)
        self.scaler = StandardScaler().fit(X)
        self.iforest = IsolationForest(n_estimators=200, max_samples=min(512, len(X)),
                                       random_state=seed).fit(X)
        # Дубликаты ломают LOF (нулевые расстояния до соседей), поэтому убираем их.
        unique = np.unique(np.round(self.scaler.transform(X), 3), axis=0)
        if len(unique) > MAX_DISTANCE_SAMPLES:
            idx = np.random.default_rng(seed).choice(len(unique), MAX_DISTANCE_SAMPLES, replace=False)
            unique = unique[idx]
        self.lof = LocalOutlierFactor(n_neighbors=min(35, len(unique) - 1), novelty=True).fit(unique)
        self.ocsvm = OneClassSVM(nu=0.01, gamma="scale").fit(unique)
        self.n_samples = int(len(X))
        self.n_distance_samples = int(len(unique))
        for name, scores in self.raw_scores(X).items():
            q50, q_hi = np.percentile(scores, [50, CALIBRATION_QUANTILE])
            self.calibration[name] = (float(q50), float(max(q_hi - q50, 1e-9)))
        self.trained_at = time.time()
        return self

    def raw_scores(self, X: np.ndarray) -> dict[str, np.ndarray]:
        """Оценки аномальности моделей: чем больше, тем аномальнее."""
        X = np.asarray(X, dtype=float)
        Xs = self.scaler.transform(X)
        return {
            "iforest": -self.iforest.score_samples(X),
            "lof": -self.lof.score_samples(Xs),
            "ocsvm": -self.ocsvm.score_samples(Xs),
        }

    def score(self, X: np.ndarray) -> dict[str, np.ndarray]:
        """Калиброванные оценки в диапазоне [0, 1] по каждой модели и ансамблю."""
        out: dict[str, np.ndarray] = {}
        for name, raw in self.raw_scores(X).items():
            q50, spread = self.calibration[name]
            out[name] = np.clip((raw - q50) / (2 * spread), 0.0, 1.0)
        out["ensemble"] = sum(WEIGHTS[name] * out[name] for name in WEIGHTS)
        return out

    def info(self) -> dict:
        return {
            "trained_at": self.trained_at, "n_samples": self.n_samples,
            "n_distance_samples": getattr(self, "n_distance_samples", 0),
            "features": self.feature_names,
            "feature_labels": {f: features.LABELS[f.removeprefix("z_")] for f in self.feature_names},
            "models": MODEL_NAMES, "weights": WEIGHTS,
            "threshold": settings.ML_ALERT_THRESHOLD,
            "calibration_quantile": CALIBRATION_QUANTILE,
        }


def save(bundle: ModelBundle) -> None:
    joblib.dump(bundle, model_path())


def load() -> ModelBundle | None:
    path = model_path()
    if not path.exists():
        return None
    # joblib-файл создаётся самим сервисом в каталоге данных; сторонние файлы сюда не кладутся.
    return joblib.load(path)
