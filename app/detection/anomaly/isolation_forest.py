from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest


def sigmoid(x: np.ndarray | float) -> np.ndarray | float:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -20, 20)))


def train_iforest(X: np.ndarray, n_estimators: int = 300, max_samples: int = 1024, seed: int = 42) -> IsolationForest:
    n = X.shape[0]
    ms = min(max_samples, n) if n else 256
    clf = IsolationForest(
        n_estimators=n_estimators,
        max_samples=ms,
        contamination=0.01,
        random_state=seed,
        n_jobs=-1,
    )
    clf.fit(X)
    return clf


def score_iforest(clf: IsolationForest, x: np.ndarray) -> float:
    raw = -float(clf.decision_function(x.reshape(1, -1))[0])
    return float(np.clip(sigmoid(raw), 0.0, 1.0))


def load_iforest(path: Path) -> IsolationForest | None:
    if not path.exists():
        return None
    return joblib.load(path)
