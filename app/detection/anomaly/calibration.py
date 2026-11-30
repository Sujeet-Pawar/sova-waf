from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass
class PercentileCalibrator:
    knots_x: list[float]
    knots_y: list[float]

    def transform(self, score: float) -> float:
        if not self.knots_x:
            return float(np.clip(score, 0, 1))
        return float(np.interp(score, self.knots_x, self.knots_y, left=0.0, right=1.0))

    def to_json(self) -> dict:
        return {"knots_x": self.knots_x, "knots_y": self.knots_y}

    @classmethod
    def from_json(cls, d: dict) -> "PercentileCalibrator":
        return cls(list(d.get("knots_x") or []), list(d.get("knots_y") or []))

    @classmethod
    def fit(cls, benign_scores: np.ndarray, tail_headroom: float = 0.02) -> "PercentileCalibrator":
        s = np.sort(np.asarray(benign_scores, dtype=float))
        if s.size == 0:
            return cls([0.0, 1.0], [0.0, 1.0])
        pct = np.arange(0, 1000, 1) / 10.0  # 0.1 percentile
        xs = np.percentile(s, pct)
        ys = pct / 100.0
        xmax = float(s.max()) * (1.0 + tail_headroom)
        xs = np.append(xs, xmax)
        ys = np.append(ys, 1.0)
        # unique x
        ux, idx = np.unique(xs, return_index=True)
        uy = ys[idx]
        return cls(ux.tolist(), uy.tolist())
