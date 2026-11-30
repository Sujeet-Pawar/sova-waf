from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from app.config import get_settings
from app.detection.anomaly.calibration import PercentileCalibrator
from app.detection.anomaly.isolation_forest import load_iforest, score_iforest
from app.detection.anomaly.transformer_model import (
    TinyTransformer,
    anomaly_score,
    cls_projection,
    ids_for,
    load_transformer,
    token_losses,
)
from app.request_processing.parser import ParsedRequest


@dataclass
class AnomalyBundle:
    iforest: object | None
    transformer: TinyTransformer | None
    cal_if: PercentileCalibrator
    cal_tf: PercentileCalibrator
    cal_rule: PercentileCalibrator
    device: str = "cpu"

    def scores(self, req: ParsedRequest, features: np.ndarray, top_k: int = 10) -> dict:
        out = {
            "iforest_raw": 0.0,
            "transformer_raw": 0.0,
            "token_losses": [],
            "top_tokens": [],
            "cls": None,
        }
        if self.iforest is not None:
            out["iforest_raw"] = score_iforest(self.iforest, features)
        if self.transformer is not None:
            seq = int(getattr(self.transformer, "seq", 512))
            ids = ids_for(req.method, req.path, req.query, req.body, seq)
            losses = token_losses(self.transformer, ids, self.device)
            out["transformer_raw"] = anomaly_score(losses, top_k)
            out["token_losses"] = losses.tolist()
            top_idx = np.argsort(losses)[-8:][::-1]
            out["top_tokens"] = [{"index": int(i), "loss": float(losses[i])} for i in top_idx]
            out["cls"] = cls_projection(self.transformer, ids, 8, self.device)
        return out

    def calibrated(self, rule: float, iforest: float, transformer: float) -> tuple[float, float, float]:
        return (
            self.cal_rule.transform(rule),
            self.cal_if.transform(iforest),
            self.cal_tf.transform(transformer),
        )


def load_bundle(models_dir: Path | None = None) -> AnomalyBundle:
    cfg = get_settings()
    models_dir = models_dir or cfg.paths.resolve("models_dir")
    iforest = load_iforest(models_dir / "iforest.joblib")
    arch_path = models_dir / "arch.json"
    if arch_path.exists():
        arch = json.loads(arch_path.read_text(encoding="utf-8"))
    else:
        arch = {
            "dim": cfg.model.transformer_dim,
            "layers": cfg.model.transformer_layers,
            "heads": cfg.model.transformer_heads,
            "ff": cfg.model.transformer_ff,
            "seq": cfg.model.transformer_seq,
        }
    tf = load_transformer(
        models_dir / "transformer.pt",
        dim=arch.get("dim", 128),
        layers=arch.get("layers", 4),
        heads=arch.get("heads", 8),
        ff=arch.get("ff", 512),
        seq=arch.get("seq", 512),
    )
    cal_path = models_dir / "calibration.json"
    fusion_fallback = {
        "rule": {"knots_x": [0, 1], "knots_y": [0, 1]},
        "iforest": {"knots_x": [0, 1], "knots_y": [0, 1]},
        "transformer": {"knots_x": [0, 20], "knots_y": [0, 1]},
    }
    cal = json.loads(cal_path.read_text(encoding="utf-8")) if cal_path.exists() else fusion_fallback
    return AnomalyBundle(
        iforest=iforest,
        transformer=tf,
        cal_if=PercentileCalibrator.from_json(cal.get("iforest", fusion_fallback["iforest"])),
        cal_tf=PercentileCalibrator.from_json(cal.get("transformer", fusion_fallback["transformer"])),
        cal_rule=PercentileCalibrator.from_json(cal.get("rule", fusion_fallback["rule"])),
    )
