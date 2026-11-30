from __future__ import annotations

import json
import shutil
import time
import uuid
from pathlib import Path

from app.config import get_settings


class ModelRegistry:
    def __init__(self, root: Path | None = None):
        cfg = get_settings()
        self.root = root or cfg.paths.resolve("registry_dir")
        self.root.mkdir(parents=True, exist_ok=True)

    def promote(self, models_dir: Path) -> Path:
        required = ("iforest.joblib", "transformer.pt", "arch.json", "calibration.json",
                    "fusion.json", "tokenizer.json", "evaluation.json")
        if any(not (models_dir / name).is_file() for name in required):
            raise ValueError("Complete, evaluated model bundle required")
        metrics = json.loads((models_dir / "evaluation.json").read_text(encoding="utf-8"))
        if metrics.get("hard_negatives", 0) == 0 or metrics.get("hard_negative_non_allow", 1) != 0:
            raise ValueError("Hard negatives must all Allow before promotion")
        previous = self.current()
        if previous:
            baseline = json.loads((previous / "evaluation.json").read_text(encoding="utf-8"))
            if metrics["holdout_sha256"] != baseline["holdout_sha256"]:
                raise ValueError("Frozen holdout mismatch")
            if metrics["iforest_auc"] < baseline["iforest_auc"] - 0.04 or metrics["fused_auc"] < baseline["fused_auc"] - 0.03:
                raise ValueError("Shadow evaluation rejected AUC regression")
        dest = self.root / f"v{time.time_ns()}-{uuid.uuid4().hex[:8]}"
        dest.mkdir(parents=True, exist_ok=True)
        for name in required:
            src = models_dir / name
            if src.exists():
                shutil.copy2(src, dest / name)
        pointer = {"current": dest.name, "previous": previous.name if previous else None, "ts": time.time()}
        self._write_pointer(pointer)
        return dest

    def _write_pointer(self, pointer: dict) -> None:
        temp = self.root / (uuid.uuid4().hex + ".tmp")
        temp.write_text(json.dumps(pointer), encoding="utf-8")
        temp.replace(self.root / "current.json")

    def rollback(self) -> Path:
        p = self.root / "current.json"
        pointer = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        previous = pointer.get("previous")
        if not previous or not (self.root / previous).is_dir():
            raise ValueError("No previous model version")
        self._write_pointer({"current": previous, "previous": pointer["current"], "ts": time.time()})
        return self.root / previous

    def current(self) -> Path | None:
        p = self.root / "current.json"
        if not p.exists():
            return None
        name = json.loads(p.read_text(encoding="utf-8")).get("current")
        d = self.root / str(name)
        return d if d.exists() else None
