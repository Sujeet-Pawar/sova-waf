"""Run data + training stages: python scripts/run_notebooks.py 01 02 03 04"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.training.pipeline import (  # noqa: E402
    calibrate_and_fuse,
    grouped,
    prepare_corpus,
    train_iforest_stage,
    train_transformer_stage,
    evaluate_models,
)


def main(stages: list[str]) -> None:
    want = set(stages) if stages else {"01", "02", "03", "04", "05"}
    prepared = None
    splits = None
    if want & {"01", "02", "03", "04", "05"}:
        prepared = prepare_corpus()
        splits = grouped(prepared["all"], prepared["split"])
        print("splits", {k: len(v) for k, v in splits.items()})
    if "02" in want:
        print("iforest", train_iforest_stage(splits))
    if "03" in want:
        print("transformer training…")
        train_transformer_stage(splits)
        print("transformer saved")
    if "04" in want:
        print("fusion", calibrate_and_fuse(splits))
    if "05" in want:
        from app.config import get_settings
        from app.feedback.registry import ModelRegistry
        models = get_settings().paths.resolve("models_dir")
        print("evaluation", evaluate_models(models, splits))
        print("promoted", ModelRegistry().promote(models))


if __name__ == "__main__":
    main(sys.argv[1:])
