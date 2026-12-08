from __future__ import annotations

import json
import random
from pathlib import Path

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

from app.config import get_settings
from app.detection.anomaly.calibration import PercentileCalibrator
from app.detection.anomaly.isolation_forest import score_iforest, train_iforest
from app.detection.anomaly.transformer_model import TinyTransformer, anomaly_score, token_losses
from app.detection.behavioral.detector import heuristic_score
from app.detection.rules.engine import run_rules
from app.feature_engine.pipeline import FeaturePipeline
from app.request_processing.parser import record_to_parsed
from app.request_processing.tokenizer import MASK_ID, request_token_ids
from traffic_generator.generator import generate, split_templates


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.exists():
        return rows
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def record_split(rec: dict, tpl_split: dict, holdout_family: str) -> str:
    if holdout_family and rec.get("label") == "attack" and rec.get("family") == holdout_family:
        return "holdout"
    return tpl_split.get(rec.get("template", ""), "train")


def prepare_corpus() -> dict:
    cfg = get_settings()
    raw = cfg.paths.resolve("raw_dir")
    norm = cfg.paths.resolve("normalized_dir")
    n_b = cfg.data.fast_benign if cfg.fast_mode else cfg.data.min_benign
    n_a = cfg.data.fast_attack if cfg.fast_mode else cfg.data.min_attack
    generate(
        n_benign=n_b,
        n_attack=n_a,
        mutation_ratio=cfg.data.mutation_ratio,
        seed=cfg.seed,
        output_dir=raw,
        fast=cfg.fast_mode,
    )
    benign = load_jsonl(raw / "benign.jsonl")
    attacks = load_jsonl(raw / "attacks.jsonl")
    all_rec = benign + attacks
    smap = {"template_split": split_templates(
        [r for r in all_rec if r.get("family") != cfg.data.holdout_family],
        cfg.data.train_ratio, cfg.data.val_ratio, cfg.seed),
        "holdout_family": cfg.data.holdout_family}
    (norm / "split_map.json").write_text(json.dumps(smap, indent=2), encoding="utf-8")
    return {"benign": benign, "attacks": attacks, "split": smap, "all": all_rec}


def _xy(recs: list[dict], pipeline: FeaturePipeline) -> tuple[np.ndarray, np.ndarray]:
    xs, ys = [], []
    for r in recs:
        req = record_to_parsed(r)
        xs.append(pipeline.transform(req))
        ys.append(1 if r.get("label") == "attack" else 0)
    return np.stack(xs) if xs else np.zeros((0, pipeline.dim)), np.array(ys)


def train_iforest_stage(split_records: dict, models_dir: Path | None = None) -> dict:
    cfg = get_settings()
    models = models_dir or cfg.paths.resolve("models_dir")
    models.mkdir(parents=True, exist_ok=True)
    torch.set_num_threads(cfg.cpu_threads)
    pipe = FeaturePipeline()
    train_b = [r for r in split_records["train"] if r["label"] == "benign"]
    X, _ = _xy(train_b, pipe)
    trees = 80 if cfg.fast_mode else cfg.model.iforest_trees
    clf = train_iforest(X, trees, cfg.model.iforest_max_samples, cfg.seed)
    joblib.dump(clf, models / "iforest.joblib")
    return {"n": len(train_b)}


def _tf_arch(cfg) -> dict:
    if cfg.fast_mode:
        return {"dim": 64, "layers": 2, "heads": 4, "ff": 128, "seq": 128, "vocab": 256}
    return {
        "dim": cfg.model.transformer_dim,
        "layers": cfg.model.transformer_layers,
        "heads": cfg.model.transformer_heads,
        "ff": cfg.model.transformer_ff,
        "seq": cfg.model.transformer_seq,
        "vocab": 256,
    }


def train_transformer_stage(split_records: dict, models_dir: Path | None = None, *,
                            initial_models: Path | None = None) -> list[float]:
    cfg = get_settings()
    models = models_dir or cfg.paths.resolve("models_dir")
    models.mkdir(parents=True, exist_ok=True)
    random.seed(cfg.seed)
    torch.manual_seed(cfg.seed)
    arch = (json.loads((initial_models / "arch.json").read_text())
            if initial_models is not None else _tf_arch(cfg))
    seq = arch["seq"]
    train_b = [r for r in split_records["train"] if r["label"] == "benign"]
    if cfg.fast_mode and initial_models is None:
        train_b = random.sample(train_b, min(len(train_b), 400))
    model = TinyTransformer(
        dim=arch["dim"],
        layers=arch["layers"],
        heads=arch["heads"],
        ff=arch["ff"],
        seq=seq,
    )
    learning_rate = cfg.model.lr
    if initial_models is not None:
        model.load_state_dict(torch.load(initial_models / "transformer.pt", map_location="cpu", weights_only=True))
        learning_rate *= 0.1
    opt = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=0.01)
    device = "cpu"
    model.to(device)
    epochs = cfg.model.epochs_fast if cfg.fast_mode else cfg.model.epochs_full
    bs = cfg.model.batch_size
    loss_history = []
    model.train()
    for _ in range(epochs):
        random.shuffle(train_b)
        for i in range(0, len(train_b), bs):
            batch = train_b[i : i + bs]
            ids = []
            for r in batch:
                req = record_to_parsed(r)
                ids.append(request_token_ids(req.method, req.path, req.query, req.body, seq, pad=False))
            lengths = torch.tensor([len(row) for row in ids], device=device)
            x = torch.tensor([row + [0] * (seq - len(row)) for row in ids], device=device)
            mask = torch.rand_like(x, dtype=torch.float) < cfg.model.mask_ratio
            mask &= torch.arange(seq, device=device) < lengths[:, None]
            if not mask.any():
                continue
            masked = x.clone()
            masked[mask] = MASK_ID
            logits = model(masked)
            loss = nn.functional.cross_entropy(logits[mask], x[mask])
            opt.zero_grad()
            loss.backward()
            opt.step()
            loss_history.append(loss.item())
    torch.save(model.state_dict(), models / "transformer.pt")
    (models / "arch.json").write_text(json.dumps(arch, indent=2), encoding="utf-8")
    (models / "tokenizer.json").write_text(json.dumps({"vocab": 256, "mask": MASK_ID, "seq": seq}), encoding="utf-8")

    return loss_history


def record_behavioral_score(record: dict) -> float:
    """Score an offline session snapshot captured at request inspection time."""
    snapshot = record.get("session_snapshot")
    return heuristic_score(dict(snapshot)) if snapshot else 0.0


def calibrate_and_fuse(split_records: dict, models_dir: Path | None = None, *, evaluation_dir: Path | None = None) -> dict:
    cfg = get_settings()
    models = models_dir or cfg.paths.resolve("models_dir")
    pipe = FeaturePipeline()
    clf = joblib.load(models / "iforest.joblib")
    arch_path = models / "arch.json"
    arch = json.loads(arch_path.read_text(encoding="utf-8")) if arch_path.exists() else _tf_arch(cfg)
    tf = TinyTransformer(
        dim=arch["dim"],
        layers=arch["layers"],
        heads=arch["heads"],
        ff=arch["ff"],
        seq=arch["seq"],
    )
    try:
        state = torch.load(models / "transformer.pt", map_location="cpu", weights_only=True)
    except TypeError:
        state = torch.load(models / "transformer.pt", map_location="cpu")
    tf.load_state_dict(state)
    tf.eval()

    def component_scores(recs: list[dict]) -> tuple[np.ndarray, np.ndarray]:
        rules, ifs, tfs, behavior, y = [], [], [], [], []
        for r in recs:
            req = record_to_parsed(r)
            hits, rs, _ = run_rules(req)
            feat = pipe.transform(req)
            ifs.append(score_iforest(clf, feat))
            ids = request_token_ids(req.method, req.path, req.query, req.body, arch["seq"])
            tfs.append(anomaly_score(token_losses(tf, ids), cfg.model.top_k_loss))
            rules.append(rs)
            behavior.append(record_behavioral_score(r))
            y.append(1 if r.get("label") == "attack" else 0)
        X = np.stack([rules, ifs, tfs, behavior], axis=1)
        return X, np.array(y)

    val = split_records["val"]
    if cfg.fast_mode:
        rng = random.Random(cfg.seed)
        val = rng.sample(val, min(len(val), 400))
    Xv, yv = component_scores(val)
    ben = Xv[yv == 0]
    cal = {
        "rule": PercentileCalibrator.fit(ben[:, 0] if len(ben) else np.array([0.0]), cfg.fusion.tail_headroom).to_json(),
        "iforest": PercentileCalibrator.fit(ben[:, 1] if len(ben) else np.array([0.0]), cfg.fusion.tail_headroom).to_json(),
        "transformer": PercentileCalibrator.fit(ben[:, 2] if len(ben) else np.array([0.0]), cfg.fusion.tail_headroom).to_json(),
    }
    (models / "calibration.json").write_text(json.dumps(cal, indent=2), encoding="utf-8")
    cr = PercentileCalibrator.from_json(cal["rule"])
    ci = PercentileCalibrator.from_json(cal["iforest"])
    ct = PercentileCalibrator.from_json(cal["transformer"])
    Xc = np.stack(
        [
            [cr.transform(v) for v in Xv[:, 0]],
            [ci.transform(v) for v in Xv[:, 1]],
            [ct.transform(v) for v in Xv[:, 2]],
        ],
        axis=1,
    )
    Xf = np.column_stack((Xc, Xv[:, 3]))
    lr = LogisticRegression(max_iter=400)
    if len(set(yv.tolist())) < 2:
        weights = cfg.fusion.default_weights
        auc = None
    else:
        lr.fit(Xf, yv)
        coef = np.clip(lr.coef_[0], 0, None)
        if coef.sum() == 0:
            coef = np.array([0.489, 0.380, 0.131, 0.0])
        coef = coef / coef.sum()
        weights = {"rule": float(coef[0]), "iforest": float(coef[1]), "transformer": float(coef[2]), "behavioral": float(coef[3])}
        auc = float(roc_auc_score(yv, Xf @ coef))
    bands = cfg.fusion.default_bands
    fusion = {"weights": weights, "bands": bands, "hard_rule": cfg.fusion.hard_rule, "val_auc": auc}
    (models / "fusion.json").write_text(json.dumps(fusion, indent=2), encoding="utf-8")
    eval_dir = evaluation_dir or cfg.paths.resolve("evaluation_dir")
    (eval_dir / "val_fusion.json").write_text(json.dumps({"auc": auc, "n": len(yv), "weights": weights}), encoding="utf-8")
    return fusion


def grouped(all_rec: list[dict], smap: dict) -> dict[str, list[dict]]:
    tpl, hold = smap["template_split"], smap.get("holdout_family", "")
    out = {"train": [], "val": [], "test": [], "holdout": []}
    for r in all_rec:
        s = record_split(r, tpl, hold)
        out.setdefault(s, []).append(r)
    return out


def run_all(models_dir: Path | None = None) -> dict:
    prepared = prepare_corpus()
    splits = grouped(prepared["all"], prepared["split"])
    train_iforest_stage(splits, models_dir)
    train_transformer_stage(splits, models_dir)
    fusion = calibrate_and_fuse(splits, models_dir)
    metrics = evaluate_models(models_dir or get_settings().paths.resolve("models_dir"), splits)
    return {"splits": {k: len(v) for k, v in splits.items()}, "fusion": fusion, "evaluation": metrics}


def evaluate_models(models: Path, splits: dict | None = None) -> dict:
    """Freeze unseen requests once; compare every candidate on identical requests."""
    import hashlib
    from app.detection.anomaly.detector import load_bundle
    from app.enforcement.decision_engine import decide, load_fusion
    cfg = get_settings()
    frozen = cfg.paths.resolve("evaluation_dir") / "frozen_holdout.jsonl"
    if not frozen.exists():
        if splits is None:
            prepared = prepare_corpus()
            splits = grouped(prepared["all"], prepared["split"])
        rng = random.Random(cfg.seed)
        benign = [r for r in splits["test"] if r["label"] == "benign"]
        attacks = [r for r in splits["test"] + splits["holdout"] if r["label"] == "attack"]
        rows = rng.sample(benign, min(200, len(benign))) + rng.sample(attacks, min(200, len(attacks)))
        frozen.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    rows = load_jsonl(frozen)
    bundle, fusion, pipe = load_bundle(models), load_fusion(models), FeaturePipeline()
    ifs, fused, labels = [], [], []
    def evaluate(row):
        req = record_to_parsed(row)
        _, rule, hard = run_rules(req)
        scores = bundle.scores(req, pipe.transform(req), cfg.model.top_k_loss)
        calibrated = bundle.calibrated(rule, scores["iforest_raw"], scores["transformer_raw"])
        return scores["iforest_raw"], decide(*calibrated, record_behavioral_score(row), hard, fusion)
    for row in rows:
        raw, decision = evaluate(row)
        ifs.append(raw)
        fused.append(1.0 if decision.hard_rule else decision.fused)
        labels.append(int(row["label"] == "attack"))
    hard_negatives = load_jsonl(cfg.paths.resolve("raw_dir") / "hard_negatives.jsonl")
    non_allow = sum(evaluate(row)[1].action != "allow" for row in hard_negatives)
    metrics = {"holdout_sha256": hashlib.sha256(frozen.read_bytes()).hexdigest(),
        "iforest_auc": float(roc_auc_score(labels, ifs)),
        "fused_auc": float(roc_auc_score(labels, fused)), "n": len(rows),
        "hard_negatives": len(hard_negatives), "hard_negative_non_allow": non_allow}
    (models / "evaluation.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics
