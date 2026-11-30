from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.config import get_settings


@dataclass
class Decision:
    action: str
    fused: float
    rule: float
    iforest: float
    transformer: float
    behavioral: float
    hard_rule: bool
    explanation: dict = field(default_factory=dict)
    latency_ms: float = 0.0


def load_fusion(models_dir: Path | None = None) -> dict:
    cfg = get_settings()
    models_dir = models_dir or cfg.paths.resolve("models_dir")
    path = models_dir / "fusion.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {
        "weights": cfg.fusion.default_weights,
        "bands": cfg.fusion.default_bands,
        "hard_rule": cfg.fusion.hard_rule,
    }


def fuse(rule: float, iforest: float, transformer: float, behavioral: float, weights: dict) -> float:
    w_r = float(weights.get("rule", 0.489))
    w_i = float(weights.get("iforest", 0.380))
    w_t = float(weights.get("transformer", 0.131))
    w_b = float(weights.get("behavioral", 0.0))
    s = w_r + w_i + w_t + w_b
    if s <= 0:
        s = 1.0
    return (w_r * rule + w_i * iforest + w_t * transformer + w_b * behavioral) / s


def decide(
    rule: float,
    iforest: float,
    transformer: float,
    behavioral: float,
    hard: bool,
    fusion: dict | None = None,
) -> Decision:
    fusion = fusion or load_fusion()
    fused = fuse(rule, iforest, transformer, behavioral, fusion.get("weights") or {})
    if hard:
        action = "block"
    else:
        bands = fusion.get("bands") or {}
        allow_t = float(bands.get("allow", 0.7053))
        flag_t = float(bands.get("flag", 0.8333))
        ch_t = float(bands.get("challenge", 0.8593))
        if fused < allow_t:
            action = "allow"
        elif fused < flag_t:
            action = "flag"
        elif fused < ch_t:
            action = "challenge"
        else:
            action = "block"
    return Decision(
        action=action,
        fused=fused,
        rule=rule,
        iforest=iforest,
        transformer=transformer,
        behavioral=behavioral,
        hard_rule=hard,
    )


def challenge_token(secret: str, client: str) -> str:
    ts = str(int(time.time()))
    sig = hmac.new(secret.encode(), f"{client}:{ts}".encode(), hashlib.sha256).hexdigest()
    return f"{ts}.{sig}"


def verify_challenge(secret: str, client: str, token: str, max_age: int = 120) -> bool:
    try:
        ts, sig = token.split(".", 1)
        if abs(time.time() - int(ts)) > max_age:
            return False
        expect = hmac.new(secret.encode(), f"{client}:{ts}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expect, sig)
    except Exception:
        return False
