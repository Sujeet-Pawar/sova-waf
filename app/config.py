from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import os

import yaml
from pydantic import BaseModel, Field
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent.parent


class DataCfg(BaseModel):
    min_benign: int = 60000
    min_attack: int = 18000
    fast_benign: int = 4000
    fast_attack: int = 2000
    train_ratio: float = 0.70
    val_ratio: float = 0.12
    test_ratio: float = 0.18
    mutation_ratio: float = 0.30
    holdout_family: str = "crlf_mutated"


class PathsCfg(BaseModel):
    raw_dir: str = "data/raw"
    raw_real_dir: str = "data/raw_real"
    normalized_dir: str = "data/normalized"
    features_dir: str = "data/features"
    models_dir: str = "data/models"
    evaluation_dir: str = "data/evaluation"
    registry_dir: str = "data/registry"
    hot_db: str = "data/hot.sqlite"
    cold_dir: str = "data/cold"

    def resolve(self, key: str) -> Path:
        rel = getattr(self, key)
        p = ROOT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if key.endswith("_dir") or key.endswith("dir"):
            p.mkdir(parents=True, exist_ok=True)
        return p


class FusionCfg(BaseModel):
    rule_weight: float = 0.489
    iforest_weight: float = 0.380
    transformer_weight: float = 0.131
    behavioral_weight: float = 0.0
    allow_max: float = 0.7053
    flag_max: float = 0.8333
    challenge_max: float = 0.8593
    hard_rule: float = 0.85
    tail_headroom: float = 0.02

    @property
    def default_weights(self) -> dict:
        return {k: getattr(self, k + "_weight") for k in ("rule", "iforest", "transformer", "behavioral")}

    @property
    def default_bands(self) -> dict:
        return {k: getattr(self, k + "_max") for k in ("allow", "flag", "challenge")}


class ModelCfg(BaseModel):
    transformer_layers: int = 4
    transformer_dim: int = 128
    transformer_heads: int = 8
    transformer_ff: int = 512
    max_tokens: int = 512
    mask_token: int = 255
    iforest_trees: int = 300
    iforest_contamination: float = 0.01
    iforest_max_samples: int = 1024
    top_k_loss: int = 10
    lr: float = 0.0001
    epochs_fast: int = 1
    epochs_full: int = 10
    batch_size: int = 32
    mask_ratio: float = 0.15

    @property
    def transformer_seq(self) -> int:
        return self.max_tokens


class FileCfg(BaseModel):
    seed: int = 42
    fast_mode: bool = True
    data: DataCfg = Field(default_factory=DataCfg)
    paths: PathsCfg = Field(default_factory=PathsCfg)
    fusion: FusionCfg = Field(default_factory=FusionCfg)
    models: ModelCfg = Field(default_factory=ModelCfg)


class Settings(BaseModel):

    secret_key: str = "change-me-in-production"
    fast_mode: bool = True
    inspect_control_plane: bool = False
    allow_private_origins: bool = False
    admin_user: str = "admin"
    admin_password: str = "sova-admin"
    api_key: str = "sova-inspect-key"
    host: str = "127.0.0.1"
    port: int = 8443
    cpu_threads: int = Field(default=2, ge=1, le=32)

    seed: int = 42
    data: DataCfg = Field(default_factory=DataCfg)
    paths: PathsCfg = Field(default_factory=PathsCfg)
    fusion: FusionCfg = Field(default_factory=FusionCfg)
    models: ModelCfg = Field(default_factory=ModelCfg)

    @property
    def model(self) -> ModelCfg:
        return self.models


def load_yaml() -> FileCfg:
    path = ROOT / "config" / "config.yaml"
    if not path.exists():
        return FileCfg()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return FileCfg.model_validate(raw)


@lru_cache
def get_settings() -> Settings:
    file_cfg = load_yaml()
    values = file_cfg.model_dump()
    env = {**dotenv_values(ROOT / ".env"), **os.environ}
    for name in Settings.model_fields:
        value = env.get("SOVA_" + name.upper())
        if value is not None:
            values[name] = value
    return Settings.model_validate(values)
