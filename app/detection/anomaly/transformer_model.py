from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn

from app.request_processing.tokenizer import MASK_ID, VOCAB, request_token_ids


class TinyTransformer(nn.Module):
    def __init__(self, dim=128, layers=4, heads=8, ff=512, seq=512, vocab=VOCAB):
        super().__init__()
        self.seq = seq
        self.emb = nn.Embedding(vocab, dim)
        self.pos = nn.Parameter(self._sin_pos(seq, dim), requires_grad=False)
        layer = nn.TransformerEncoderLayer(
            d_model=dim,
            nhead=heads,
            dim_feedforward=ff,
            batch_first=True,
            norm_first=True,
            dropout=0.1,
        )
        self.enc = nn.TransformerEncoder(layer, num_layers=layers)
        self.head = nn.Linear(dim, vocab)

    @staticmethod
    def _sin_pos(seq: int, dim: int) -> torch.Tensor:
        pe = torch.zeros(seq, dim)
        pos = torch.arange(0, seq).unsqueeze(1).float()
        div = torch.exp(torch.arange(0, dim, 2).float() * (-math.log(10000.0) / dim))
        pe[:, 0::2] = torch.sin(pos * div)
        pe[:, 1::2] = torch.cos(pos * div[: pe[:, 1::2].shape[1]])
        return pe

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.emb(x) + self.pos[: x.size(1)]
        h = self.enc(h)
        return self.head(h)

    def encode(self, x: torch.Tensor) -> torch.Tensor:
        h = self.emb(x) + self.pos[: x.size(1)]
        return self.enc(h)


def token_losses(model: TinyTransformer, ids: list[int], device: str = "cpu") -> np.ndarray:
    model.eval()
    x = torch.tensor(ids, dtype=torch.long, device=device).unsqueeze(0)
    with torch.no_grad():
        logits = model(x)
        logp = torch.log_softmax(logits, dim=-1)
        tgt = x.clamp(max=MASK_ID)
        nll = -logp.gather(-1, tgt.unsqueeze(-1)).squeeze(-1)
    return nll.squeeze(0).cpu().numpy()


def anomaly_score(losses: np.ndarray, top_k: int = 10) -> float:
    if losses.size == 0:
        return 0.0
    k = min(top_k, losses.size)
    return float(np.sort(losses)[-k:].mean())


def cls_projection(model: TinyTransformer, ids: list[int], dim: int = 8, device: str = "cpu") -> np.ndarray:
    model.eval()
    x = torch.tensor(ids, dtype=torch.long, device=device).unsqueeze(0)
    with torch.no_grad():
        h = model.encode(x)[0, 0]
    v = h.cpu().numpy()
    if v.size >= dim:
        return v[:dim]
    return np.pad(v, (0, dim - v.size))


def load_transformer(path: Path, **kw) -> TinyTransformer | None:
    if not path.exists():
        return None
    model = TinyTransformer(**kw)
    try:
        state = torch.load(path, map_location="cpu", weights_only=True)
    except TypeError:
        state = torch.load(path, map_location="cpu")
    model.load_state_dict(state)
    model.eval()
    return model


def ids_for(method: str, path: str, query: str, body: str, seq: int) -> list[int]:
    return request_token_ids(method, path, query, body, max_len=seq)
