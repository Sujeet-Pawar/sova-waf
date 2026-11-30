from __future__ import annotations

import time
import uuid
from urllib.parse import urlparse

import numpy as np

from app.config import get_settings
from app.detection.anomaly.detector import AnomalyBundle, load_bundle
from app.detection.behavioral.detector import SessionTracker, heuristic_score
from app.detection.rules.engine import run_rules
from app.enforcement.decision_engine import Decision, decide, load_fusion
from app.feature_engine.pipeline import FeaturePipeline
from app.request_processing.parser import ParsedRequest, parse_http_request

MEDIA_EXT = {".mp4", ".webm", ".m4s", ".m3u8", ".ts", ".mp3", ".aac", ".ogg", ".woff2", ".woff", ".ttf"}
MEDIA_HOST_HINTS = ("googlevideo.com", "ytimg.com", "ggpht.com", "gvt1.com")


class InspectEngine:
    def __init__(self) -> None:
        self.cfg = get_settings()
        import torch
        torch.set_num_threads(self.cfg.cpu_threads)
        self.pipeline = FeaturePipeline()
        self.sessions = SessionTracker()
        self.reload_models()

    def reload_models(self) -> None:
        from app.feedback.registry import ModelRegistry
        directory = ModelRegistry().current()
        bundle, fusion = load_bundle(directory), load_fusion(directory)
        self.bundle, self.fusion = bundle, fusion

    def is_media_fast_path(self, req: ParsedRequest) -> bool:
        host = (req.host or urlparse(req.url).netloc or "").lower()
        path = (req.path or "").lower()
        host = (urlparse(req.url).hostname or "").lower()
        if req.method != "GET":
            return False
        if any(host == h or host.endswith("." + h) for h in MEDIA_HOST_HINTS):
            return True
        if any(path.endswith(ext) for ext in MEDIA_EXT):
            return True
        if req.method == "GET" and "range" in req.headers and "/videoplayback" in path:
            return True
        return False

    def inspect(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        body: str = "",
        client_ip: str = "127.0.0.1",
        fast_media: bool = False,
    ) -> Decision:
        t0 = time.perf_counter()
        req = parse_http_request(method, url, headers, body, client_ip)
        hits, rule_raw, hard = run_rules(req)
        if hard:
            d = decide(rule_raw, 0.0, 0.0, 0.0, True, self.fusion)
            d.explanation = {"request_id": str(uuid.uuid4()), "reason": "hard_rule",
                "hits": [{"rule_id": h.rule_id, "score": h.score, "span": h.span,
                          "surface": h.surface} for h in hits],
                "raw": {"rule": rule_raw, "iforest": None, "transformer": None}}
            d.latency_ms = (time.perf_counter() - t0) * 1000
            return d
        if fast_media and self.is_media_fast_path(req):
            d = Decision(
                action="allow",
                fused=0.0,
                rule=0.0,
                iforest=0.0,
                transformer=0.0,
                behavioral=0.0,
                hard_rule=False,
                explanation={"reason": "media_fast_path", "hits": []},
            )
            d.latency_ms = (time.perf_counter() - t0) * 1000
            d.explanation["request_id"] = str(uuid.uuid4())
            return d

        cookie = req.headers.get("cookie", "")
        ua = req.headers.get("user-agent", "")
        snap = self.sessions.observe(self.sessions.key(cookie, client_ip, ua), req.path, req.method)
        b_score = heuristic_score(snap)

        # IF was fitted without session state or transformer embeddings.
        features = self.pipeline.transform(req)
        ano = self.bundle.scores(req, features, self.cfg.model.top_k_loss)

        rule_c, if_c, tf_c = self.bundle.calibrated(rule_raw, ano["iforest_raw"], ano["transformer_raw"])
        d = decide(rule_c, if_c, tf_c, b_score, hard, self.fusion)
        d.explanation = {
            "request_id": str(uuid.uuid4()),
            "hits": [
                {"rule_id": h.rule_id, "score": h.score, "span": h.span, "surface": h.surface}
                for h in hits[:20]
            ],
            "top_tokens": ano.get("top_tokens") or [],
            "views": {
                "lexical": float(features[0:8].mean()) if features.size >= 8 else 0.0,
                "semantic": float(features[8:16].mean()) if features.size >= 16 else 0.0,
                "behavioral": float(features[16:24].mean()) if features.size >= 24 else 0.0,
                "statistical": float(features[24:32].mean()) if features.size >= 32 else 0.0,
                "contextual": float(features[32:40].mean()) if features.size >= 40 else 0.0,
            },
            "behavioral_severity": "high" if b_score >= 0.7 else ("medium" if b_score >= 0.4 else "benign"),
            "will_harm": b_score >= 0.75,
            "raw": {
                "rule": rule_raw,
                "iforest": ano["iforest_raw"],
                "transformer": ano["transformer_raw"],
            },
        }
        d.latency_ms = (time.perf_counter() - t0) * 1000
        return d


_ENGINE: InspectEngine | None = None


def get_engine() -> InspectEngine:
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = InspectEngine()
    return _ENGINE
