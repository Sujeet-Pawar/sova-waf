from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import unquote_plus

from app.request_processing.normalizer import normalize_text, parse_discrepancy
from app.request_processing.parser import ParsedRequest
from app.request_processing.sanitizer import SECRET_KEYS

from . import command_injection, header_injection, malformed, sqli, ssrf_xxe_ssti, traversal, xss

SKIP_HEADER_SCAN = set(SECRET_KEYS) | {"origin", "referer"}


@dataclass
class Hit:
    rule_id: str
    score: float
    span: str
    start: int
    end: int
    surface: str = "input"


def _collect(fn, text: str, surface: str) -> list[Hit]:
    hits = []
    for h in fn(text or ""):
        hits.append(Hit(h.rule_id, h.score, h.span, h.start, h.end, surface))
    return hits


def run_rules(req: ParsedRequest) -> tuple[list[Hit], float, bool]:
    raw_input = f"{req.method} {req.path}?{req.query}\n{req.body}"
    norm_input, rounds = normalize_text(raw_input)
    disc = parse_discrepancy(raw_input, norm_input)

    hits: list[Hit] = []
    detectors = [
        sqli.detect,
        xss.detect,
        command_injection.detect,
        traversal.detect,
        ssrf_xxe_ssti.detect,
        header_injection.detect,
        malformed.detect,
    ]
    surfaces = {
        "raw": raw_input,
        "norm": norm_input,
        "body": req.body,
        "path": req.path + "?" + req.query,
        "query_form": normalize_text(unquote_plus(req.query))[0],
        "sql_comments": re.sub(r"/\*.*?\*/", " ", norm_input, flags=re.S),
    }
    if "application/x-www-form-urlencoded" in req.headers.get("content-type", ""):
        surfaces["form"] = normalize_text(unquote_plus(req.body))[0]
    for name, text in surfaces.items():
        for det in detectors:
            if det is header_injection.detect and name == "body":
                # raw CR/LF in bodies is framing; encoded checked via raw_input
                continue
            hits.extend(_collect(det, text, name))

    # headers: raw + normalized, skip secrets and Origin/Referer for SSRF
    for hk, hv in req.headers.items():
        if hk.lower() in SKIP_HEADER_SCAN:
            continue
        n, _ = normalize_text(hv)
        for det in detectors:
            if det is ssrf_xxe_ssti.detect:
                continue
            hits.extend(_collect(det, hv, f"hdr:{hk}"))
            hits.extend(_collect(det, n, f"hdrn:{hk}"))

    hits.extend(malformed.meta_hits(req, disc, rounds))

    # de-dupe by rule_id keeping max score
    best: dict[str, Hit] = {}
    for h in hits:
        prev = best.get(h.rule_id)
        if prev is None or h.score > prev.score:
            best[h.rule_id] = h
    uniq = list(best.values())
    score = max((h.score for h in uniq), default=0.0)
    families = {h.rule_id.split(".", 1)[0] for h in uniq}
    if len(families) >= 2:
        score = min(1.0, score + 0.05)
    hard = any(h.score >= 0.85 for h in uniq)
    return uniq, score, hard
