import hashlib
import json
import socket
from pathlib import Path

import pytest

from app.config import get_settings
from app.enforcement.challenge import verify_proof
from app.enforcement.decision_engine import challenge_token
from app.feedback.registry import ModelRegistry
from app.gateway.inspect_engine import InspectEngine
from app.gateway.origins import resolve_origin
from app.logging_service.masking import mask_event
from app.request_processing.parser import parse_http_request, record_to_parsed
from app.training.pipeline import prepare_corpus, grouped


def test_settings_environment_overrides_yaml(monkeypatch):
    monkeypatch.setenv("SOVA_FAST_MODE", "false")
    get_settings.cache_clear()
    try:
        assert get_settings().fast_mode is False
        assert get_settings().model.top_k_loss == 10
    finally:
        get_settings.cache_clear()


def test_parser_ip_is_not_path():
    req = parse_http_request("GET", "https://example.com/api?q=test", {}, "", "192.0.2.4")
    assert req.path == "/api"
    assert req.client_ip == "192.0.2.4"
    assert record_to_parsed({"url": "https://example.com/x", "query": "v=1"}).query == "v=1"


@pytest.mark.parametrize("url", [
    "https://example.com/video.mp4?q=<script>alert(1)</script>",
    "https://googlevideo.com.attacker.example/watch?q=<script>alert(1)</script>",
    "https://rr.googlevideo.com/videoplayback?q=<script>alert(1)</script>",
])
def test_media_cannot_bypass_server_rules(url, monkeypatch):
    engine = InspectEngine()
    def fail(*args):
        raise AssertionError("Hard rules must not invoke ML")
    monkeypatch.setattr(engine.bundle, "scores", fail)
    assert engine.inspect("GET", url, fast_media=True).action == "block"


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "0.0.0.0"])
def test_dns_private_origins_refused(monkeypatch, address):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (address, 443))])
    with pytest.raises(ValueError):
        resolve_origin("https://public-looking.example")


def test_secret_masking_all_event_surfaces():
    event = mask_event({"url": "https://example.com/x?access_token=querysecret&%70assword=encodedsecret",
        "headers": {"Authorization": "Bearer headersecret"},
        "body": 'password=formsecret&otp=otpsecret',
        "explanation": {"hits": [{"span": 'token=spansecret'}], "secret": "nestedsecret"}})
    stored = json.dumps(event)
    for secret in ("querysecret", "encodedsecret", "headersecret", "formsecret", "otpsecret", "spansecret", "nestedsecret"):
        assert secret not in stored


def test_challenge_requires_valid_proof():
    token = challenge_token("test-key", "client")
    assert not verify_proof("test-key", "client", token)
    nonce = 0
    while True:
        digest = hashlib.sha256(f"{token}:{nonce}".encode()).digest()
        if digest[0] == 0 and digest[1] < 16:
            break
        nonce += 1
    proof = f"{token}.{nonce}"
    assert verify_proof("test-key", "client", proof)
    assert not verify_proof("test-key", "other-client", proof)


def bundle(path, auc=0.9, bad=0):
    path.mkdir()
    for name in ("iforest.joblib", "transformer.pt", "arch.json", "calibration.json", "fusion.json", "tokenizer.json"):
        (path / name).write_text("{}")
    (path / "evaluation.json").write_text(json.dumps({"holdout_sha256": "frozen",
        "iforest_auc": auc, "fused_auc": auc, "hard_negatives": 400, "hard_negative_non_allow": bad}))


def test_registry_rejects_regression_and_rolls_back(tmp_path):
    registry = ModelRegistry(tmp_path / "registry")
    one, two, bad = (tmp_path / n for n in ("one", "two", "bad"))
    bundle(one); bundle(two, 0.91); bundle(bad, 0.5)
    first = registry.promote(one)
    second = registry.promote(two)
    assert (second / "arch.json").exists()
    with pytest.raises(ValueError, match="regression"):
        registry.promote(bad)
    assert registry.current() == second
    assert registry.rollback() == first
    assert registry.current() == first


def test_registry_rejects_false_positive(tmp_path):
    candidate = tmp_path / "candidate"
    bundle(candidate, bad=1)
    with pytest.raises(ValueError, match="hard negatives|Hard negatives"):
        ModelRegistry(tmp_path / "registry").promote(candidate)


@pytest.mark.parametrize("query", ["q=1+UNION+SELECT+password+FROM+users",
    "q=1%20UNION/**/SELECT%20password%20FROM%20users",
    "q=x%250d%250aSet-Cookie%253A%2520x=1"])
def test_encoded_attacks_block(query):
    from app.detection.rules.engine import run_rules
    _, _, hard = run_rules(parse_http_request("GET", "https://example.com/?" + query))
    assert hard
