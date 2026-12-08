from app.gateway.inspect_engine import InspectEngine
from app.request_processing.parser import parse_http_request
from app.detection.rules.engine import run_rules

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJ1c2VyIiwiaWF0IjoxNTE2MjM5MDIyfQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)

engine = InspectEngine()


def test_youtube_watch_allowed():
    d = engine.inspect("GET", "https://www.youtube.com/watch?v=6C-xmYnZ_Rc", {"referer": "https://www.youtube.com/"})
    assert d.action == "allow"
    assert not d.hard_rule


def test_jwt_api_allowed():
    d = engine.inspect(
        "GET",
        "https://api.example.com/api/users/me",
        {"authorization": f"Bearer {JWT}", "accept": "application/json"},
    )
    assert d.action == "allow"
    assert not d.hard_rule


def test_oauth_callback_allowed():
    d = engine.inspect(
        "GET",
        "https://app.example.com/oauth/callback?code=abc&state=xyz",
        {"referer": "https://accounts.google.com/"},
    )
    assert d.action == "allow"


def test_double_encoded_search_not_hard_blocked():
    d = engine.inspect("GET", "https://www.example.com/search?q=AT%2526T")
    assert d.action == "allow"


def test_sqli_blocked():
    d = engine.inspect("GET", "https://victim.example/login?username=admin' OR '1'='1")
    assert d.action == "block"
    assert d.hard_rule


def test_xss_blocked():
    d = engine.inspect("GET", "https://victim.example/search?q=<script>alert(1)</script>")
    assert d.action == "block"


def test_cmdi_blocked():
    d = engine.inspect("GET", "https://victim.example/ping?ip=8.8.8.8; cat /etc/passwd")
    assert d.action == "block"


def test_traversal_blocked():
    d = engine.inspect("GET", "https://victim.example/download?file=../../etc/passwd")
    assert d.action == "block"


def test_encoded_sqli_still_blocked():
    d = engine.inspect("GET", "https://victim.example/p?id=1%20UNION%20SELECT%20password%20FROM%20users")
    assert d.action == "block"


def test_ssrf_blocked():
    d = engine.inspect("GET", "https://victim.example/fetch?url=http://169.254.169.254/latest/meta-data/")
    assert d.action == "block"


def test_ssti_blocked():
    d = engine.inspect("GET", "https://victim.example/render?name={{7*7}}")
    assert d.action == "block"


def test_origin_header_not_ssrf():
    req = parse_http_request(
        "GET",
        "https://api.example.com/api/users/me",
        {"origin": "http://127.0.0.1:8443", "referer": "http://127.0.0.1:8443/"},
    )
    hits, score, hard = run_rules(req)
    assert not any("ssrf" in h.rule_id for h in hits)


def test_media_fast_path():
    d = engine.inspect(
        "GET",
        "https://rr1---sn-abc.googlevideo.com/videoplayback?id=abc&mime=video/mp4",
        {"range": "bytes=0-999"},
        fast_media=True,
    )
    assert d.action == "allow"
    assert d.explanation.get("reason") == "media_fast_path"


def test_authorization_not_scanned_as_sqli():
    req = parse_http_request(
        "GET",
        "https://api.example.com/x",
        {"authorization": f"Bearer {JWT}"},
    )
    hits, _, hard = run_rules(req)
    assert not hard
    assert not any(h.rule_id.startswith("sqli") for h in hits)


def test_shadow_file_and_similarly_named_asset():
    assert engine.inspect("GET", "/files?path=/etc/shadow").action == "block"
    assert not engine.inspect("GET", "/assets/etc/shadow.css").hard_rule
