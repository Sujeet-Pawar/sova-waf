from app.request_processing.sanitizer import payload_for_model
from app.request_processing.tokenizer import request_token_ids


def test_jwt_redacted_from_model_payload():
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJ1c2VyIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    blob = payload_for_model("GET", "/api/me", "", jwt)
    assert "eyJ" not in blob
    assert "<JWT>" in blob


def test_token_ids_length():
    ids = request_token_ids("GET", "/watch", "v=6C-xmYnZ_Rc", "", 512)
    assert len(ids) == 512
