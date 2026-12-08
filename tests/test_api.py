from fastapi.testclient import TestClient

from app.gateway.app import app
from app.config import get_settings

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_login_and_inspect_youtube():
    cfg = get_settings()
    r = client.post("/api/auth/login", json={"username": cfg.admin_user, "password": cfg.admin_password})
    assert r.status_code == 200
    token = r.json()["token"]
    r2 = client.post(
        "/api/inspect",
        headers={"Authorization": f"Bearer {token}"},
        json={"method": "GET", "url": "https://www.youtube.com/watch?v=6C-xmYnZ_Rc"},
    )
    assert r2.status_code == 200
    assert r2.json()["action"] == "allow"


def test_live_websocket_receives_worker_thread_event():
    cfg = get_settings()
    token = client.post("/api/auth/login", json={"username": cfg.admin_user,
        "password": cfg.admin_password}).json()["token"]
    with client.websocket_connect("/ws/events?token=" + token) as ws:
        response = client.post("/api/tester", headers={"X-API-Key": cfg.api_key},
            json={"url": "https://example.com/?q=<script>alert(1)</script>"})
        assert response.json()["action"] == "block"
        event = ws.receive_json()
        assert event["data"]["id"] == response.json()["request_id"]


def test_inspect_sqli_with_api_key():
    cfg = get_settings()
    r = client.post(
        "/api/inspect",
        headers={"X-Api-Key": cfg.api_key},
        json={"method": "GET", "url": "https://x.example/login?username=admin' OR '1'='1"},
    )
    assert r.status_code == 200
    assert r.json()["action"] == "block"
