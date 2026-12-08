import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.enforcement.decision_engine import Decision
from app.gateway import proxy
from app.storage.hot import HotStore


@pytest.fixture
def harness(tmp_path, monkeypatch):
    state = {"action": "allow", "calls": []}
    class Engine:
        def inspect(self, *args):
            if state["action"] == "error":
                raise RuntimeError("model failure")
            return Decision(state["action"], 0, 0, 0, 0, 0, False, {"request_id": "test"})
    monkeypatch.setattr(proxy, "get_engine", lambda: Engine())
    monkeypatch.setattr(proxy, "resolve_origin", lambda *a: ("93.184.216.34", 443))
    class Body(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"upstream"
    async def respond(request):
        state["calls"].append(request)
        return httpx.Response(302, headers=[("location", "/next"),
            ("set-cookie", "a=1; Domain=example.com; Path=/"),
            ("set-cookie", "b=2; Domain=example.com; Path=/api")], stream=Body())
    original = httpx.AsyncClient
    monkeypatch.setattr(proxy.httpx, "AsyncClient", lambda **kw: original(transport=httpx.MockTransport(respond), **kw))
    store = HotStore(tmp_path / "hot.sqlite")
    app = FastAPI()
    @app.get("/p/site/{rest:path}")
    async def forward(rest: str, request: Request):
        return await proxy.proxy_request(request, {"id": "site", "origin": "https://example.com",
            "fail_closed": True}, store, rest)
    with TestClient(app) as client:
        yield client, state
    store.conn.close()


def test_proxy_pins_ip_and_rewrites_redirect_cookies(harness):
    client, state = harness
    result = client.get("/p/site/get", follow_redirects=False)
    assert result.status_code == 302
    assert result.content == b"upstream"
    assert result.headers["location"] == "http://testserver/p/site/next"
    assert len(result.headers.get_list("set-cookie")) == 2
    assert "Domain=" not in result.headers["set-cookie"]
    assert "Path=/p/site/api" in result.headers["set-cookie"]
    outbound = state["calls"][0]
    assert outbound.url.host == "93.184.216.34"
    assert outbound.headers["host"] == "example.com"
    assert outbound.extensions["sni_hostname"] == "example.com"


@pytest.mark.parametrize("action,status", [("block", 403), ("challenge", 401), ("error", 503)])
def test_denied_requests_never_reach_upstream(harness, action, status):
    client, state = harness
    state["action"] = action
    result = client.get("/p/site/get")
    assert result.status_code == status
    assert state["calls"] == []


def test_absolute_path_cannot_replace_origin(harness):
    client, state = harness
    client.get("/p/site/http://127.0.0.1/private", follow_redirects=False)
    assert state["calls"][0].url.host == "93.184.216.34"
