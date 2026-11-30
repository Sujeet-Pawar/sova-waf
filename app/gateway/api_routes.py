from __future__ import annotations

import ipaddress
import threading
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from jose import JWTError, jwt
from pydantic import BaseModel, Field

from app.config import get_settings
from app.enforcement.block import block_html, block_json
from app.feedback.registry import ModelRegistry
from app.gateway.auth import ALG, create_token, require_user
from app.gateway.inspect_engine import get_engine
from app.gateway.websocket_manager import hub
from app.logging_service.masking import mask_event
from app.storage.hot import HotStore
from app.gateway.origins import resolve_origin

router = APIRouter()


def store(request: Request) -> HotStore:
    return request.app.state.store


class LoginIn(BaseModel):
    username: str
    password: str


class InspectIn(BaseModel):
    method: str = "GET"
    url: str = Field(max_length=65536)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", max_length=1_000_000)
    client_ip: str = "127.0.0.1"


class SiteIn(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    name: str = ""
    origin: str
    fail_closed: bool = True


class FeedbackIn(BaseModel):
    request_id: str
    label: str


def _origin_ok(origin: str) -> bool:
    try:
        resolve_origin(origin, get_settings().allow_private_origins)
        return True
    except (ValueError, OSError):
        return False


@router.post("/auth/login")
def login(body: LoginIn):
    cfg = get_settings()
    if body.username != cfg.admin_user or body.password != cfg.admin_password:
        raise HTTPException(401, "invalid credentials")
    return {"token": create_token(body.username), "user": body.username}


def _allow_inspect(x_api_key: str | None, authorization: str | None) -> bool:
    cfg = get_settings()
    if x_api_key and x_api_key == cfg.api_key:
        return True
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1]
        try:
            jwt.decode(token, cfg.secret_key, algorithms=[ALG])
            return True
        except JWTError:
            return False
    return False


@router.post("/inspect")
@router.post("/tester")
def inspect_api(
    body: InspectIn,
    request: Request,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    if not _allow_inspect(x_api_key, authorization):
        raise HTTPException(401, "api key required")
    engine = get_engine()
    try:
        d = engine.inspect(body.method, body.url, body.headers, body.body, body.client_ip)
    except Exception:
        import uuid
        from app.enforcement.decision_engine import Decision
        d = Decision("block", 1, 0, 0, 0, 0, False,
                     {"request_id": str(uuid.uuid4()), "reason": "inspection_unavailable", "hits": []})
    rid = d.explanation.get("request_id", "")
    event = mask_event(
        {
            "id": rid,
            "method": body.method,
            "url": body.url,
            "path": urlparse(body.url).path,
            "action": d.action,
            "fused": d.fused,
            "rule": d.rule,
            "iforest": d.iforest,
            "transformer": d.transformer,
            "behavioral": d.behavioral,
            "explanation": d.explanation,
            "latency_ms": d.latency_ms,
            "client_ip": body.client_ip,
            "headers": body.headers,
            "body": body.body,
        }
    )
    st: HotStore = request.app.state.store
    st.add_request(event)
    if d.action == "block":
        st.add_alert(f"Blocked {body.method} {event['url']}", "high")
    hub.emit_sync({"type": "event", "data": {k: event[k] for k in event if k not in {"headers", "body"}}})
    return {
        "request_id": rid,
        "action": d.action,
        "fused": d.fused,
        "scores": {
            "rule": d.rule,
            "iforest": d.iforest,
            "transformer": d.transformer,
            "behavioral": d.behavioral,
        },
        "hard_rule": d.hard_rule,
        "explanation": d.explanation,
        "latency_ms": d.latency_ms,
        "block_page": block_json(rid) if d.action == "block" else None,
        "block_html": block_html(rid) if d.action == "block" else None,
    }


@router.get("/events")
def events(request: Request, limit: int = 100, action: str | None = None, _: str = Depends(require_user)):
    return store(request).recent(limit, action)


@router.get("/stats")
def stats(request: Request, _: str = Depends(require_user)):
    return store(request).stats()


@router.get("/alerts")
def alerts(request: Request, _: str = Depends(require_user)):
    return store(request).list_alerts()


@router.get("/sites")
def sites(request: Request, _: str = Depends(require_user)):
    return store(request).list_sites()


@router.post("/sites")
def add_site(body: SiteIn, request: Request, _: str = Depends(require_user)):
    if not _origin_ok(body.origin):
        raise HTTPException(400, "origin refused (private/loopback unless SOVA_ALLOW_PRIVATE_ORIGINS)")
    store(request).add_site(body.id, body.name or body.id, body.origin, body.fail_closed)
    return {"ok": True}


@router.delete("/sites/{site_id}")
def del_site(site_id: str, request: Request, _: str = Depends(require_user)):
    store(request).delete_site(site_id)
    return {"ok": True}


@router.post("/feedback")
def feedback(body: FeedbackIn, request: Request, _: str = Depends(require_user)):
    if body.label not in {"true_positive", "false_positive", "benign"}:
        raise HTTPException(400, "bad label")
    store(request).add_feedback(body.request_id, body.label)
    return {"ok": True}


@router.post("/models/reload")
def reload(_: str = Depends(require_user)):
    get_engine().reload_models()
    return {"ok": True}


@router.get("/models/status")
def model_status(_: str = Depends(require_user)):
    eng = get_engine()
    return {
        "iforest": eng.bundle.iforest is not None,
        "transformer": eng.bundle.transformer is not None,
        "fusion": eng.fusion,
        "training": dict(_train_state),
        "current": str(ModelRegistry().current() or "rules/bootstrap"),
    }


_train_lock = threading.Lock()
_train_state = {"running": False, "last": None}


@router.post("/models/train")
@router.post("/models/retrain")
def train_models(_: str = Depends(require_user)):
    if not _train_lock.acquire(blocking=False):
        raise HTTPException(409, "training already running")
    _train_state["running"] = True
    try:
        from app.training.pipeline import run_all

        candidate = get_settings().paths.resolve("registry_dir") / "candidate"
        result = run_all(candidate)
        _train_state["last"] = result
        return result
    finally:
        _train_state["running"] = False
        _train_lock.release()


@router.post("/models/promote")
def promote_models(_: str = Depends(require_user)):
    cfg = get_settings()
    if not _train_lock.acquire(blocking=False):
        raise HTTPException(409, "training already running")
    try:
        candidate = cfg.paths.resolve("registry_dir") / "candidate"
        dest = ModelRegistry().promote(candidate if candidate.exists() else cfg.paths.resolve("models_dir"))
        get_engine().reload_models()
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    finally:
        _train_lock.release()
    return {"ok": True, "path": str(dest)}


@router.post("/models/rollback")
def rollback_models(_: str = Depends(require_user)):
    if not _train_lock.acquire(blocking=False):
        raise HTTPException(409, "training already running")
    try:
        dest = ModelRegistry().rollback()
        get_engine().reload_models()
        return {"ok": True, "path": str(dest)}
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    finally:
        _train_lock.release()


@router.get("/presets")
def presets():
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJ1c2VyIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    return [
        {
            "name": "YouTube watch (must Allow)",
            "method": "GET",
            "url": "https://www.youtube.com/watch?v=6C-xmYnZ_Rc",
            "headers": {"user-agent": "Mozilla/5.0", "referer": "https://www.youtube.com/"},
            "body": "",
        },
        {
            "name": "JWT API GET (must Allow)",
            "method": "GET",
            "url": "https://api.example.com/api/users/me",
            "headers": {"authorization": f"Bearer {jwt}", "accept": "application/json"},
            "body": "",
        },
        {
            "name": "SQL injection (must Block)",
            "method": "GET",
            "url": "https://victim.example/login?username=admin'%20OR%20'1'='1",
            "headers": {},
            "body": "",
        },
        {
            "name": "XSS (must Block)",
            "method": "GET",
            "url": "https://victim.example/search?q=<script>alert(1)</script>",
            "headers": {},
            "body": "",
        },
    ]
