from __future__ import annotations

from urllib.parse import urljoin, urlparse

import httpx
from fastapi import Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from app.config import get_settings
from app.enforcement.block import block_html, block_json
from app.enforcement.challenge import CHALLENGE_HTML, verify_proof
from app.enforcement.decision_engine import challenge_token
from app.gateway.inspect_engine import get_engine
from app.gateway.websocket_manager import hub
from app.logging_service.masking import mask_event
from app.storage.hot import HotStore
from app.gateway.origins import resolve_origin

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade"}


async def proxy_request(request: Request, site: dict, store: HotStore, rest: str) -> Response:
    cfg = get_settings()
    origin = site["origin"].rstrip("/")
    try:
        ip, port = await run_in_threadpool(resolve_origin, origin, cfg.allow_private_origins)
    except (ValueError, OSError):
        return JSONResponse({"error": "origin refused or DNS unavailable"}, status_code=400)

    # Concatenation prevents an attacker-controlled absolute URL replacing the origin.
    upstream = origin + "/" + rest.lstrip("/")
    if request.url.query:
        upstream += "?" + request.url.query

    hop = HOP | {v.strip().lower() for v in request.headers.get("connection", "").split(",")}
    headers = {k: v for k, v in request.headers.items() if k.lower() not in hop | {"host", "content-length"}}
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 1_000_000:
            return JSONResponse({"error": "body exceeds inspection limit", "action": "block"}, status_code=413)
    body = bytes(body)
    body_s = body.decode("utf-8", errors="replace") if body else ""

    engine = get_engine()
    client_ip = request.client.host if request.client else "0.0.0.0"
    try:
        decision = await run_in_threadpool(engine.inspect, request.method, upstream, headers, body_s, client_ip)
    except Exception:
        if site.get("fail_closed", True):
            return JSONResponse({"error": "inspection unavailable", "action": "block"}, status_code=503)
        from app.enforcement.decision_engine import Decision
        import uuid
        decision = Decision("flag", 0, 0, 0, 0, 0, False,
                            {"request_id": str(uuid.uuid4()), "reason": "inspection_unavailable"})
    rid = decision.explanation.get("request_id", "")
    event = mask_event(
        {
            "id": rid,
            "ts": __import__("time").time(),
            "method": request.method,
            "url": upstream,
            "path": urlparse(upstream).path,
            "action": decision.action,
            "fused": decision.fused,
            "rule": decision.rule,
            "iforest": decision.iforest,
            "transformer": decision.transformer,
            "behavioral": decision.behavioral,
            "explanation": decision.explanation,
            "latency_ms": decision.latency_ms,
            "client_ip": request.client.host if request.client else "",
            "headers": dict(headers),
            "body": body_s[:500],
        }
    )
    store.add_request(event)
    hub.emit_sync({"type": "event", "data": {k: event[k] for k in event if k not in {"headers", "body"}}})
    if decision.action == "block":
        store.add_alert(f"Blocked {request.method} {event['url']}", "high")
        accept = request.headers.get("accept", "")
        if "application/json" in accept or request.headers.get("content-type", "").startswith("application/json"):
            return JSONResponse(block_json(rid), status_code=403)
        return HTMLResponse(block_html(rid), status_code=403)
    if decision.action == "challenge" and not verify_proof(cfg.secret_key, client_ip, request.cookies.get("sova_challenge", "")):
        tok = challenge_token(cfg.secret_key, request.client.host if request.client else "x")
        return HTMLResponse(CHALLENGE_HTML.replace("{token}", tok), status_code=401)

    target = httpx.URL(upstream)
    headers["host"] = target.netloc.decode("ascii")
    client = httpx.AsyncClient(follow_redirects=False, timeout=30.0, trust_env=False)
    try:
        outgoing = client.build_request(request.method, target.copy_with(host=ip, port=port),
            headers=headers, content=body, extensions={"sni_hostname": target.host})
        r = await client.send(outgoing, stream=True)
    except httpx.HTTPError:
        await client.aclose()
        return JSONResponse({"error": "upstream unavailable"}, status_code=502)

    async def close():
        await r.aclose()
        await client.aclose()

    prefix = str(request.base_url).rstrip("/") + "/p/" + site["id"]
    out = []
    response_hop = HOP | {v.strip().lower() for v in r.headers.get("connection", "").split(",")}
    for key, value in r.headers.multi_items():
        if key.lower() in response_hop:
            continue
        if key.lower() == "location":
            absolute = urljoin(upstream, value)
            if absolute == origin or absolute.startswith(origin + "/"):
                value = prefix + absolute[len(origin):]
        if key.lower() == "set-cookie":
            import re
            value = re.sub(r";\s*Domain=[^;]*", "", value, flags=re.I)
            value = re.sub(r";\s*Path=([^;]*)", lambda m: "; Path=/p/" + site["id"] + "/" + m[1].lstrip("/"), value, flags=re.I)
        out.append((key.encode("latin-1"), value.encode("latin-1")))
    response = StreamingResponse(r.aiter_raw(), status_code=r.status_code, background=BackgroundTask(close))
    # Keep upstream documents isolated from dashboard credentials on this origin.
    out.append((b"content-security-policy", b"sandbox allow-forms allow-scripts"))
    response.raw_headers = out
    return response
