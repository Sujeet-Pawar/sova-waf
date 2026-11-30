from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.enforcement.block import block_json
from app.gateway.inspect_engine import get_engine


class SovaASGIMiddleware(BaseHTTPMiddleware):
    """Drop-in Mode D: inspect before the app handles the request."""

    async def dispatch(self, request: Request, call_next):
        if request.url.path.startswith("/api") or request.url.path.startswith("/ws"):
            return await call_next(request)
        body = await request.body()
        body_s = body.decode("utf-8", errors="replace") if body else ""
        headers = dict(request.headers)
        d = get_engine().inspect(request.method, str(request.url), headers, body_s)
        if d.action == "block":
            return JSONResponse(block_json(d.explanation.get("request_id", "")), status_code=403)
        return await call_next(request)
