from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt

from app.config import ROOT, get_settings
from app.gateway.api_routes import router
from app.gateway.proxy import proxy_request
from app.gateway.websocket_manager import hub
from app.storage.hot import HotStore

cfg = get_settings()
store = HotStore(cfg.paths.resolve("hot_db"))

app = FastAPI(title="SOVA-WAF", version="1.0.0")
app.state.store = store
app.include_router(router, prefix="/api")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

FRONTEND = ROOT / "frontend" / "dist"
if FRONTEND.exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND / "assets"), name="assets")


@app.get("/health")
def health():
    return {"ok": True, "service": "sova-waf"}


@app.websocket("/ws/events")
async def ws_events(ws: WebSocket, token: str = ""):
    settings = get_settings()
    try:
        jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        await ws.close(code=4401)
        return
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(ws)


@app.api_route("/p/{site_id}/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def reverse_proxy(site_id: str, rest: str, request: Request):
    site = store.get_site(site_id)
    if not site:
        return JSONResponse({"error": "unknown site"}, status_code=404)
    return await proxy_request(request, site, store, rest)


@app.get("/{full_path:path}")
def spa(full_path: str):
    if FRONTEND.exists():
        candidate = (FRONTEND / full_path).resolve()
        if candidate.is_relative_to(FRONTEND.resolve()) and candidate.is_file():
            return FileResponse(candidate)
        index = FRONTEND / "index.html"
        if index.exists():
            return FileResponse(index)
    return JSONResponse(
        {
            "service": "SOVA-WAF",
            "hint": "Dashboard not built yet. Run npm run build in frontend/, or use /api and /health.",
        }
    )
