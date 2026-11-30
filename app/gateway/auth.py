from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

from app.config import get_settings

ALG = "HS256"
bearer = HTTPBearer(auto_error=False)


def create_token(username: str) -> str:
    cfg = get_settings()
    payload = {
        "sub": username,
        "exp": datetime.now(timezone.utc) + timedelta(hours=12),
    }
    return jwt.encode(payload, cfg.secret_key, algorithm=ALG)


def require_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    cfg = get_settings()
    if creds is None:
        raise HTTPException(401, "missing token")
    try:
        data = jwt.decode(creds.credentials, cfg.secret_key, algorithms=[ALG])
        return str(data.get("sub") or "")
    except JWTError as e:
        raise HTTPException(401, "invalid token") from e
