from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import Depends, Header, HTTPException

from app.services import ServiceContext
from app.users import UsersStore


def get_ctx() -> ServiceContext:
    from app.main import get_context

    return get_context()


def _token_from_header(authorization: Optional[str]) -> str:
    if not authorization:
        return ""
    parts = authorization.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return authorization.strip()


def current_user(
    authorization: Optional[str] = Header(default=None),
    ctx: ServiceContext = Depends(get_ctx),
) -> Dict[str, Any]:
    token = _token_from_header(authorization)
    session = UsersStore(ctx.store).session(token)
    user = session.get("user") if isinstance(session, dict) else None
    if not isinstance(user, dict):
        raise HTTPException(status_code=401, detail="not authenticated")
    if not bool(user.get("enabled", True)):
        raise HTTPException(status_code=403, detail="user disabled")
    return user


def require_user(user: Dict[str, Any] = Depends(current_user)) -> Dict[str, Any]:
    return user


def require_permission(*permissions: str):
    required = {p for p in permissions if p}

    def _dependency(user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
        if not required:
            return user
        user_permissions = set(user.get("permissions") or [])
        if user_permissions.intersection(required):
            return user
        raise HTTPException(status_code=403, detail="permission denied")

    return _dependency


def actor_from_user(user: Dict[str, Any]) -> str:
    return str(user.get("username") or user.get("id") or "authenticated-user")
