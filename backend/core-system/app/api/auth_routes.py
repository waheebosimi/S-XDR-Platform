from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from app.services import ServiceContext
from app.users import UsersStore
from app.api.auth_deps import actor_from_user, require_user
try:
    from app.api.settings_routes import append_audit
except Exception:
    def append_audit(*args, **kwargs):  # type: ignore
        return None

router = APIRouter(prefix="/auth", tags=["auth"])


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


class LoginBody(BaseModel):
    username: str
    password: str


class ChangePasswordBody(BaseModel):
    old_password: str
    new_password: str


@router.post("/login")
def login(body: LoginBody, ctx: ServiceContext = Depends(get_ctx)):
    session = UsersStore(ctx.store).login(body.username, body.password)
    if not session:
        raise HTTPException(status_code=401, detail="invalid username or password")
    return {"ok": True, "token": session["token"], "user": session["user"], "expires_in": session["expires_in"]}


@router.get("/me")
def me(authorization: Optional[str] = Header(default=None), ctx: ServiceContext = Depends(get_ctx)):
    token = _token_from_header(authorization)
    session = UsersStore(ctx.store).session(token)
    if not session:
        raise HTTPException(status_code=401, detail="not authenticated")
    return {"ok": True, "user": session.get("user")}


@router.post("/logout")
def logout(authorization: Optional[str] = Header(default=None), ctx: ServiceContext = Depends(get_ctx)):
    token = _token_from_header(authorization)
    ok = UsersStore(ctx.store).logout(token)
    return {"ok": ok}


@router.post("/change-password")
def change_password(
    body: ChangePasswordBody,
    user=Depends(require_user),
    ctx: ServiceContext = Depends(get_ctx),
):
    actor = actor_from_user(user)
    try:
        changed = UsersStore(ctx.store).change_password(actor, body.old_password, body.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not changed:
        append_audit("auth.change_password", actor=actor, target=actor, target_type="user", result="failed", severity="medium")
        raise HTTPException(status_code=400, detail="old password is invalid")
    append_audit("auth.change_password", actor=actor, target=actor, target_type="user", result="success", severity="medium")
    return {"ok": True, "user": changed}
