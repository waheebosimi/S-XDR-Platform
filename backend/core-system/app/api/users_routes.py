from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.auth_deps import require_permission
from app.services import ServiceContext
from app.users import UsersStore

router = APIRouter(prefix="/users", tags=["users"])


def get_ctx() -> ServiceContext:
    from app.main import get_context
    return get_context()


class UserCreateBody(BaseModel):
    username: str
    password: str = "ChangeMe123!"
    display_name: str = ""
    role: str = "analyst"
    enabled: bool = True
    must_change_password: bool = False


class UserPatchBody(BaseModel):
    display_name: str | None = None
    role: str | None = None
    enabled: bool | None = None
    password: str | None = None
    must_change_password: bool | None = None


@router.get("")
def list_users(_user=Depends(require_permission("manage_users")), ctx: ServiceContext = Depends(get_ctx)):
    store = UsersStore(ctx.store)
    return {"users": store.list_users(), "roles": store.roles(), "total": len(store.list_users())}


@router.post("")
def create_user(body: UserCreateBody, _user=Depends(require_permission("manage_users")), ctx: ServiceContext = Depends(get_ctx)):
    try:
        user = UsersStore(ctx.store).create_user(
            username=body.username,
            password=body.password,
            display_name=body.display_name,
            role=body.role,
            enabled=body.enabled,
            must_change_password=body.must_change_password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "user": user}


@router.patch("/{user_id}")
def update_user(user_id: str, body: UserPatchBody, _user=Depends(require_permission("manage_users")), ctx: ServiceContext = Depends(get_ctx)):
    patch = body.model_dump(exclude_unset=True)
    try:
        user = UsersStore(ctx.store).update_user(user_id, patch)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    return {"ok": True, "user": user}


@router.delete("/{user_id}")
def delete_user(user_id: str, _user=Depends(require_permission("manage_users")), ctx: ServiceContext = Depends(get_ctx)):
    ok = UsersStore(ctx.store).delete_user(user_id)
    if not ok:
        raise HTTPException(status_code=404, detail="user not found")
    return {"ok": True, "id": user_id}
