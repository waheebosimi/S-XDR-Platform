from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _data_dir() -> Path:
    path = Path(os.getenv("SXDR_USERS_DIR", "/app/data/security"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def _users_path() -> Path:
    return _data_dir() / "users.json"


def _roles_path() -> Path:
    return _data_dir() / "roles.json"


def _slug(value: str) -> str:
    clean = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in value.strip().lower())
    return "-".join(part for part in clean.split("-") if part)[:80] or "user"


DEFAULT_PERMISSIONS: Dict[str, List[str]] = {
    "admin": [
        "view_alerts", "view_cases", "manage_cases", "view_assets", "view_response",
        "approve_response", "execute_response", "manage_watchlist", "manage_rules",
        "manage_playbooks", "view_reports", "manage_users", "manage_settings", "view_system",
    ],
    "analyst": ["view_alerts", "view_cases", "manage_cases", "view_assets", "view_response", "view_reports", "view_system"],
    "responder": ["view_alerts", "view_cases", "view_assets", "view_response", "approve_response", "execute_response", "manage_watchlist", "view_reports"],
    "auditor": ["view_alerts", "view_cases", "view_assets", "view_response", "view_reports", "view_system"],
    "viewer": ["view_alerts", "view_cases", "view_assets", "view_reports"],
}


class UsersStore:
    """Small local user/role/session store for the current on-prem prototype.

    It intentionally uses JSON + Redis sessions so the project remains easy to run
    without adding a database now. It can later be swapped for PostgreSQL.
    """

    def __init__(self, redis_store: Any | None = None) -> None:
        self.redis_store = redis_store
        self.r = getattr(redis_store, "r", None)
        self.prefix = getattr(redis_store, "prefix", "sxdr") if redis_store else "sxdr"
        self.seed()

    def _session_key(self, token: str) -> str:
        return f"{self.prefix}:auth:session:{token}"

    def _read_json(self, path: Path, fallback: Any) -> Any:
        if not path.exists():
            return fallback
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return fallback

    def _write_json(self, path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def _hash_password(self, password: str, salt: str) -> str:
        return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()

    def seed(self) -> None:
        if not _roles_path().exists():
            self._write_json(_roles_path(), {"roles": DEFAULT_PERMISSIONS, "updated_at": _now_iso()})

        if not _users_path().exists():
            salt = secrets.token_hex(12)
            default_password = os.getenv("SXDR_DEFAULT_ADMIN_PASSWORD")
            if not default_password:
                raise RuntimeError("SXDR_DEFAULT_ADMIN_PASSWORD is required when seeding the initial admin user")
            user = {
                "id": "admin",
                "username": "admin",
                "display_name": "مدير النظام",
                "role": "admin",
                "enabled": True,
                "password_salt": salt,
                "password_hash": self._hash_password(default_password, salt),
                "created_at": _now_iso(),
                "updated_at": _now_iso(),
                "must_change_password": True,
            }
            self._write_json(_users_path(), {"users": [user], "updated_at": _now_iso()})

    def roles(self) -> Dict[str, List[str]]:
        data = self._read_json(_roles_path(), {"roles": DEFAULT_PERMISSIONS})
        roles = data.get("roles") if isinstance(data, dict) else None
        return roles if isinstance(roles, dict) else DEFAULT_PERMISSIONS

    def permissions_for_role(self, role: str) -> List[str]:
        vals = self.roles().get(role, [])
        return list(vals) if isinstance(vals, list) else []

    def _all_users_raw(self) -> List[Dict[str, Any]]:
        data = self._read_json(_users_path(), {"users": []})
        users = data.get("users") if isinstance(data, dict) else []
        return users if isinstance(users, list) else []

    def _save_users_raw(self, users: List[Dict[str, Any]]) -> None:
        self._write_json(_users_path(), {"users": users, "updated_at": _now_iso()})

    def _public_user(self, user: Dict[str, Any]) -> Dict[str, Any]:
        role = str(user.get("role") or "viewer")
        return {
            "id": user.get("id"),
            "username": user.get("username"),
            "display_name": user.get("display_name") or user.get("username"),
            "role": role,
            "enabled": bool(user.get("enabled", True)),
            "permissions": self.permissions_for_role(role),
            "created_at": user.get("created_at"),
            "updated_at": user.get("updated_at"),
            "last_login_at": user.get("last_login_at"),
            "must_change_password": bool(user.get("must_change_password", False)),
        }

    def list_users(self) -> List[Dict[str, Any]]:
        return [self._public_user(u) for u in self._all_users_raw()]

    def get_user(self, username_or_id: str) -> Optional[Dict[str, Any]]:
        key = username_or_id.strip().lower()
        for user in self._all_users_raw():
            if str(user.get("username") or "").lower() == key or str(user.get("id") or "").lower() == key:
                return user
        return None

    def public_user(self, username_or_id: str) -> Optional[Dict[str, Any]]:
        user = self.get_user(username_or_id)
        return self._public_user(user) if user else None

    def create_user(
        self,
        *,
        username: str,
        password: str,
        display_name: str = "",
        role: str = "analyst",
        enabled: bool = True,
        must_change_password: bool = False,
    ) -> Dict[str, Any]:
        username = username.strip()
        if not username:
            raise ValueError("username is required")
        if self.get_user(username):
            raise ValueError("user already exists")
        if role not in self.roles():
            raise ValueError("unknown role")
        salt = secrets.token_hex(12)
        user = {
            "id": _slug(username),
            "username": username,
            "display_name": display_name or username,
            "role": role,
            "enabled": enabled,
            "password_salt": salt,
            "password_hash": self._hash_password(password, salt),
            "created_at": _now_iso(),
            "updated_at": _now_iso(),
            "must_change_password": bool(must_change_password),
        }
        users = self._all_users_raw()
        users.append(user)
        self._save_users_raw(users)
        return self._public_user(user)

    def update_user(self, user_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        users = self._all_users_raw()
        for idx, user in enumerate(users):
            if str(user.get("id")) == user_id or str(user.get("username")) == user_id:
                if "display_name" in patch:
                    user["display_name"] = str(patch.get("display_name") or user.get("display_name") or user.get("username"))
                if "role" in patch:
                    role = str(patch.get("role") or user.get("role") or "viewer")
                    if role not in self.roles():
                        raise ValueError("unknown role")
                    user["role"] = role
                if "enabled" in patch:
                    user["enabled"] = bool(patch.get("enabled"))
                if patch.get("password"):
                    salt = secrets.token_hex(12)
                    user["password_salt"] = salt
                    user["password_hash"] = self._hash_password(str(patch["password"]), salt)
                    user["must_change_password"] = bool(patch.get("must_change_password", False))
                elif "must_change_password" in patch:
                    user["must_change_password"] = bool(patch.get("must_change_password"))
                user["updated_at"] = _now_iso()
                users[idx] = user
                self._save_users_raw(users)
                return self._public_user(user)
        return None

    def change_password(self, username_or_id: str, old_password: str, new_password: str) -> Optional[Dict[str, Any]]:
        if not new_password or len(new_password) < 6:
            raise ValueError("new password is too short")
        users = self._all_users_raw()
        key = username_or_id.strip().lower()
        for idx, user in enumerate(users):
            if str(user.get("username") or "").lower() == key or str(user.get("id") or "").lower() == key:
                expected = str(user.get("password_hash") or "")
                salt = str(user.get("password_salt") or "")
                if not secrets.compare_digest(expected, self._hash_password(old_password, salt)):
                    return None
                new_salt = secrets.token_hex(12)
                user["password_salt"] = new_salt
                user["password_hash"] = self._hash_password(new_password, new_salt)
                user["must_change_password"] = False
                user["updated_at"] = _now_iso()
                users[idx] = user
                self._save_users_raw(users)
                return self._public_user(user)
        return None

    def delete_user(self, user_id: str) -> bool:
        users = self._all_users_raw()
        next_users = [u for u in users if str(u.get("id")) != user_id and str(u.get("username")) != user_id]
        if len(next_users) == len(users):
            return False
        self._save_users_raw(next_users)
        return True

    def login(self, username: str, password: str, ttl_seconds: int = 12 * 60 * 60) -> Optional[Dict[str, Any]]:
        user = self.get_user(username)
        if not user or not bool(user.get("enabled", True)):
            return None
        expected = str(user.get("password_hash") or "")
        salt = str(user.get("password_salt") or "")
        if not secrets.compare_digest(expected, self._hash_password(password, salt)):
            return None

        token = secrets.token_urlsafe(32)
        public = self._public_user(user)
        session = {"token": token, "user": public, "created_at": _now_iso(), "expires_in": ttl_seconds}
        if self.r is not None:
            self.r.set(self._session_key(token), json.dumps(session, ensure_ascii=False), ex=ttl_seconds)
        users = self._all_users_raw()
        for idx, row in enumerate(users):
            if row.get("id") == user.get("id"):
                row["last_login_at"] = _now_iso()
                users[idx] = row
                break
        self._save_users_raw(users)
        return session

    def session(self, token: str) -> Optional[Dict[str, Any]]:
        if not token or self.r is None:
            return None
        raw = self.r.get(self._session_key(token))
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def logout(self, token: str) -> bool:
        if not token or self.r is None:
            return False
        return bool(self.r.delete(self._session_key(token)))
