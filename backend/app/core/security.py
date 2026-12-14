"""认证、RBAC 与职责分离（SoD）。

原型用固定演示账号，密码仅用于演示，不进入任何持久化。
正式实现：Argon2 口令哈希 + 短期 Access Token + 可撤销 Refresh Token + MFA。
"""

from __future__ import annotations

import secrets
from typing import Any

from .router import ApiError, E_AUTH, E_FORBIDDEN

USERS: dict[str, dict[str, Any]] = {
    "zhangwei": {
        "username": "zhangwei",
        "display": "张伟（一线运维）",
        "role": "ops",
        "password": "demo123",
    },
    "liyun": {
        "username": "liyun",
        "display": "李云（安全审批）",
        "role": "approver",
        "password": "demo123",
    },
    "admin": {
        "username": "admin",
        "display": "admin（平台管理员）",
        "role": "admin",
        "password": "demo123",
    },
}

ROLE_PERMS: dict[str, set[str]] = {
    "ops": {"asset.read", "order.write", "task.run", "task.stop", "report.read", "audit.read"},
    "approver": {"asset.read", "approval.decide", "report.read", "audit.read"},
    "admin": {
        "asset.read", "asset.write", "order.write", "task.run", "task.stop",
        "approval.decide", "report.read", "audit.read", "system.admin",
    },
}

ROLE_LABEL = {"ops": "一线运维", "approver": "审批人", "admin": "系统管理员"}

_SESSIONS: dict[str, str] = {}


def login(username: str, password: str) -> dict:
    user = USERS.get((username or "").strip())
    if not user or user["password"] != password:
        raise ApiError(E_AUTH, "账号或密码不正确", 401)
    token = secrets.token_hex(20)
    _SESSIONS[token] = user["username"]
    return {"token": token, "user": public_user(user)}


def logout(token: str) -> None:
    _SESSIONS.pop(token, None)


def public_user(user: dict) -> dict:
    return {
        "username": user["username"],
        "display": user["display"],
        "role": user["role"],
        "role_label": ROLE_LABEL.get(user["role"], user["role"]),
        "permissions": sorted(ROLE_PERMS.get(user["role"], set())),
    }


def user_by_token(token: str | None) -> dict:
    if not token:
        raise ApiError(E_AUTH, "未登录或登录已过期，请重新登录", 401)
    username = _SESSIONS.get(token)
    if not username:
        raise ApiError(E_AUTH, "登录已失效，请重新登录", 401)
    return USERS[username]


def can(user: dict, perm: str) -> bool:
    return perm in ROLE_PERMS.get(user["role"], set())


def require(user: dict, perm: str) -> None:
    if not can(user, perm):
        raise ApiError(E_FORBIDDEN, f"当前身份（{ROLE_LABEL.get(user['role'])}）无权执行该操作", 403)
