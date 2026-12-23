"""认证、会话、RBAC 与职责分离。

v1.0 的口令策略：
- PBKDF2-HMAC-SHA256，210000 轮，每用户独立盐；数据库里只存派生值。
- 会话令牌为 32 字节随机值，数据库只存 sha256，泄库不等于可登录。
- 会话带 CSRF 令牌；Cookie 认证的写请求必须带 X-CSRF-Token（双提交）。
- 连续失败 5 次锁定 15 分钟，锁定信息落库（重启不丢）。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
import datetime as dt

from . import config, db
from .errors import ApiError, E_AUTH, E_FORBIDDEN, E_LOGIN, E_PARAM

# 单管理员模式：平台只保留管理员一种角色，拥有全部功能权限。
ROLE_PERMS: dict[str, set[str]] = {
    "admin": {
        "asset.read",
        "asset.write",
        "order.write",
        "task.run",
        "task.stop",
        "report.read",
        "audit.read",
        "system.admin",
        "user.admin",
        "rule.write",
    },
}

ROLE_LABEL = {"admin": "管理员"}

PBKDF2_ROUNDS = 210_000

# 单 IP 失败限流（进程内）：账号锁定可被恶意用来对 admin 做可用性拒绝，
# 因此再加一道"同一来源 IP 短时间内失败过多直接 429"的闸门，且不影响其它来源。
_IP_FAILS: dict[str, list[float]] = {}
_IP_LOCK = threading.Lock()
IP_MAX_FAILURES = int(getattr(config, "LOGIN_IP_MAX_FAILURES", 30))
IP_FAILURE_WINDOW = int(getattr(config, "LOGIN_IP_WINDOW_SECONDS", 300))


def _ip_blocked(ip: str | None) -> bool:
    if not ip:
        return False
    now = time.monotonic()
    with _IP_LOCK:
        recent = [t for t in _IP_FAILS.get(ip, []) if now - t < IP_FAILURE_WINDOW]
        if recent:
            _IP_FAILS[ip] = recent
        else:
            _IP_FAILS.pop(ip, None)
        return len(recent) >= IP_MAX_FAILURES


def _record_ip_failure(ip: str | None) -> None:
    if not ip:
        return
    now = time.monotonic()
    with _IP_LOCK:
        bucket = [t for t in _IP_FAILS.get(ip, []) if now - t < IP_FAILURE_WINDOW]
        bucket.append(now)
        if len(_IP_FAILS) > 5000:
            _IP_FAILS.clear()
        _IP_FAILS[ip] = bucket


# ------------------------------------------------------------------ 口令

def hash_password(password: str, *, rounds: int = PBKDF2_ROUNDS) -> str:
    if not password or len(password) < 8:
        raise ApiError(E_PARAM, "口令至少 8 位", 422, hint="请设置不少于 8 位的口令，建议包含大小写、数字与符号")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), rounds)
    return f"pbkdf2_sha256${rounds}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    # 类型不对一律按口令错误处理：避免非字符串输入把登录/改密接口打成 500
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    try:
        algo, rounds, salt, digest = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(rounds))
    return hmac.compare_digest(calc.hex(), digest)


# ------------------------------------------------------------------ 用户

def create_user(username: str, display: str, role: str = "admin", password: str = "") -> dict:
    if role not in ROLE_PERMS:
        raise ApiError(E_PARAM, f"未知角色：{role}", 422)
    if db.query_one("SELECT id FROM users WHERE username=?", (username,)):
        raise ApiError(E_PARAM, "用户名已存在", 422)
    uid = "U-" + secrets.token_hex(6)
    db.insert(
        "users",
        {
            "id": uid,
            "username": username,
            "display": display,
            "role": role,
            "password_hash": hash_password(password),
            "created_at": db.utcnow(),
        },
    )
    return {"id": uid, "username": username, "display": display, "role": role}


def public_user(row: dict) -> dict:
    return {
        "username": row["username"],
        "display": row["display"],
        "role": row["role"],
        "role_label": ROLE_LABEL.get(row["role"], row["role"]),
        "permissions": sorted(ROLE_PERMS.get(row["role"], set())),
        "last_login_at": row.get("last_login_at"),
    }


def can(user: dict, perm: str) -> bool:
    return perm in ROLE_PERMS.get(user["role"], set())


def require(user: dict, perm: str, action_label: str | None = None) -> None:
    if not can(user, perm):
        who = ROLE_LABEL.get(user["role"], user["role"])
        raise ApiError(
            E_FORBIDDEN,
            f"当前身份（{who}）无权执行「{action_label or perm}」",
            403,
            hint="请切换到有权限的身份，或联系管理员在「用户与权限」中授权",
        )


# ------------------------------------------------------------------ 会话

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def login(username: str, password: str, ip: str | None = None, ua: str | None = None) -> dict:
    # 非字符串的账号/口令按空值走正常失败流程（返回统一 401），不做隐式 str() 强转
    username = username.strip() if isinstance(username, str) else ""
    if not isinstance(password, str):
        password = ""
    if _ip_blocked(ip):
        raise ApiError(E_LOGIN, "登录失败次数过多，请稍后再试", 429,
                       hint="同一来源地址短时间内失败过多已被临时限制")
    row = db.query_one("SELECT * FROM users WHERE username=?", (username,))
    generic = ApiError(E_LOGIN, "账号或口令不正确", 401, hint="请确认账号，连续失败 5 次会锁定 15 分钟")
    if not row or row["disabled"]:
        _record_ip_failure(ip)
        audit_login_failure(username, ip)
        raise generic

    locked_until = row.get("locked_until")
    if locked_until and locked_until > db.utcnow():
        _record_ip_failure(ip)
        raise ApiError(E_LOGIN, "账号已临时锁定", 423, hint=f"请在 {locked_until} 之后重试，或联系管理员解锁")

    if not verify_password(password, row["password_hash"]):
        failures = int(row["failed_attempts"]) + 1
        patch: dict = {"failed_attempts": failures}
        if failures >= config.LOGIN_MAX_FAILURES:
            until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=config.LOGIN_LOCK_MINUTES)
            patch["locked_until"] = until.replace(microsecond=0).isoformat()
            patch["failed_attempts"] = 0
        db.update("users", "id", row["id"], patch)
        _record_ip_failure(ip)
        audit_login_failure(username, ip)
        raise generic

    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = dt.datetime.now(dt.timezone.utc)
    db.insert(
        "sessions",
        {
            "token_hash": _token_hash(token),
            "user_id": row["id"],
            "csrf": csrf,
            "created_at": now.replace(microsecond=0).isoformat(),
            "expires_at": (now + dt.timedelta(hours=config.SESSION_TTL_HOURS)).replace(microsecond=0).isoformat(),
            "ip": ip,
            "user_agent": (ua or "")[:200],
        },
    )
    db.update("users", "id", row["id"], {"failed_attempts": 0, "locked_until": None, "last_login_at": db.utcnow()})
    return {"token": token, "csrf": csrf, "user": public_user({**row, "last_login_at": db.utcnow()})}


def audit_login_failure(username: str, ip: str | None) -> None:
    from . import audit as audit_mod

    try:
        audit_mod.audit(username or "?", "auth.login_failed", "session", "failure", {"ip": ip})
    except Exception:  # 审计失败不应改变登录响应
        pass


def session_user(token: str | None) -> tuple[dict, dict]:
    """返回 (用户, 会话)。失败抛 401。"""
    if not token:
        raise ApiError(E_AUTH, "未登录或登录已过期", 401, hint="请重新登录")
    row = db.query_one(
        "SELECT s.*, u.username, u.display, u.role, u.disabled, u.last_login_at "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=?",
        (_token_hash(token),),
    )
    if not row or row["revoked_at"] or row["expires_at"] <= db.utcnow():
        raise ApiError(E_AUTH, "登录已失效，请重新登录", 401)
    if row["disabled"]:
        raise ApiError(E_FORBIDDEN, "账号已被停用", 403)
    user = {
        "id": row["user_id"],
        "username": row["username"],
        "display": row["display"],
        "role": row["role"],
        "last_login_at": row["last_login_at"],
    }
    return user, row


def logout(token: str | None) -> None:
    if not token:
        return
    db.execute("UPDATE sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL", (db.utcnow(), _token_hash(token)))


def revoke_user_sessions(user_id: str) -> None:
    db.execute("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (db.utcnow(), user_id))


def purge_expired() -> int:
    with db.tx() as conn:
        cur = conn.execute("DELETE FROM sessions WHERE expires_at < ? OR revoked_at IS NOT NULL", (db.utcnow(),))
        return cur.rowcount


# ------------------------------------------------------------------ 初始化

ADMIN_USERNAME = "admin"
ADMIN_DISPLAY = "平台管理员"


def bootstrap_users() -> dict:
    """首次启动只创建一个管理员账号。

    口令来源：优先 CHSM_ADMIN_PASSWORD，未设置时使用内置默认初始口令
    DEFAULT_ADMIN_PASSWORD（仅首次创建时生效，之后不再重置）。
    """
    created: list[str] = []
    if db.query_one("SELECT COUNT(*) AS n FROM users")["n"] == 0:
        pw = config.ADMIN_PASSWORD if len(config.ADMIN_PASSWORD) >= 8 else config.DEFAULT_ADMIN_PASSWORD
        create_user(ADMIN_USERNAME, ADMIN_DISPLAY, "admin", pw)
        created.append(ADMIN_USERNAME)
    return {"created": created}


def change_password(user: dict, old_password: str, new_password: str) -> None:
    if not isinstance(old_password, str) or not isinstance(new_password, str):
        raise ApiError(E_PARAM, "原口令与新口令必须是字符串", 422)
    row = db.query_one("SELECT * FROM users WHERE id=?", (user["id"],))
    if not row or not verify_password(old_password, row["password_hash"]):
        raise ApiError(E_LOGIN, "原口令不正确", 401)
    if old_password == new_password:
        raise ApiError(E_PARAM, "新口令不能与原口令相同", 422)
    db.update("users", "id", user["id"], {"password_hash": hash_password(new_password)})
    revoke_user_sessions(user["id"])


def list_users() -> list[dict]:
    rows = db.query("SELECT * FROM users ORDER BY created_at")
    out = []
    for r in rows:
        out.append(
            {
                "username": r["username"],
                "display": r["display"],
                "role": r["role"],
                "role_label": ROLE_LABEL.get(r["role"], r["role"]),
                "disabled": bool(r["disabled"]),
                "locked_until": r["locked_until"],
                "last_login_at": r["last_login_at"],
            }
        )
    return out
