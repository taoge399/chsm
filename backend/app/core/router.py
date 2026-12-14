"""极简路由与统一响应封装。

正式实现由 FastAPI 承担路由/校验/OpenAPI；此处只保留同样的响应契约：
{code, message, data, request_id}，使前端与契约测试在迁移后不失效。
"""

from __future__ import annotations

import json
import re
import traceback
import uuid
from typing import Any, Callable

ROUTES: list[tuple[str, re.Pattern, Callable]] = []


class ApiError(Exception):
    def __init__(self, code: int, message: str, status: int = 400, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.data = data


# 错误码分段（docs/03 §9 契约的落地起点）
E_AUTH = 4010
E_FORBIDDEN = 4030
E_NEED_APPROVAL = 4031
E_NOT_FOUND = 4040
E_CONFLICT = 4090
E_PRECHECK = 4220
E_BUSY = 4290
E_INTERNAL = 5000


def route(method: str, pattern: str) -> Callable:
    compiled = re.compile("^" + pattern + "$")

    def deco(fn: Callable) -> Callable:
        ROUTES.append((method.upper(), compiled, fn))
        return fn

    return deco


def match(method: str, path: str):
    for m, pattern, fn in ROUTES:
        if m != method.upper():
            continue
        hit = pattern.match(path)
        if hit:
            return fn, hit.groupdict()
    return None, None


def request_id() -> str:
    return uuid.uuid4().hex


def ok(data: Any = None, message: str = "success", rid: str | None = None) -> dict:
    return {"code": 0, "message": message, "data": data, "request_id": rid or request_id()}


def fail(err: ApiError, rid: str | None = None) -> dict:
    return {
        "code": err.code,
        "message": err.message,
        "data": err.data,
        "request_id": rid or request_id(),
    }


def guarded(fn: Callable) -> Callable:
    """兜底异常：对外只给稳定错误码，绝不回显堆栈（人话原则）。"""

    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ApiError:
            raise
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            raise ApiError(E_INTERNAL, "系统内部错误，请稍后重试并联系管理员", 500)

    return wrapper


def dumps(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")
