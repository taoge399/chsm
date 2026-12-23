"""HTTP 层：路由注册、Cookie/Bearer 认证、CSRF、统一响应与静态资源。

刻意保持小而透明：没有框架魔法，出问题能一眼看懂请求是怎么被拒的。
安全相关：
- 写请求必须带请求体 JSON，超出 2MB 直接拒；
- Cookie 认证的写请求必须带 X-CSRF-Token（与数据库内会话记录比对）；
- 响应统一带 request_id，日志与审计可对齐；
- 静态资源只允许 frontend/ 目录内的文件，防目录穿越。
"""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import parse_qs, quote, urlparse

from . import auth, config
from .errors import ApiError, E_AUTH, E_FORBIDDEN, E_INTERNAL, E_NOT_FOUND, E_PARAM, fail, ok

ROUTES: list[tuple[str, re.Pattern, Callable]] = []
MAX_BODY = 2 * 1024 * 1024
PUBLIC = {("POST", "/api/v1/auth/login"), ("GET", "/api/v1/health/version")}
MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
}


def route(method: str, pattern: str):
    compiled = re.compile(f"^{pattern}$")

    def deco(fn: Callable):
        ROUTES.append((method, compiled, fn))
        return fn

    return deco


def match(method: str, path: str):
    for m, pattern, fn in ROUTES:
        if m != method:
            continue
        hit = pattern.match(path)
        if hit:
            return fn, hit.groupdict()
    return None, None


def request_id() -> str:
    return uuid.uuid4().hex[:16]


class Handler(BaseHTTPRequestHandler):
    server_version = "CHSM"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("CHSM_VERBOSE"):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ---------------------------------------------------------------- 响应

    def _headers(self, extra: dict | None = None) -> dict:
        head = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "same-origin",
            # 接口返回的都是登录态下的实时数据，禁止浏览器/中间层缓存，
            # 否则新增主机、修复等操作后重新拉列表可能读到旧快照。
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; object-src 'none'",
        }
        head.update(extra or {})
        return head

    def _send_json(self, status: int, payload: dict, extra: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in self._headers(extra).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, body: bytes, content_type: str, filename: str | None = None,
                    extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(filename)}")
        for key, value in self._headers(extra).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    # ---------------------------------------------------------------- 静态

    def _serve_static(self, path: str) -> None:
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        root = config.FRONTEND_DIR.resolve()
        target = (root / rel).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            self._send_json(404, fail(ApiError(E_NOT_FOUND, "资源不存在", 404)))
            return
        if not target.is_file():
            target = root / "index.html"
            if not target.is_file():
                self._send_json(404, fail(ApiError(E_NOT_FOUND, "前端资源未就绪", 404)))
                return
        self._send_bytes(200, target.read_bytes(), MIME.get(target.suffix, "application/octet-stream"),
                         extra={"Cache-Control": "no-store"})

    # ---------------------------------------------------------------- 分发

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Content-Length", "0")
        for key, value in self._headers().items():
            self.send_header(key, value)
        self.end_headers()

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        rid = request_id()
        handler, params = match(method, path)
        if not handler:
            self._send_json(404, fail(ApiError(E_NOT_FOUND, "接口不存在", 404), rid))
            return

        headers = {k.lower(): v for k, v in self.headers.items()}
        cookie_token = None
        raw_cookie = headers.get("cookie")
        if raw_cookie:
            jar = SimpleCookie()
            try:
                jar.load(raw_cookie)
                if config.COOKIE_NAME in jar:
                    cookie_token = jar[config.COOKIE_NAME].value
            except Exception:  # noqa: BLE001
                cookie_token = None
        bearer = None
        auth_header = headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            bearer = auth_header[7:].strip()
        token = bearer or cookie_token

        body: dict = {}
        raw_length = headers.get("content-length")
        try:
            length = int(raw_length) if raw_length not in (None, "") else 0
        except (TypeError, ValueError):
            self._send_json(400, fail(ApiError(E_PARAM, "Content-Length 非法", 400), rid))
            return
        if length < 0:
            # 负数长度会被 rfile.read(-1) 当成"读到 EOF"，在 keep-alive 连接上阻塞线程
            self._send_json(400, fail(ApiError(E_PARAM, "Content-Length 非法", 400), rid))
            return
        if length > MAX_BODY:
            # 请求体未读取就拒绝：必须关连接，否则剩余字节会被当成下一个请求解析
            self.close_connection = True
            self._send_json(413, fail(ApiError(E_PARAM, "请求体过大", 413), rid))
            return
        if length:
            raw = self.rfile.read(length)
            if raw:
                try:
                    parsed_body = json.loads(raw.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._send_json(400, fail(ApiError(E_PARAM, "请求体不是合法 JSON", 400), rid))
                    return
                if not isinstance(parsed_body, dict):
                    self._send_json(400, fail(ApiError(E_PARAM, "请求体必须是 JSON 对象", 400), rid))
                    return
                body = parsed_body

        ctx = {
            "method": method,
            "path": path,
            "query": {k: v[0] for k, v in parse_qs(parsed.query).items()},
            "headers": headers,
            "body": body,
            "token": token,
            "via": "bearer" if bearer else ("cookie" if cookie_token else None),
            "user": None,
            "session": None,
            "rid": rid,
            "ip": self.client_address[0] if self.client_address else None,
        }

        extra_headers: dict = {}
        try:
            if (method, path) not in PUBLIC:
                user, session = auth.session_user(token)
                ctx["user"], ctx["session"] = user, session
                if method in ("POST", "DELETE") and ctx["via"] == "cookie":
                    supplied = headers.get("x-csrf-token") or body.pop("__csrf", None)
                    if not supplied or supplied != session["csrf"]:
                        raise ApiError(E_FORBIDDEN, "请求缺少有效的 CSRF 令牌", 403,
                                       hint="刷新页面后重试；如仍失败请重新登录")
            result = handler(ctx, **(params or {}))
        except ApiError as exc:
            self._send_json(exc.status, fail(exc, rid))
            return
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self._send_json(500, fail(ApiError(E_INTERNAL, "平台内部错误，请稍后重试", 500), rid))
            return

        if isinstance(result, dict) and result.get("__raw__"):
            self._send_bytes(200, result["body"], result["content_type"], result.get("filename"))
            return
        if isinstance(result, dict):
            cookie = result.pop("__cookie__", None)
            if cookie:
                extra_headers["Set-Cookie"] = cookie
        payload = result if isinstance(result, dict) and "code" in result else ok(result, rid)
        self._send_json(200, payload, extra_headers)


def serve(host: str, port: int) -> None:
    from .. import version

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    print(f"CHSM v{version.read_version()} 已启动：http://{host}:{port}")
    mode = "仿真（不连接真实主机）" if config.EXECUTOR != "ssh" else "SSH 真实执行"
    print(f"执行通道：{mode}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
