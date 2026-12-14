"""CHSM 原型服务入口。

零第三方依赖（原型阶段）：只做静态资源、统一 JSON 响应、鉴权分派。
正式实现迁移到 FastAPI 时，路由函数签名与响应契约保持不变。
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .api import routes as _routes  # noqa: F401  注册路由
from .core.router import E_AUTH, E_INTERNAL, E_NOT_FOUND, ApiError, dumps, fail, match
from .core.security import user_by_token
from .core.state import ROOT, STORE
from .seed import ASSETS

FRONTEND = ROOT / "frontend"
PUBLIC = {
    ("POST", "/api/v1/auth/login"),
    ("GET", "/api/v1/health/version"),
    ("GET", "/api/v1/demo/users"),
}
MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
}


def bootstrap() -> None:
    STORE.load()
    with STORE.lock:
        STORE.data.setdefault("orders", {})
        STORE.data.setdefault("plans", {})
        STORE.data.setdefault("tasks", {})
        STORE.data.setdefault("approvals", {})
        STORE.data.setdefault("audit", [])
        STORE.data.setdefault("counters", {})
        # 资产为演示固定数据，每次启动刷新，便于直接改 seed 观察效果
        STORE.data["assets"] = [dict(a) for a in ASSETS]


class Handler(BaseHTTPRequestHandler):
    server_version = "CHSM-prototype"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:  # 安静一点
        if os.environ.get("CHSM_VERBOSE"):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ---------- 静态资源 ----------

    def _serve_static(self, path: str) -> None:
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        target = (FRONTEND / rel).resolve()
        try:
            target.relative_to(FRONTEND.resolve())
        except ValueError:
            self._send_json(404, fail(ApiError(E_NOT_FOUND, "资源不存在", 404)))
            return
        if not target.is_file():
            # 前端为单页应用，未知路径回落到 index.html
            target = FRONTEND / "index.html"
            if not target.is_file():
                self._send_json(404, fail(ApiError(E_NOT_FOUND, "前端资源未就绪", 404)))
                return
        body = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", MIME.get(target.suffix, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    # ---------- 响应 ----------

    def _send_json(self, status: int, payload: dict, extra: dict | None = None) -> None:
        body = dumps(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_raw(self, body: bytes, content_type: str, filename: str | None) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            from urllib.parse import quote
            self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(filename)}")
        self.end_headers()
        self.wfile.write(body)

    # ---------- 分发 ----------

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        handler, params = match(method, path)
        if not handler:
            self._send_json(404, fail(ApiError(E_NOT_FOUND, "接口不存在", 404)))
            return

        headers = {k.lower(): v for k, v in self.headers.items()}
        token = None
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()

        body: dict = {}
        length = int(headers.get("content-length") or 0)
        if length:
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json(400, fail(ApiError(E_INTERNAL, "请求体不是合法 JSON", 400)))
                return

        ctx = {
            "method": method,
            "path": path,
            "query": {k: v[0] for k, v in parse_qs(parsed.query).items()},
            "headers": headers,
            "body": body,
            "token": token,
            "user": None,
            "rid": json.loads("null"),
        }
        from .core.router import request_id
        ctx["rid"] = request_id()

        try:
            if (method, path) not in PUBLIC:
                ctx["user"] = user_by_token(token)
            result = handler(ctx, **(params or {}))
        except ApiError as exc:
            self._send_json(exc.status, fail(exc, ctx["rid"]))
            return
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self._send_json(500, fail(ApiError(E_INTERNAL, "系统内部错误，请稍后重试", 500), ctx["rid"]))
            return

        if isinstance(result, dict) and result.get("__raw__"):
            self._send_raw(result["body"], result["content_type"], result.get("filename"))
            return
        self._send_json(200, result)


def main() -> None:
    bootstrap()
    port = int(os.environ.get("CHSM_PORT") or (sys.argv[1] if len(sys.argv) > 1 else 8788))
    host = os.environ.get("CHSM_HOST", "127.0.0.1")
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"CHSM 原型已启动：http://{host}:{port}")
    print("演示账号：zhangwei / liyun / admin，口令统一 demo123")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")


if __name__ == "__main__":
    main()
