"""端到端接口测试：自起一个临时服务（独立临时库、独立端口），跑完整主流程。

运行：python tests/api_flow.py
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "demo1234"
PORT = 8811

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}" + (f" :: {str(extra)[:300]}" if extra else ""))


class Client:
    def __init__(self, base):
        self.base = base
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf = ""

    def call(self, method, path, body=None, headers=None, raw=False):
        data = json.dumps(body if body is not None else {}).encode() if method != "GET" else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if method != "GET" and self.csrf:
            req.add_header("X-CSRF-Token", self.csrf)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with self.op.open(req, timeout=20) as resp:
                body_bytes = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                status = resp.status
        except urllib.error.HTTPError as exc:
            body_bytes = exc.read()
            ctype = exc.headers.get("Content-Type", "")
            status = exc.code
        if raw:
            return status, body_bytes, ctype
        try:
            return status, json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return status, {"raw": body_bytes.decode("utf-8", "replace")}

    def login(self, username):
        status, res = self.call("POST", "/api/v1/auth/login", {"username": username, "password": PASSWORD})
        if status == 200 and res.get("code") == 0:
            self.csrf = res["data"]["csrf"]
        return status, res


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="chsm-test-"))
    port = free_port()
    env = dict(os.environ)
    env.update({
        "CHSM_VAR_DIR": str(tmp),
        "CHSM_DB": str(tmp / "chsm.db"),
        "CHSM_PORT": str(port),
        "CHSM_DEMO": "1",
        "CHSM_DEMO_PASSWORD": PASSWORD,
        "CHSM_STEP_DELAY": "0.01",
        "CHSM_COOKIE_SECURE": "0",
        "PYTHONUNBUFFERED": "1",
    })
    env.pop("CHSM_EXECUTOR", None)  # 默认仿真
    proc = subprocess.Popen([sys.executable, str(ROOT / "run.py"), str(port)], cwd=str(ROOT), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        # 等服务就绪
        ready = False
        for _ in range(80):
            try:
                with urllib.request.urlopen(base + "/api/v1/health/version", timeout=2) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.25)
        check("服务启动", ready)
        if not ready:
            out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
            print(out[-2000:])
            return 1

        # 未登录访问被拒
        anon = Client(base)
        st, res = anon.call("GET", "/api/v1/assets")
        check("未登录被拒 401", st == 401, st)

        # 演示账号接口（登录页一键切换用）：仅演示模式返回账号与口令
        st, res = anon.call("GET", "/api/v1/auth/demo")
        demo = res.get("data") or {}
        check("演示账号接口可匿名访问", st == 200 and res.get("code") == 0, res)
        check("演示账号接口返回 3 个账号与口令",
              demo.get("enabled") is True and len(demo.get("accounts") or []) == 3 and demo.get("password") == PASSWORD, demo)

        # 登录
        ops = Client(base)
        st, res = ops.login("zhangwei")
        check("ops 登录", st == 200 and res.get("code") == 0, res)
        st, res = Client(base).call("POST", "/api/v1/auth/login", {"username": "zhangwei", "password": "wrong-pass"})
        check("错误口令被拒", st == 401, st)
        st, res = ops.call("GET", "/api/v1/auth/me")
        check("me 返回 csrf", st == 200 and bool(res["data"].get("csrf")), res)

        # 工作台
        st, res = ops.call("GET", "/api/v1/system/dashboard")
        d = res.get("data") or {}
        check("工作台统计", st == 200 and d.get("assets", {}).get("total", 0) > 0, res)
        check("工作台字段无审批残留", "pending_approvals" not in d, list(d.keys()))

        # 主机列表
        st, res = ops.call("GET", "/api/v1/assets")
        assets = res.get("data") or []
        check("主机列表", st == 200 and len(assets) > 0)
        check("主机列表带合规率", "compliance" in assets[0])

        # 权限：viewer 只读
        viewer = Client(base)
        viewer.login("viewer")
        st, res = viewer.call("GET", "/api/v1/assets")
        check("viewer 可读主机", st == 200, st)
        st, res = viewer.call("POST", f"/api/v1/assets/{assets[0]['id']}/check", {})
        check("viewer 不可体检 403", st == 403, st)

        # 不存在的资产 → 404
        st, res = ops.call("POST", "/api/v1/assets/AST-NOPE/check", {})
        check("不存在主机 404", st == 404, st)

        # 找到一台有可自动修复项的主机
        target = None
        for a in assets:
            st, res = ops.call("POST", f"/api/v1/assets/{a['id']}/check", {})
            if st != 200 or res.get("code") != 0:
                continue
            run = res["data"]
            items = run["plan"]["hosts"][0]["items"]
            if any(i["action"] in ("auto", "confirm") for i in items):
                target = (a, run)
                break
        check("找到一个可修复主机并体检成功", target is not None)
        if not target:
            return 1
        asset, run = target
        aid, run_id = asset["id"], run["id"]
        auto_codes = [i["code"] for i in run["plan"]["hosts"][0]["items"] if i["action"] in ("auto", "confirm")]
        check("体检生成计划与检查项", run.get("status") == "checked" and auto_codes, run.get("status"))

        st, res = ops.call("GET", f"/api/v1/assets/{aid}/state")
        check("状态查询返回最近运行", st == 200 and res["data"]["run"]["id"] == run_id)

        # 只修其中一项（逐项修复）
        first = auto_codes[0]
        st, res = ops.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run_id, "codes": [first]})
        check("单项修复下发", st == 200 and res.get("code") == 0, res)
        tid = res["data"]["task"]["id"]
        task = None
        for _ in range(200):
            st, res = ops.call("GET", f"/api/v1/tasks/{tid}")
            task = res.get("data")
            if task and task["status"] != "running":
                break
            time.sleep(0.15)
        check("单项修复任务完成", task and task["status"] in ("success", "partial"), task and task["status"])

        # 同一计划再次执行 → 已消费，拒绝
        st, res = ops.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run_id})
        check("计划已消费后重复修复被拒", st == 409, (st, res.get("message")))

        # 复验
        st, res = ops.call("POST", f"/api/v1/assets/{aid}/verify", {"run_id": run_id})
        v = res.get("data") or {}
        check("复验返回结论", st == 200 and v.get("conclusion") in ("pass", "partial", "fail"), res)
        check("复验摘要计数", isinstance(v.get("summary", {}).get("total"), int), v.get("summary"))

        # 再次体检 → 一键修复全部 → 复验应全部达标（仿真环境下）
        st, res = ops.call("POST", f"/api/v1/assets/{aid}/check", {})
        run2 = res.get("data") or {}
        run2_id = run2.get("id")
        st, res = ops.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run2_id})
        check("一键修复下发", st == 200, res)
        if st == 200:
            tid = res["data"]["task"]["id"]
            for _ in range(200):
                st, res = ops.call("GET", f"/api/v1/tasks/{tid}")
                if res["data"]["status"] != "running":
                    break
                time.sleep(0.15)
            check("一键修复任务完成", res["data"]["status"] in ("success", "partial"), res["data"]["status"])
            st, res = ops.call("POST", f"/api/v1/assets/{aid}/verify", {"run_id": run2_id})
            check("修复后无执行后未达标项", res["data"]["summary"]["still_bad"] == 0, res["data"]["summary"])

        # 报告
        st, res = ops.call("GET", f"/api/v1/assets/{aid}/report?format=json")
        rep = res.get("data") or {}
        check("生成报告 JSON", st == 200 and str(rep.get("report_no", "")).startswith("RPT"), res.get("message"))
        st, body, ctype = ops.call("GET", f"/api/v1/assets/{aid}/report?format=md", raw=True)
        check("下载 Markdown 报告", st == 200 and b"# " in body and "text/markdown" in ctype, ctype)
        st, body, ctype = ops.call("GET", f"/api/v1/assets/{aid}/report?format=html", raw=True)
        check("下载 HTML 报告", st == 200 and b"<html" in body.lower(), ctype)

        # 权限：ops 不能重载规则包，admin 可以
        st, res = ops.call("POST", "/api/v1/system/reload-rules", {})
        check("ops 不能重载规则包 403", st == 403, st)
        admin = Client(base)
        admin.login("admin")
        st, res = admin.call("POST", "/api/v1/system/reload-rules", {})
        check("admin 可重载规则包", st == 200 and res.get("code") == 0, res)
        st, res = admin.call("GET", "/api/v1/system/self-check")
        check("系统自检可跑", st == 200 and res["data"].get("ok") is True, res.get("data", {}).get("checks"))

        # 操作日志
        st, res = ops.call("GET", "/api/v1/system/audit?limit=50")
        entries = (res.get("data") or {}).get("entries") or []
        check("操作日志有记录", st == 200 and len(entries) > 0, len(entries))
        actions = {e["action"] for e in entries}
        check("日志包含体检/修复/复验", {"run.checked", "run.verified"} <= actions, actions)

        # 旧接口已移除
        st, res = ops.call("GET", "/api/v1/orders")
        check("旧 orders 接口已移除 404", st == 404, st)
        st, res = ops.call("GET", "/api/v1/approvals")
        check("旧 approvals 接口已移除 404", st == 404, st)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n端到端结果：{PASS} 通过，{FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
