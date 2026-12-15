"""生成一份可直接演示的数据：对演示主机跑完「体检 → 修复 → 复验」。

用法（服务需已启动）：
    python scripts/seed_demo.py [base_url]
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8788"
PASSWORD = os.environ.get("CHSM_DEMO_PASSWORD") or "demo1234"


def call(method: str, path: str, body=None, token=None):
    data = json.dumps(body if body is not None else {}).encode() if method != "GET" else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def main() -> int:
    st, res = call("POST", "/api/v1/auth/login", {"username": "zhangwei", "password": PASSWORD})
    if st != 200:
        print(f"登录失败（{st}）：{res.get('message')}；演示口令见启动日志或 CHSM_DEMO_PASSWORD")
        return 1
    token = res["data"]["token"]

    st, res = call("GET", "/api/v1/assets", token=token)
    assets = res.get("data") or []
    if not assets:
        print("没有主机，无法演示。请先在「主机管理」里添加主机。")
        return 1
    asset = assets[0]
    aid = asset["id"]
    print(f"演示主机：{asset['hostname']}（{asset['management_ip']}）")

    st, res = call("POST", f"/api/v1/assets/{aid}/check", {}, token=token)
    if st != 200:
        print(f"体检失败：{res.get('message')}")
        return 1
    run = res["data"]
    stats = run["plan"]["stats"]
    print(f"体检完成：通过 {stats['compliant']}，待修复 {stats['changes']}，需人工 {stats['manual']}")

    if stats["changes"]:
        st, res = call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run["id"]}, token=token)
        if st != 200:
            print(f"修复下发失败：{res.get('message')}")
            return 1
        task_id = res["data"]["task"]["id"]
        for _ in range(200):
            st, res = call("GET", f"/api/v1/tasks/{task_id}", token=token)
            if res["data"]["status"] != "running":
                break
            time.sleep(0.3)
        print(f"修复任务：{res['data']['status']} {res['data'].get('summary')}")

    st, res = call("POST", f"/api/v1/assets/{aid}/verify", {"run_id": run["id"]}, token=token)
    if st == 200:
        print(f"复验结论：{res['data']['conclusion_label']}（{res['data']['summary']}）")

    st, res = call("GET", f"/api/v1/assets/{aid}/report?format=json", token=token)
    if st == 200:
        print(f"报告编号：{res['data']['report_no']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
