"""生成一份可直接演示的数据：清空历史 + 跑完一单完整交付。

用法（服务需已启动）：
    python scripts/seed_demo.py [base_url]
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8788"


def call(method: str, path: str, body=None, token=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def login(u: str) -> str:
    _, res = call("POST", "/api/v1/auth/login", {"username": u, "password": "demo123"})
    return res["data"]["token"]


def main() -> int:
    admin = login("admin")
    ops = login("zhangwei")
    approver = login("liyun")

    call("POST", "/api/v1/demo/reset", {}, token=admin)
    print("已重置演示数据")

    _, res = call(
        "POST",
        "/api/v1/delivery-orders",
        {
            "name": "订单中心 · 2 台新机交付",
            "asset_ids": ["AST-1001", "AST-1002"],
            "blueprint_id": "bp-hardened-linux",
        },
        token=ops,
    )
    order_id = res["data"]["id"]
    call("POST", f"/api/v1/delivery-orders/{order_id}/precheck", token=ops)
    _, res = call("POST", f"/api/v1/delivery-orders/{order_id}/plan", token=ops)
    plan = res["data"]
    print(f"交付单 {order_id}：计划 {plan['plan_id']}，变更 {plan['stats']['changes']} 项，风险 {plan['risk_level']}")
    _, res = call("POST", f"/api/v1/delivery-orders/{order_id}/submit", token=ops)
    ap = res["data"]["approval"]["id"]
    call("POST", f"/api/v1/approvals/{ap}/decide",
         {"decision": "approve", "comment": "维护窗口已确认，同意执行", "window_confirmed": True}, token=approver)
    _, res = call("POST", f"/api/v1/delivery-orders/{order_id}/execute", {}, token=ops,
                  headers={"Idempotency-Key": f"seed-{order_id}"})
    task_id = res["data"]["task"]["id"]

    deadline = time.time() + 40
    while time.time() < deadline:
        _, res = call("GET", f"/api/v1/tasks/{task_id}", token=ops)
        if res["data"]["status"] != "running":
            break
        time.sleep(0.5)
    print(f"执行结果：{res['data']['status']}")

    _, res = call("POST", f"/api/v1/delivery-orders/{order_id}/verify", token=ops)
    print(f"复验结论：{res['data']['verify']['conclusion']}，报告编号 {res['data']['report_no']}")

    # 再留一单停在"待审批"，方便直接体验审批中心
    _, res = call(
        "POST",
        "/api/v1/delivery-orders",
        {"name": "支付前置 · 1 台加固", "asset_ids": ["AST-1002"], "blueprint_id": "bp-hardened-linux"},
        token=ops,
    )
    o2 = res["data"]["id"]
    call("POST", f"/api/v1/delivery-orders/{o2}/precheck", token=ops)
    call("POST", f"/api/v1/delivery-orders/{o2}/plan", token=ops)
    call("POST", f"/api/v1/delivery-orders/{o2}/submit", token=ops)
    print(f"待审批单 {o2} 已就绪（用 李云 身份可处理）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
