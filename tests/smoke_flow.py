"""端到端冒烟：跑通"体检 → 计划 → 审批 → 执行 → 复验 → 报告"主链路，
并逐条验证护栏（无审批执行、自审自批、计划重放、急停）。

用法：
    python tests/smoke_flow.py [base_url]

前置：服务已启动（python run.py）。
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8788"
FAILED: list[str] = []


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
            raw = resp.read()
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw.decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw.decode("utf-8", "replace")}


def check(name: str, cond: bool, detail: str = "") -> None:
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""))
    if not cond:
        FAILED.append(name)


def login(username: str) -> str:
    status, res = call("POST", "/api/v1/auth/login", {"username": username, "password": "demo123"})
    assert status == 200 and res["code"] == 0, f"登录失败 {username}: {res}"
    return res["data"]["token"]


def main() -> int:
    ops = login("zhangwei")
    approver = login("liyun")

    status, res = call("POST", "/api/v1/auth/login", {"username": "zhangwei", "password": "wrong"})
    check("错误口令被拒绝", status == 401 and res["code"] == 4010, f"http={status}")

    status, res = call("GET", "/api/v1/assets")
    check("未带凭据访问被拒", status == 401, f"http={status}")

    status, res = call("GET", "/api/v1/assets", token=ops)
    check("资产列表可读", status == 200 and len(res["data"]) >= 5, f"{len(res.get('data') or [])} 台")

    # 生产主机 + 基础版蓝图：应识别阻塞项并给出审批要求
    status, res = call(
        "POST",
        "/api/v1/delivery-orders",
        {"name": "冒烟-生产交付", "asset_ids": ["AST-1001", "AST-1002"], "blueprint_id": "bp-std-linux"},
        token=ops,
    )
    check("创建交付单", status == 200 and res["code"] == 0, res.get("message", ""))
    order_id = res["data"]["id"]

    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/plan", token=ops)
    check("未体检直接生成计划被拒", status == 422 and res["code"] == 4220, res.get("message", ""))

    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/precheck", token=ops)
    check("体检完成", status == 200 and res["data"]["summary"]["total"] == 2, json.dumps(res["data"]["summary"], ensure_ascii=False))

    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/plan", token=ops)
    check("生成变更计划", status == 200 and res["data"]["plan_id"].startswith("PL-"), res.get("message", ""))
    plan = res["data"]
    check("高危项被标记", plan["risk_level"] in ("high", "critical"), plan["risk_level"])
    check("生产环境要求审批", plan["requires_approval"] is True, str(plan["requires_approval"]))
    check("禁止项不进入执行范围", any(i["action"] == "forbidden" for h in plan["hosts"] for i in h["items"]), "")

    # 护栏：未审批直接执行
    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/execute", token=ops)
    check("未审批执行被拒", status == 403 and res["code"] == 4031, res.get("message", ""))

    # 规则级跳过
    target = next(
        (h["asset_id"], i["code"])
        for h in plan["hosts"]
        for i in h["items"]
        if i["action"] in ("auto", "confirm", "manual")
    )
    status, res = call(
        "POST",
        f"/api/v1/delivery-orders/{order_id}/plan/toggle",
        {"asset_id": target[0], "code": target[1], "skipped": True},
        token=ops,
    )
    check("支持规则级跳过", status == 200 and any(i["skipped"] for h in res["data"]["hosts"] for i in h["items"]), target[1])

    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/submit", token=ops)
    check("提交审批", status == 200 and res["data"]["approval"]["status"] == "pending", res.get("message", ""))
    approval_id = res["data"]["approval"]["id"]

    status, res = call(
        "POST", f"/api/v1/approvals/{approval_id}/decide", {"decision": "approve", "window_confirmed": True}, token=ops
    )
    check("无审批权限者被拒", status == 403 and res["code"] == 4030, res.get("message", ""))

    # 职责分离：admin 申请、admin 审批必须被拒
    admin = login("admin")
    status, res = call(
        "POST", "/api/v1/delivery-orders",
        {"name": "冒烟-SoD", "asset_ids": ["AST-1001"], "blueprint_id": "bp-std-linux"}, token=admin,
    )
    sod_order = res["data"]["id"]
    call("POST", f"/api/v1/delivery-orders/{sod_order}/precheck", token=admin)
    call("POST", f"/api/v1/delivery-orders/{sod_order}/plan", token=admin)
    status, res = call("POST", f"/api/v1/delivery-orders/{sod_order}/submit", token=admin)
    sod_ap = res["data"]["approval"]["id"]
    status, res = call(
        "POST", f"/api/v1/approvals/{sod_ap}/decide", {"decision": "approve", "window_confirmed": True}, token=admin
    )
    check("申请人自审自批被拒（SoD）", status == 403 and "自己" in res.get("message", ""), res.get("message", ""))

    # 生产环境未确认维护窗口
    status, res = call("POST", f"/api/v1/approvals/{approval_id}/decide", {"decision": "approve"}, token=approver)
    check("生产未确认维护窗口被拒", status == 422 and res["code"] == 4220, res.get("message", ""))

    status, res = call(
        "POST",
        f"/api/v1/approvals/{approval_id}/decide",
        {"decision": "approve", "comment": "窗口已确认", "window_confirmed": True},
        token=approver,
    )
    check("审批通过", status == 200 and res["data"]["approval"]["status"] == "approved", res.get("message", ""))

    status, res = call(
        "POST",
        f"/api/v1/delivery-orders/{order_id}/execute",
        {"inject_failure": False},
        token=ops,
        headers={"Idempotency-Key": "smoke-" + order_id},
    )
    check("执行任务下发", status == 200 and res["data"]["task"]["status"] == "running", res.get("message", ""))
    task_id = res["data"]["task"]["id"]

    status, res = call(
        "POST",
        f"/api/v1/delivery-orders/{order_id}/execute",
        {},
        token=ops,
        headers={"Idempotency-Key": "smoke-" + order_id},
    )
    check("重复提交被幂等吸收", status == 200 and res["data"].get("replay") is True, res.get("message", ""))

    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/execute", {}, token=ops)
    check("计划二次消费被拒", status == 409 and res["code"] == 4090, res.get("message", ""))

    deadline = time.time() + 40
    task = {}
    while time.time() < deadline:
        status, res = call("GET", f"/api/v1/tasks/{task_id}", token=ops)
        task = res["data"]
        if task["status"] != "running":
            break
        time.sleep(0.5)
    check("任务收敛到终态", task.get("status") in ("success", "partial", "failed"), str(task.get("status")))

    status, res = call("POST", f"/api/v1/delivery-orders/{order_id}/verify", token=ops)
    check("自动复验完成", status == 200 and res["data"]["verify"]["conclusion"] in ("pass", "pass_with_risk"), res.get("message", ""))
    report_no = res["data"]["report_no"]

    status, res = call("GET", f"/api/v1/delivery-orders/{order_id}/report?format=md", token=ops)
    md = res.get("raw", "")
    check("签字报告可导出", status == 200 and report_no in md and "遗留风险" in md, f"{len(md)} 字符")

    status, res = call("GET", "/api/v1/audit-logs/verify", token=ops)
    check("审计哈希链完整", status == 200 and res["data"]["ok"] is True, json.dumps(res["data"], ensure_ascii=False))

    # 故障注入：单机失败必须隔离 + 回滚，不牵连其它主机
    status, res = call(
        "POST",
        "/api/v1/delivery-orders",
        {"name": "冒烟-故障隔离", "asset_ids": ["AST-1001", "AST-1003"], "blueprint_id": "bp-std-linux"},
        token=ops,
    )
    order2 = res["data"]["id"]
    call("POST", f"/api/v1/delivery-orders/{order2}/precheck", token=ops)
    call("POST", f"/api/v1/delivery-orders/{order2}/plan", token=ops)
    status, res = call("POST", f"/api/v1/delivery-orders/{order2}/submit", token=ops)
    ap2 = res["data"]["approval"]["id"]
    call("POST", f"/api/v1/approvals/{ap2}/decide", {"decision": "approve", "window_confirmed": True}, token=approver)
    status, res = call(
        "POST", f"/api/v1/delivery-orders/{order2}/execute", {"inject_failure": True}, token=ops,
        headers={"Idempotency-Key": "smoke2-" + order2},
    )
    task2 = res["data"]["task"]["id"]
    deadline = time.time() + 40
    while time.time() < deadline:
        _, res = call("GET", f"/api/v1/tasks/{task2}", token=ops)
        if res["data"]["status"] != "running":
            break
        time.sleep(0.5)
    t2 = res["data"]
    check("单机失败被隔离为部分成功", t2["status"] == "partial", json.dumps(t2["summary"], ensure_ascii=False))
    failed_hosts = [h for h in t2["hosts"] if h["status"] == "failed"]
    check("失败主机已自动回滚", bool(failed_hosts) and failed_hosts[0]["rolled_back"], failed_hosts[0]["error"] if failed_hosts else "")

    # 急停
    status, res = call(
        "POST",
        "/api/v1/delivery-orders",
        {"name": "冒烟-急停", "asset_ids": ["AST-1001", "AST-1002"], "blueprint_id": "bp-std-linux"},
        token=ops,
    )
    order3 = res["data"]["id"]
    call("POST", f"/api/v1/delivery-orders/{order3}/precheck", token=ops)
    call("POST", f"/api/v1/delivery-orders/{order3}/plan", token=ops)
    status, res = call("POST", f"/api/v1/delivery-orders/{order3}/submit", token=ops)
    ap3 = res["data"]["approval"]["id"]
    call("POST", f"/api/v1/approvals/{ap3}/decide", {"decision": "approve", "window_confirmed": True}, token=approver)
    status, res = call(
        "POST", f"/api/v1/delivery-orders/{order3}/execute", {}, token=ops,
        headers={"Idempotency-Key": "smoke3-" + order3},
    )
    task3 = res["data"]["task"]["id"]
    time.sleep(0.3)
    status, res = call("POST", f"/api/v1/tasks/{task3}/stop", token=ops)
    check("急停接口生效", status == 200, res.get("message", ""))
    deadline = time.time() + 20
    while time.time() < deadline:
        _, res = call("GET", f"/api/v1/tasks/{task3}", token=ops)
        if res["data"]["status"] != "running":
            break
        time.sleep(0.4)
    check("急停后任务收敛为 stopped", res["data"]["status"] == "stopped", res["data"]["status"])

    status, res = call("GET", "/api/v1/audit-logs", token=approver)
    check("审批人可查审计", status == 200 and len(res["data"]) > 10, f"{len(res.get('data') or [])} 条")

    print()
    if FAILED:
        print(f"失败 {len(FAILED)} 项：{', '.join(FAILED)}")
        return 1
    print("全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
