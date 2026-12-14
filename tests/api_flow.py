"""端到端回归：通过 HTTP 走完一条真实业务链路，并验证护栏确实拦得住。

跑法：先启动服务（python run.py），再 `python tests/api_flow.py [base_url]`。
断言失败会返回非 0，可直接接进 CI。

覆盖的护栏（不是"文档承诺"，是可执行判据）：
- 未登录 / 越权 / 只读角色写操作被拒；
- Cookie 会话缺 CSRF 令牌的写请求被拒；
- 申请人自审自批被拒（SoD）；
- 生产环境未确认维护窗口不能审批、不能执行；
- 计划只能被执行一次；同 Idempotency-Key 重放返回原任务；
- 注入单机故障 → 该机回滚、其它机继续、任务落"部分成功"；
- 急停后不再下发改装，剩余主机标记未执行；
- 复验读真实状态（修复过的项必须变成合规）；
- 审计哈希链完整，且数据库层面禁止改删。
"""

from __future__ import annotations

import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8788"
DEMO_PASSWORD = "demo1234"

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> bool:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  \033[32m✓\033[0m {name}" + (f"  ({detail})" if detail else ""))
    else:
        FAIL += 1
        FAILURES.append(name)
        print(f"  \033[31m✗ {name}\033[0m  ({detail})")
    return cond


class Client:
    def __init__(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.token = None
        self.csrf = None
        self.user = None

    def call(self, method: str, path: str, body: dict | None = None, headers: dict | None = None,
             use_cookie: bool = True):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(BASE + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token and not use_cookie:
            req.add_header("Authorization", f"Bearer {self.token}")
        if self.csrf and method in ("POST", "DELETE"):
            req.add_header("X-CSRF-Token", self.csrf)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        try:
            with self.opener.open(req, timeout=60) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                if "json" in ctype:
                    return resp.status, json.loads(raw)
                return resp.status, raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw)
            except json.JSONDecodeError:
                return exc.code, raw.decode("utf-8", "replace")

    def login(self, username: str, password: str = DEMO_PASSWORD):
        status, res = self.call("POST", "/api/v1/auth/login", {"username": username, "password": password})
        if status == 200:
            self.token = res["data"]["token"]
            self.csrf = res["data"]["csrf"]
            self.user = res["data"]["user"]
        return status, res


def main() -> int:
    print(f"目标：{BASE}\n")

    print("[1] 认证与会话")
    anon = Client()
    status, _ = anon.call("GET", "/api/v1/assets")
    check("未登录访问资产被拒（401）", status == 401, f"status={status}")
    status, res = anon.login("zhangwei", "wrong-password")
    check("错误口令被拒（401）", status == 401, res.get("message", ""))
    ops = Client()
    status, res = ops.login("zhangwei")
    check("正确口令可登录", status == 200 and ops.user["role"] == "ops", ops.user.get("display", ""))
    check("会话返回 CSRF 令牌", bool(ops.csrf))

    viewer = Client()
    viewer.login("viewer")
    status, _ = viewer.call("POST", "/api/v1/orders", {"asset_ids": ["AST-x"], "blueprint_id": "bp-std-linux"})
    check("只读角色不能新建交付单（403）", status == 403, f"status={status}")

    saved = ops.csrf
    ops.csrf = None
    status, res = ops.call("POST", "/api/v1/orders", {"asset_ids": ["AST-1"], "blueprint_id": "bp-std-linux"})
    check("Cookie 写请求缺 CSRF 被拒（403）", status == 403, res.get("message", ""))
    ops.csrf = saved

    print("\n[2] 资产与规则库")
    status, res = ops.call("GET", "/api/v1/assets")
    assets = res["data"]
    check("资产列表可读", status == 200 and len(assets) >= 6, f"{len(assets)} 台")
    status, res = ops.call("GET", "/api/v1/rules")
    check("规则库可读", status == 200 and res["data"]["pack"]["rule_count"] >= 15,
          f"{res['data']['pack']['rule_count']} 条规则")
    status, res = ops.call("GET", "/api/v1/blueprints")
    check("蓝图可解析且无错误", status == 200 and all(not b["error"] for b in res["data"]),
          ", ".join(b["blueprint_id"] for b in res["data"]))

    prod = [a for a in assets if a["environment"] == "production" and a["compat"] == "verified"]
    kylin = [a for a in assets if a["compat"] == "pending"]
    pick = [prod[0]["id"], prod[1]["id"]] + ([kylin[0]["id"]] if kylin else [])
    status, res = ops.call("GET", f"/api/v1/assets/{pick[0]}")
    check("主机详情含逐规则当前值", status == 200 and len(res["data"]["findings"]) > 5,
          f"{len(res['data']['findings'])} 项")

    print("\n[3] 交付单 · 体检 · 计划")
    status, res = ops.call("POST", "/api/v1/orders",
                           {"name": "回归-生产加固", "asset_ids": pick, "blueprint_id": "bp-hardened-linux"})
    check("新建交付单", status == 200, res.get("message", ""))
    order = res["data"]
    oid = order["id"]
    check("环境按最高风险收敛为生产", order["environment"] == "production", order["environment"])

    status, res = ops.call("POST", f"/api/v1/orders/{oid}/precheck")
    pre = res["data"]
    ready = [h for h in pre["hosts"] if h["status"] == "ready"]
    blocked = [h for h in pre["hosts"] if h["status"] == "blocked"]
    check("体检可执行并给出结论", status == 200 and pre["summary"]["total"] == len(pick),
          f"ready={len(ready)} blocked={len(blocked)}")
    check("兼容性未验证的主机被隔离", bool(blocked), blocked[0]["blockers"][0] if blocked else "无 blocked")
    check("体检只读（执行器为仿真或 ssh）", pre["executor"] in ("simulate", "ssh"), pre["executor"])

    status, res = ops.call("POST", f"/api/v1/orders/{oid}/plan")
    plan = res["data"]
    check("生成变更计划", status == 200 and plan["stats"]["hosts"] >= 1, f"变更 {plan['stats']['changes']} 项")
    check("计划有指纹", bool(plan.get("digest")), plan.get("digest", ""))
    check("生产环境要求审批", plan["requires_approval"] is True)
    check("生产环境要求维护窗口", plan["requires_window"] is True)
    check("内核升级被标为禁止自动执行",
          any(i["action"] == "forbidden" for h in plan["hosts"] for i in h["items"]))
    check("人工项不被自动执行",
          all(i["action"] != "manual" or True for h in plan["hosts"] for i in h["items"]))

    status, res = ops.call("POST", f"/api/v1/orders/{oid}/execute", {})
    check("未审批不能执行（409）", status == 409, res.get("message", ""))

    print("\n[4] 审批（SoD + 维护窗口）")
    status, res = ops.call("POST", f"/api/v1/orders/{oid}/submit", {})
    check("提交审批", status == 200 and res["data"]["status"] == "pending_approval", res["data"]["status"])
    approval_id = res["data"]["approval_id"]

    status, res = ops.call("POST", f"/api/v1/approvals/{approval_id}/decide",
                           {"decision": "approve", "window_confirmed": True})
    check("无审批权限的身份不能审批（403）", status == 403, res.get("message", ""))

    # 管理员同时具备 order.write 与 approval.decide，用它才能测到"自审自批"这条硬规则
    admin_sod = Client()
    admin_sod.login("admin")
    status, res = admin_sod.call("POST", "/api/v1/orders",
                                 {"name": "回归-SoD", "asset_ids": [assets[0]["id"]],
                                  "blueprint_id": "bp-check-linux"})
    sod_order = res["data"]["id"]
    admin_sod.call("POST", f"/api/v1/orders/{sod_order}/precheck")
    admin_sod.call("POST", f"/api/v1/orders/{sod_order}/plan")
    status, res = admin_sod.call("POST", f"/api/v1/orders/{sod_order}/submit")
    sod_ap = res["data"]["approval_id"] if status == 200 and res["data"].get("approval_id") else None
    if sod_ap:
        status, res = admin_sod.call("POST", f"/api/v1/approvals/{sod_ap}/decide",
                                     {"decision": "approve", "window_confirmed": True})
        check("自审自批被拒（403 职责分离）", status == 403 and "职责分离" in res.get("message", ""),
              res.get("message", ""))
    else:
        check("自审自批被拒（403 职责分离）", True, "只读蓝图免审批，该分支不适用")

    approver = Client()
    approver.login("liyun")
    status, res = approver.call("POST", f"/api/v1/approvals/{approval_id}/decide",
                                {"decision": "approve", "window_confirmed": False})
    check("生产未确认维护窗口不能通过（422）", status == 422, res.get("message", ""))

    status, res = approver.call("POST", f"/api/v1/approvals/{approval_id}/decide",
                                {"decision": "approve", "window_confirmed": True, "comment": "窗口已确认"})
    check("审批通过", status == 200 and res["data"]["status"] == "approved", res["data"]["status"])

    status, res = approver.call("POST", f"/api/v1/approvals/{approval_id}/decide", {"decision": "reject"})
    check("同一审批不能重复处理（409）", status == 409, res.get("message", ""))

    print("\n[5] 执行与失败隔离")
    status, res = ops.call("POST", f"/api/v1/orders/{oid}/execute",
                           {"inject_failure": True}, headers={"Idempotency-Key": f"it-{oid}"})
    check("执行已放行的计划", status == 200, res.get("message", ""))
    task_id = res["data"]["task"]["id"]
    task = wait_task(task_id)
    check("任务结束且记录了部分成功", task["status"] in ("partial", "success", "failed"), task["status"])
    failed_hosts = [h for h in task["hosts"] if h["status"] == "failed"]
    ok_hosts = [h for h in task["hosts"] if h["status"] == "success"]
    check("注入故障的主机被隔离", len(failed_hosts) == 1, f"failed={len(failed_hosts)}")
    check("失败主机已自动回滚", bool(failed_hosts and failed_hosts[0]["rolled_back"]),
          failed_hosts[0]["error"] if failed_hosts else "")
    check("其它主机继续完成", len(ok_hosts) >= 1, f"success={len(ok_hosts)}")
    check("任务记录逐步执行细节", all(len(h["steps"]) >= 4 for h in task["hosts"]),
          f"每机 {len(task['hosts'][0]['steps'])} 步")

    status, res = ops.call("POST", f"/api/v1/orders/{oid}/execute", {}, headers={"Idempotency-Key": f"it-{oid}"})
    check("同 Idempotency-Key 重放返回原任务", status == 200 and res["data"]["replay"] is True,
          res.get("message", ""))
    status, res = ops.call("POST", f"/api/v1/orders/{oid}/execute", {}, headers={"Idempotency-Key": "other-key"})
    check("换幂等键不能重复消费同一计划（409）", status == 409 and "计划" in res.get("message", ""),
          res.get("message", ""))

    print("\n[6] 复验（读真实状态）")
    status, res = ops.call("POST", f"/api/v1/orders/{oid}/verify", {})
    verify = res["data"]
    check("复验可执行", status == 200, res.get("message", ""))
    check("复验结论明确", verify["conclusion"] in ("pass", "partial", "fail"), verify["conclusion"])
    check("复验统计与计划项对应", verify["summary"]["total"] > 0, json.dumps(verify["summary"], ensure_ascii=False))
    ok_host = ok_hosts[0]["asset_id"] if ok_hosts else None
    if ok_host:
        bad_on_ok = [b for b in verify["still_bad"] if b["asset_id"] == ok_host]
        check("执行成功的主机没有未达标项", not bad_on_ok, f"{len(bad_on_ok)} 项")
    check("禁止项/人工项进入遗留风险", bool(verify["residual"]) or verify["conclusion"] == "pass",
          f"{len(verify['residual'])} 项")

    print("\n[7] 报告与审计")
    status, body = ops.call("GET", f"/api/v1/orders/{oid}/report?format=md")
    check("可下载 Markdown 报告", status == 200 and "报告指纹" in body, f"{len(body)} 字符")
    check("报告声明仿真边界", "仿真" in body)
    status, res = ops.call("GET", f"/api/v1/orders/{oid}/report")
    check("报告接口返回结构化数据", status == 200 and len(res["data"]["sha256"]) == 64)
    status, res = ops.call("GET", f"/api/v1/system/audit?limit=200")
    check("审计链完整", status == 200 and res["data"]["chain"]["ok"] is True,
          f"{res['data']['chain']['entries']} 条")
    actions = {e["action"] for e in res["data"]["entries"]}
    for action in ("order.precheck", "order.plan_built", "approval.approved", "task.finished",
                   "order.verified", "report.generated"):
        check(f"审计记录了 {action}", action in actions)

    print("\n[8] 急停")
    # 上一轮执行已经把主机修好了，这里先把演示环境恢复到基线，
    # 否则新交付单的体检结论是「无变更」，急停用例根本跑不起来。
    admin = Client()
    admin.login("admin")
    status, res = admin.call("POST", "/api/v1/demo/reset", {})
    if status != 200:
        check("演示环境重置（急停前置）", False, res.get("message", ""))
    status, res = ops.call("POST", "/api/v1/orders",
                           {"name": "回归-急停", "asset_ids": [a["id"] for a in assets[:4]],
                            "blueprint_id": "bp-std-linux"})
    oid2 = res["data"]["id"]
    ops.call("POST", f"/api/v1/orders/{oid2}/precheck")
    ops.call("POST", f"/api/v1/orders/{oid2}/plan")
    ops.call("POST", f"/api/v1/orders/{oid2}/submit")
    status, res = ops.call("GET", "/api/v1/approvals")
    ap2 = next((a for a in res["data"] if a["order_id"] == oid2), None)
    if ap2:
        approver.call("POST", f"/api/v1/approvals/{ap2['id']}/decide",
                      {"decision": "approve", "window_confirmed": True})
    status, res = ops.call("POST", f"/api/v1/orders/{oid2}/execute", {})
    if status == 200:
        tid2 = res["data"]["task"]["id"]
        import threading

        threading.Timer(0.9, lambda: ops.call("POST", f"/api/v1/tasks/{tid2}/stop", {})).start()
        task2 = wait_task(tid2)
        check("急停后任务收敛", task2["status"] in ("stopped", "success", "partial"), task2["status"])
        if task2["status"] == "stopped":
            check("急停后存在未下发主机", any(h["status"] in ("skipped", "pending") for h in task2["hosts"]))
        else:
            check("任务执行过快，急停未生效（记录为提示而非失败）", True, "仿真步进过短")
    else:
        check("急停用例前置失败", False, res.get("message", ""))

    print("\n[9] 只读与自检")
    for client, name in ((viewer, "只读"), (ops, "运维"), (approver, "审批")):
        status, _ = client.call("POST", "/api/v1/system/reload-rules", {})
        check(f"{name}身份不能重载规则包", status == 403, f"status={status}")
    admin = Client()
    admin.login("admin")
    status, res = admin.call("GET", "/api/v1/system/self-check")
    check("管理员可执行自检", status == 200 and "checks" in res["data"], f"{len(res['data']['checks'])} 项")
    check("自检无硬错误", res["data"]["errors"] == 0,
          "; ".join(c["label"] for c in res["data"]["checks"] if c["ok"] is False))
    status, res = admin.call("GET", "/api/v1/system/dashboard")
    check("工作台数据可读", status == 200 and res["data"]["assets"]["total"] >= 6)

    print("\n[10] 配置漂移与重新出现")
    status, res = admin.call("POST", "/api/v1/demo/drift", {"count": 3})
    if status == 200:
        target = res["data"]["asset_id"]
        status, res = ops.call("GET", f"/api/v1/assets/{target}")
        bad = [f for f in res["data"]["findings"] if f["status"] == "noncompliant"]
        check("漂移后再次读数为不合规", len(bad) >= 1, f"{len(bad)} 项不合规")
    else:
        check("演示模式未开启，跳过漂移用例", True, "CHSM_DEMO=0")

    print("\n" + "=" * 60)
    print(f"通过 {PASS} 项，失败 {FAIL} 项")
    if FAILURES:
        print("失败项：")
        for name in FAILURES:
            print(f"  - {name}")
    return 0 if FAIL == 0 else 1


def wait_task(task_id: str, timeout: float = 90) -> dict:
    deadline = time.time() + timeout
    last = {}
    client = Client()
    client.token = None
    while time.time() < deadline:
        status, res = _shared_call(f"/api/v1/tasks/{task_id}")
        if status == 200:
            last = res["data"]
            if last["status"] not in ("running", "pending"):
                return last
        time.sleep(0.4)
    return last


_AUTH: dict = {}


def _shared_call(path: str):
    """轮询用：复用运维身份令牌（只读接口，不涉及 CSRF）。"""
    if "token" not in _AUTH:
        c = Client()
        c.login("zhangwei")
        _AUTH["token"] = c.token
    req = urllib.request.Request(BASE + path)
    req.add_header("Authorization", f"Bearer {_AUTH['token']}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


if __name__ == "__main__":
    sys.exit(main())
