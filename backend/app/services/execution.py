"""执行引擎（原型为仿真执行器）。

刻意把"做不到的事"显式化：
- 只执行计划内、已审批、未跳过的项；
- 单机失败即隔离并回滚该主机，不影响其它主机；
- 急停后不再下发改动，已完成的保持完成；
- 全部完成后才允许复验，不做"执行成功即验收通过"的假承诺。

正式实现替换为 Paramiko / Agent 双通道执行器，任务状态机与结果模型不变。
"""

from __future__ import annotations

import threading
import time

from ..core.state import STORE, now_iso, new_id
from ..seed import ENV_POLICY

STEP_DELAY = 0.4

WRITE_STEPS = [
    ("采集变更前快照", "采集 IP/OS/服务/关键配置，用作回滚依据"),
    ("备份受影响配置", "备份 sshd_config、sysctl.conf、fstab 等受影响文件"),
    ("应用变更项", "按计划逐项写入，写入前再次校验前置条件"),
    ("配置语法校验", "执行 sshd -t 与 sysctl 校验，未通过立即停止"),
    ("服务可用性探测", "验证 SSH 端口与管理通道可用"),
]

CHECK_STEPS = [
    ("采集只读读数", "只读取配置与状态，不写入任何文件"),
    ("按规则判定合规性", "使用规则库版本 {pack} 进行判定"),
    ("汇总检查结果", "生成不合规项清单与证据"),
]


def _host_steps(order: dict) -> list[tuple[str, str]]:
    if order.get("check_only"):
        return CHECK_STEPS
    return WRITE_STEPS


def _sleep(seconds: float, task: dict) -> bool:
    """可中断等待：急停后立刻返回 False。"""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if task.get("stop_requested"):
            return False
        time.sleep(0.05)
    return not task.get("stop_requested")


def _set_task(task_id: str, fn) -> None:
    with STORE.lock:
        task = STORE.data["tasks"].get(task_id)
        if task:
            fn(task)
            STORE.save()


def _progress(task: dict) -> int:
    total = max(sum(len(h["steps"]) for h in task["hosts"]), 1)
    done = sum(len([s for s in h["steps"] if s["status"] in ("success", "failed", "skipped")]) for h in task["hosts"])
    return int(done * 100 / total)


def _run(task_id: str, order: dict, plan: dict, inject_failure: bool) -> None:
    failure_target = None
    if inject_failure:
        candidates = [h for h in plan["hosts"] if h["status"] == "change"]
        if candidates:
            failure_target = candidates[-1]["asset_id"]

    for host_plan in plan["hosts"]:
        if host_plan["status"] != "change":
            continue

        with STORE.lock:
            task = STORE.data["tasks"][task_id]
            host_state = next(h for h in task["hosts"] if h["asset_id"] == host_plan["asset_id"])
            if task["stop_requested"]:
                host_state["status"] = "skipped"
                host_state["steps"] = [
                    {"name": n, "status": "skipped", "detail": "批次已急停，本机未下发任何变更", "at": now_iso()}
                    for n, _ in _host_steps(order)
                ]
                STORE.save()
                continue
            host_state["status"] = "running"
            host_state["started_at"] = now_iso()
            task["current"] = f"正在处理 {host_plan['hostname']}"
            STORE.save()

        steps = _host_steps(order)
        change_count = len([i for i in host_plan["items"] if i["action"] in ("auto", "confirm", "manual") and not i["skipped"]])
        failed = False
        rolled_back = False

        for idx, (name, detail) in enumerate(steps):
            if not _sleep(STEP_DELAY, STORE.data["tasks"][task_id]):
                _set_task(task_id, lambda t: _mark_skipped(t, host_plan["asset_id"]))
                break

            if name == "应用变更项":
                detail = f"按计划应用 {change_count} 项变更，跳过禁止项与已豁免项"
            elif name == "按规则判定合规性":
                detail = detail.format(pack=plan["rules_pack_version"])

            if inject_failure and host_plan["asset_id"] == failure_target and name == "配置语法校验":
                _set_task(
                    task_id,
                    lambda t, aid=host_plan["asset_id"], d=detail: _fail_step(
                        t, aid, d, "sshd -t 校验失败：Bad configuration option: PermitRootLoginx"
                    ),
                )
                _sleep(STEP_DELAY, STORE.data["tasks"][task_id])
                _set_task(
                    task_id,
                    lambda t, aid=host_plan["asset_id"]: _rollback_host(t, aid),
                )
                failed, rolled_back = True, True
                break

            _set_task(task_id, lambda t, aid=host_plan["asset_id"], n=name, d=detail: _ok_step(t, aid, n, d))

        with STORE.lock:
            task = STORE.data["tasks"][task_id]
            host_state = next(h for h in task["hosts"] if h["asset_id"] == host_plan["asset_id"])
            if host_state["status"] == "running":
                host_state["status"] = "failed" if failed else "success"
                host_state["rolled_back"] = rolled_back
                host_state["finished_at"] = now_iso()
            task["progress"] = _progress(task)
            STORE.save()

    with STORE.lock:
        task = STORE.data["tasks"][task_id]
        statuses = [h["status"] for h in task["hosts"]]
        if task["stop_requested"]:
            task["status"] = "stopped"
        elif all(s == "success" for s in statuses):
            task["status"] = "success"
        elif any(s == "success" for s in statuses):
            task["status"] = "partial"
        else:
            task["status"] = "failed"
        task["finished_at"] = now_iso()
        task["progress"] = 100
        task["current"] = "执行结束，等待自动复验"
        task["summary"] = {
            "success": statuses.count("success"),
            "failed": statuses.count("failed"),
            "skipped": statuses.count("skipped"),
        }
        STORE.save()
        STORE.audit(
            "system",
            "task.finished",
            task["id"],
            {"status": task["status"], "summary": task["summary"], "order": order["id"]},
        )
        order["status"] = "executed" if task["status"] in ("success", "partial") else "blocked"
        STORE.save()


def _ok_step(task: dict, asset_id: str, name: str, detail: str) -> None:
    host = next(h for h in task["hosts"] if h["asset_id"] == asset_id)
    hit = next((s for s in host["steps"] if s["name"] == name), None)
    if hit is None:
        host["steps"].append({"name": name, "status": "success", "detail": detail, "at": now_iso()})
    else:
        hit.update({"status": "success", "detail": detail, "at": now_iso()})
    task["progress"] = _progress(task)
    task["current"] = f"{host['hostname']} · {name}"


def _fail_step(task: dict, asset_id: str, name: str, error: str) -> None:
    host = next(h for h in task["hosts"] if h["asset_id"] == asset_id)
    host["error"] = error
    host["steps"].append({"name": name, "status": "failed", "detail": error, "at": now_iso()})
    host["status"] = "failed"
    task["progress"] = _progress(task)


def _rollback_host(task: dict, asset_id: str) -> None:
    host = next(h for h in task["hosts"] if h["asset_id"] == asset_id)
    host["steps"].append(
        {
            "name": "回滚该主机",
            "status": "success",
            "detail": "已按快照恢复原配置并通过 sshd -t；本机未产生残留变更",
            "at": now_iso(),
        }
    )
    host["rolled_back"] = True
    task["progress"] = _progress(task)
    task["current"] = f"{host['hostname']} 校验失败，已自动回滚（其它主机继续）"


def _mark_skipped(task: dict, asset_id: str) -> None:
    host = next(h for h in task["hosts"] if h["asset_id"] == asset_id)
    host["status"] = "skipped"
    for s in host["steps"]:
        if s["status"] == "pending":
            s["status"] = "skipped"
            s["detail"] = "急停，未下发"
            s["at"] = now_iso()


def create_task(order: dict, plan: dict, actor: str, inject_failure: bool = False,
                idempotency_key: str | None = None) -> dict:
    task_id = new_id("TASK", STORE.next_seq("task"))
    hosts = []
    runnable = [h for h in plan["hosts"] if h["status"] == "change"]
    steps = _host_steps(order)
    for hp in runnable:
        hosts.append(
            {
                "asset_id": hp["asset_id"],
                "hostname": hp["hostname"],
                "environment": hp["environment"],
                "status": "pending",
                "error": None,
                "rolled_back": False,
                "started_at": None,
                "finished_at": None,
                "steps": [{"name": n, "status": "pending", "detail": d, "at": None} for n, d in steps],
            }
        )
    task = {
        "id": task_id,
        "order_id": order["id"],
        "plan_id": plan["plan_id"],
        "plan_digest": plan.get("digest"),
        "environment": order["environment"],
        "status": "running",
        "progress": 0,
        "current": "任务已下发",
        "concurrency_limit": ENV_POLICY.get(order["environment"], {}).get("max_concurrency", 2),
        "idempotency_key": idempotency_key,
        "stop_requested": False,
        "hosts": hosts,
        "summary": {},
        "created_by": actor,
        "created_at": now_iso(),
        "started_at": now_iso(),
        "finished_at": None,
    }
    with STORE.lock:
        STORE.data["tasks"][task_id] = task
        STORE.save()
    return task


def start_task(task_id: str, order: dict, plan: dict, inject_failure: bool) -> None:
    thread = threading.Thread(
        target=_run, args=(task_id, order, plan, inject_failure), name=f"exec-{task_id}", daemon=True
    )
    thread.start()


def stop_task(task_id: str, actor: str) -> dict:
    with STORE.lock:
        task = STORE.data["tasks"].get(task_id)
        if not task:
            raise KeyError(task_id)
        task["stop_requested"] = True
        task["current"] = "急停已请求：不再下发改动，已完成部分保持"
        STORE.save()
        STORE.audit(actor, "task.emergency_stop", task_id, {"progress": task["progress"]})
        return task
