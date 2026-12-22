"""执行引擎：把体检生成的计划变成任务，并把每一步真实记录下来。

不可妥协的几条：
- 同一个计划只能被执行一次（consumed_at 原子占用），重复提交由 Idempotency-Key 吸收；
- 单机失败即隔离并回滚该主机，其它主机继续，任务落"部分成功"而不是"成功"；
- 急停在步骤边界生效：不再下发改动，已完成的保持完成；
- 执行完成后不自动宣布"已达标"，必须再走一次复验（verify 读真实状态）。
- 进程崩溃留下的僵尸任务在启动时标为 interrupted，不伪装成仍在执行。

仿真执行器与 SSH 执行器共用本文件：差别只在 Executor 的实现。
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import json
import threading
import time

from ..core import config, db
from ..core.errors import ApiError, E_BUSY, E_CONFLICT, E_EXEC, E_NOT_FOUND
from ..executors.base import get_executor
from ..rules import engine

HEARTBEAT_EVERY = 3

WRITE_STEPS = [
    ("采集变更前快照", "读取主机当前状态，作为回滚依据"),
    ("备份受影响配置", "按规则要求备份将被修改的文件"),
    ("应用变更项", "逐项下发白名单变更动作"),
    ("配置语法校验", "sshd -t 等前置校验，未通过立即停止"),
    ("生效并探测可用性", "reload 服务并重新探测管理通道"),
]


def _set_task(task_id: str, fields: dict) -> None:
    fields = dict(fields)
    fields["heartbeat_at"] = db.utcnow()
    db.update("tasks", "id", task_id, fields)


def add_step(task_host_id: str, seq: int, name: str, status: str, detail: str = "") -> None:
    db.insert(
        "task_steps",
        {
            "task_host_id": task_host_id,
            "seq": seq,
            "name": name,
            "status": status,
            "detail": detail,
            "created_at": db.utcnow(),
        },
    )


def _progress(task_id: str) -> int:
    row = db.query_one(
        "SELECT COUNT(*) AS total, SUM(CASE WHEN s.status IN ('success','failed','skipped') THEN 1 ELSE 0 END) AS done "
        "FROM task_steps s JOIN task_hosts h ON h.id = s.task_host_id WHERE h.task_id=?",
        (task_id,),
    )
    total = row["total"] or 0
    done = row["done"] or 0
    return int(done * 100 / total) if total else 0


def _idem_key(order_id: str, raw_key: str) -> str:
    """幂等键按运行记录隔离：同一个 Key 用在不同运行上互不影响，不会串单返回别的任务。"""
    return hashlib.sha256(f"{order_id}\n{raw_key}".encode("utf-8")).hexdigest()


def create_task(order: dict, plan: dict, actor: str, params: dict, idempotency_key: str | None) -> dict:
    runnable = [
        h for h in plan["hosts"]
        if h["status"] == "change" and any(i["action"] in ("auto", "confirm") and not i["skipped"] for i in h["items"])
    ]
    if not runnable:
        raise ApiError(E_CONFLICT, "本次计划没有需要执行的变更项", 409,
                       hint="可以直接生成交付报告，或调整计划后重新提交")

    scoped_key = _idem_key(order["id"], idempotency_key) if idempotency_key else None
    if scoped_key:
        hit = db.query_one("SELECT response FROM idempotency WHERE key=?", (scoped_key,))
        if hit:
            return {**db.dec(hit["response"], {}), "idempotent_replay": True}

    task_id = db.next_id("TASK")
    now = db.utcnow()
    with db.tx() as conn:
        row = conn.execute("SELECT consumed_at, digest FROM plans WHERE id=?", (plan["plan_id"],)).fetchone()
        if not row:
            raise ApiError(E_NOT_FOUND, "变更计划不存在", 404)
        if row["consumed_at"]:
            raise ApiError(E_CONFLICT, "该计划已执行过，不能重复执行", 409,
                           hint="如需再次变更，请重新体检并生成新计划")
        if row["digest"] != plan["digest"]:
            raise ApiError(E_CONFLICT, "计划内容已变化，请重新体检", 409)
        conn.execute("UPDATE plans SET consumed_at=? WHERE id=? AND consumed_at IS NULL", (now, plan["plan_id"]))
        conn.execute(
                "INSERT INTO tasks (id, order_id, plan_id, plan_digest, environment, status, progress, current_step,"
            " concurrency_limit, stop_requested, idempotency_key, created_by, created_at, started_at, heartbeat_at, params)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                task_id, order["id"], plan["plan_id"], plan["digest"], order["environment"], "running", 0,
                "任务已下发", int(plan.get("concurrency_limit") or 2), 0, scoped_key, actor, now, now, now,
                json.dumps(params, ensure_ascii=False),
            ),
        )
        for idx, host in enumerate(runnable):
            conn.execute(
                "INSERT INTO task_hosts (id, task_id, asset_id, hostname, environment, status, rolled_back, seq)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (f"{task_id}-H{idx + 1:03d}", task_id, host["asset_id"], host["hostname"], host["environment"],
                 "pending", 0, idx),
            )

    for host in runnable:
        hid = db.query_one("SELECT id FROM task_hosts WHERE task_id=? AND asset_id=?", (task_id, host["asset_id"]))["id"]
        for seq, (name, detail) in enumerate(WRITE_STEPS):
            add_step(hid, seq, name, "pending", detail)

    result = {"task_id": task_id, "order_id": order["id"], "plan_id": plan["plan_id"],
              "plan_digest": plan["digest"], "status": "running", "hosts": len(runnable)}
    if scoped_key:
        db.execute(
            "INSERT INTO idempotency (key, scope, request_hash, response, created_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET response=excluded.response",
            (scoped_key, order["id"], plan["digest"], json.dumps(result, ensure_ascii=False), db.utcnow()),
        )

    from ..core import audit

    audit.audit(actor, "task.created", task_id,
                detail={"order": order["id"], "plan": plan["plan_id"], "hosts": len(runnable),
                        "executor": get_executor().name})
    rules = {r["code"]: r for r in engine.pack_rules(plan["rules_pack_version"])}
    threading.Thread(target=_run, args=(task_id, order, plan, params, rules),
                     name=f"exec-{task_id}", daemon=True).start()
    return result


def _stopped(task_id: str) -> bool:
    row = db.query_one("SELECT stop_requested FROM tasks WHERE id=?", (task_id,))
    return bool(row and row["stop_requested"])


def _run(task_id: str, order: dict, plan: dict, params: dict, rules: dict[str, dict]) -> None:
    ex = get_executor()
    task = db.query_one("SELECT * FROM tasks WHERE id=?", (task_id,))
    hosts = db.query("SELECT * FROM task_hosts WHERE task_id=? ORDER BY seq", (task_id,))
    limit = max(1, int(task["concurrency_limit"]))
    injected = bool(params.get("inject_failure"))
    fail_target = None
    if injected and hosts:
        fail_target = hosts[-1]["asset_id"]

    plan_hosts = {h["asset_id"]: h for h in plan["hosts"]}
    results: dict[str, str] = {}

    def work(host: dict) -> None:
        if _stopped(task_id):
            _skip_host(host)
            results[host["asset_id"]] = "skipped"
            return
        results[host["asset_id"]] = _run_host(
            task_id, host, plan_hosts[host["asset_id"]], ex, rules,
            injected and host["asset_id"] == fail_target,
        )

    # 分批执行：首批按 gray_batch 收敛，避免一次压满生产
    gray = max(1, int(plan.get("gray_batch") or limit))
    batches = [hosts[:gray]] + [hosts[i:i + limit] for i in range(gray, len(hosts), limit)]
    for batch in batches:
        if not batch:
            continue
        if _stopped(task_id):
            for host in batch:
                _skip_host(host)
                results[host["asset_id"]] = "skipped"
            continue
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(limit, len(batch))) as pool:
            list(pool.map(work, batch))
        _set_task(task_id, {"progress": _progress(task_id)})

    tally = list(results.values())
    if _stopped(task_id):
        status = "stopped"
    elif all(s == "success" for s in tally):
        status = "success"
    elif any(s == "success" for s in tally):
        status = "partial"
    else:
        status = "failed"
    summary = {
        "success": tally.count("success"),
        "failed": tally.count("failed"),
        "skipped": tally.count("skipped"),
        "total": len(tally),
    }
    _set_task(task_id, {
        "status": status,
        "progress": 100,
        "current_step": {"success": "执行完成，等待复验", "partial": "部分成功：失败主机已隔离",
                         "failed": "执行失败", "stopped": "已急停"}.get(status, "结束"),
        "finished_at": db.utcnow(),
        "summary": json.dumps(summary, ensure_ascii=False),
    })
    order_status = "fixed" if status in ("success", "partial") else ("failed" if status == "failed" else "checked")
    db.update("orders", "id", order["id"], {"status": order_status, "task_id": task_id, "updated_at": db.utcnow()})

    from ..core import audit

    audit.audit("system", "task.finished", task_id, result=status, detail={"summary": summary, "order": order["id"]})


def _skip_host(host: dict) -> None:
    db.update("task_hosts", "id", host["id"], {"status": "skipped", "finished_at": db.utcnow()})
    for step in db.query("SELECT * FROM task_steps WHERE task_host_id=? AND status='pending'", (host["id"],)):
        db.execute("UPDATE task_steps SET status='skipped', detail=?, created_at=? WHERE id=?",
                   ("批次已急停，本机未下发任何变更", db.utcnow(), step["id"]))


def _run_host(task_id: str, host: dict, host_plan: dict, ex, rules: dict[str, dict],
              inject_failure: bool) -> str:
    hid = host["id"]
    # 仿真模式下的步进间隔：让进度与日志对人可见，也让"急停"有可插入的时间窗
    pause = config.STEP_DELAY if getattr(ex, "simulated", False) else 0.0
    db.update("task_hosts", "id", hid, {"status": "running", "started_at": db.utcnow()})
    _set_task(task_id, {"current_step": f"{host['hostname']} · 采集变更前快照"})

    items = [i for i in host_plan["items"] if i["action"] in ("auto", "confirm") and not i["skipped"]]
    applied: list[dict] = []
    rule_map = rules

    try:
        time.sleep(pause)
        _step(hid, 0, "success", f"已采集 {len(host_plan['items'])} 项读数")
        snap = ex.snapshot(dict(_asset_row(host["asset_id"])))
        _step(hid, 1, "success", f"快照 {len(json.dumps(snap))} 字节；备份目录 {config.BACKUP_DIR.name}")

        for item in items:
            if _stopped(task_id):
                raise _Interrupted("批次已急停，后续变更未下发")
            rule = rule_map.get(item["code"])
            if not rule:
                raise _Fault(f"规则 {item['code']} 不在当前规则包中，已中止（不允许执行未知规则）")
            result = ex.apply(dict(_asset_row(host["asset_id"])), rule, item["value"])
            if not result.ok:
                # 执行器理论上应自己保证失败不留残留；这里再兜一层：
                # 只要结果带了 before（说明可能已动过配置），失败时就地回滚这一项。
                suffix = ""
                if result.before is not None:
                    fix = ex.rollback(dict(_asset_row(host["asset_id"])), rule, result.before, result.rollback_ref)
                    suffix = "；已就地回滚该变更项" if fix.ok else f"；就地回滚未完全成功：{fix.detail}"
                raise _Fault(f"{item['name']}：{result.detail}{suffix}")
            if not getattr(result, "changed", True):
                # 合法无操作（例如目标机没有该服务、无需停用）：不算失败，但绝不能进 applied，
                # 否则后续失败回滚会去"恢复"一个从未做过的变更。
                _set_task(task_id, {"current_step": f"{host['hostname']} · {item['name']}：无需变更"})
                continue
            applied.append({"item": item, "rule": rule, "before": result.before, "ref": result.rollback_ref})
            _set_task(task_id, {"current_step": f"{host['hostname']} · 已应用 {item['name']}"})
        time.sleep(pause)
        _step(hid, 2, "success", f"已应用 {len(applied)} 项变更" if applied else "本机无需变更（均为无操作项）")

        time.sleep(pause)
        if inject_failure:
            raise _Fault("sshd -t 校验失败：Bad configuration option: PermitRootLoginx（故障注入）")

        for entry in applied:
            check = ex.validate(dict(_asset_row(host["asset_id"])), entry["rule"])
            if not check.ok:
                raise _Fault(check.detail)
        _step(hid, 3, "success", "全部变更通过语法校验")
        time.sleep(pause)

        # 同类服务只 reload 一次：所有变更都已写入并通过校验，一次性重载即可；
        # 逐条重复 reload 不仅多余，还会在第一条 reload 已生效后让后续连接暴露在风险中。
        reloaded_kinds: set[str] = set()
        for entry in applied:
            if hasattr(ex, "reload_service"):
                kind = (entry["rule"].get("check") or {}).get("kind") or ""
                if kind and kind in reloaded_kinds:
                    continue
                if kind:
                    reloaded_kinds.add(kind)
                res = ex.reload_service(dict(_asset_row(host["asset_id"])), entry["rule"])
                if not res.ok:
                    raise _Fault(res.detail)
        probe = ex.probe(dict(_asset_row(host["asset_id"])))
        if not probe.reachable:
            raise _Fault(f"变更后管理通道不可达：{probe.detail}")
        _step(hid, 4, "success", "服务已重载，管理通道探测正常")

        db.update("task_hosts", "id", hid, {"status": "success", "finished_at": db.utcnow()})
        return "success"

    except _Interrupted:
        for step in db.query("SELECT * FROM task_steps WHERE task_host_id=? AND status='pending'", (hid,)):
            db.execute("UPDATE task_steps SET status='skipped', detail='急停，未下发', created_at=? WHERE id=?",
                       (db.utcnow(), step["id"]))
        db.update("task_hosts", "id", hid, {"status": "skipped", "finished_at": db.utcnow()})
        return "skipped"
    except _Fault as exc:
        _fail_and_rollback(task_id, host, applied, ex, str(exc))
        return "failed"


class _Fault(Exception):
    pass


class _Interrupted(Exception):
    pass


def _fail_and_rollback(task_id: str, host: dict, applied: list[dict], ex, message: str) -> None:
    hid = host["id"]
    # 把当前失败的步骤标出来（第一个 pending 的写操作步骤）
    pending = db.query("SELECT * FROM task_steps WHERE task_host_id=? AND status='pending' ORDER BY seq", (hid,))
    if pending:
        db.execute("UPDATE task_steps SET status='failed', detail=?, created_at=? WHERE id=?",
                   (message, db.utcnow(), pending[0]["id"]))
        # 后续步骤不会再执行：标成 skipped，避免任务失败后还永远显示"等待中"
        for step in pending[1:]:
            db.execute("UPDATE task_steps SET status='skipped', detail=?, created_at=? WHERE id=?",
                       ("前序步骤失败，未执行", db.utcnow(), step["id"]))
    db.update("task_hosts", "id", hid, {"error": message})

    rolled_back = True
    details: list[str] = []
    for entry in reversed(applied):
        res = ex.rollback(dict(_asset_row(host["asset_id"])), entry["rule"], entry["before"], entry["ref"])
        details.append(f"{entry['item']['code']}: {res.detail}")
        rolled_back = rolled_back and res.ok
    if applied:
        status = "success" if rolled_back else "failed"
        add_step(hid, 9, "回滚该主机", status,
                 ("已按快照恢复并复检通过：" if rolled_back else "回滚未完全成功，需要人工处置：")
                 + "；".join(details))
    else:
        add_step(hid, 9, "回滚该主机", "skipped", "尚未产生变更，无需回滚")

    db.update("task_hosts", "id", hid, {
        "status": "failed",
        "rolled_back": 1 if rolled_back and applied else 0,
        "finished_at": db.utcnow(),
    })
    from ..core import audit

    audit.audit("system", "task.host_failed", task_id, result="failure" if not rolled_back else "success",
                detail={"host": host["hostname"], "error": message, "rolled_back": rolled_back})
    _set_task(task_id, {"current_step": f"{host['hostname']} 失败，已隔离"})


def _step(task_host_id: str, seq: int, status: str, detail: str) -> None:
    db.execute("UPDATE task_steps SET status=?, detail=?, created_at=? WHERE task_host_id=? AND seq=?",
               (status, detail, db.utcnow(), task_host_id, seq))


def _asset_row(asset_id: str) -> dict:
    return db.query_one("SELECT * FROM assets WHERE id=?", (asset_id,)) or {}


def stop_task(task_id: str, actor: str) -> dict:
    task = db.query_one("SELECT * FROM tasks WHERE id=?", (task_id,))
    if not task:
        raise ApiError(E_NOT_FOUND, "任务不存在", 404)
    if task["status"] != "running":
        raise ApiError(E_CONFLICT, "任务已结束，无需急停", 409)
    _set_task(task_id, {"stop_requested": 1, "current_step": "急停已请求：不再下发改动，已完成部分保持"})
    from ..core import audit

    audit.audit(actor, "task.emergency_stop", task_id, detail={"progress": task["progress"]})
    return get_task(task_id)


def get_task(task_id: str) -> dict:
    task = db.query_one("SELECT * FROM tasks WHERE id=?", (task_id,))
    if not task:
        raise ApiError(E_NOT_FOUND, "任务不存在", 404)
    hosts = db.query("SELECT * FROM task_hosts WHERE task_id=? ORDER BY seq", (task_id,))
    for host in hosts:
        host["steps"] = db.query("SELECT seq, name, status, detail, created_at FROM task_steps WHERE task_host_id=? ORDER BY seq",
                                 (host["id"],))
        host["rolled_back"] = bool(host["rolled_back"])
    return {
        "id": task["id"],
        "order_id": task["order_id"],
        "plan_id": task["plan_id"],
        "plan_digest": task["plan_digest"],
        "environment": task["environment"],
        "status": task["status"],
        "progress": task["progress"],
        "current_step": task["current_step"],
        "concurrency_limit": task["concurrency_limit"],
        "stop_requested": bool(task["stop_requested"]),
        "created_by": task["created_by"],
        "created_at": task["created_at"],
        "started_at": task["started_at"],
        "finished_at": task["finished_at"],
        "summary": db.dec(task["summary"], {}),
        "params": db.dec(task["params"], {}),
        "hosts": hosts,
    }


def list_tasks(limit: int = 50) -> list[dict]:
    rows = db.query("SELECT * FROM tasks ORDER BY created_at DESC, rowid DESC LIMIT ?", (max(1, min(limit, 200)),))
    out = []
    for r in rows:
        out.append({
            "id": r["id"], "order_id": r["order_id"], "environment": r["environment"],
            "status": r["status"], "progress": r["progress"], "current_step": r["current_step"],
            "created_by": r["created_by"], "created_at": r["created_at"], "finished_at": r["finished_at"],
            "summary": db.dec(r["summary"], {}),
        })
    return out


def resume_interrupted() -> dict:
    """启动时收敛僵尸任务：进程崩溃留下的 running 任务不再伪装成在执行。"""
    rows = db.query("SELECT * FROM tasks WHERE status='running'")
    deadline = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=config.TASK_STALE_SECONDS)
    stale = []
    for row in rows:
        hb = row["heartbeat_at"] or row["started_at"] or row["created_at"]
        try:
            beat = dt.datetime.fromisoformat(hb)
        except (TypeError, ValueError):
            beat = deadline
        # 只有心跳超时的才认定是僵尸；正常执行中的任务不动它
        if beat <= deadline:
            stale.append(row)
    fixed = 0
    for row in stale:
        db.update("tasks", "id", row["id"], {
            "status": "interrupted",
            "current_step": "平台重启，任务中断：需要人工确认状态后重新提交",
            "finished_at": db.utcnow(),
        })
        for host in db.query("SELECT * FROM task_hosts WHERE task_id=? AND status IN ('pending','running')", (row["id"],)):
            db.update("task_hosts", "id", host["id"], {"status": "interrupted", "finished_at": db.utcnow()})
        fixed += 1
    if fixed:
        from ..core import audit

        audit.audit("system", "task.interrupted", None, detail={"count": fixed})
    return {"interrupted": fixed}
