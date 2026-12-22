"""对单台主机的体检 / 修复 / 复验。

一次操作对应 `orders` 表里的一条记录（内部称 run）：
    checked（已体检，已生成变更计划）
    checked/executing/fixed/failed --fix--> executing --> fixed / failed
    fixed/failed/checked --verify--> verified

界面只暴露：选主机 → 体检 → 修复 → 复验 → 报告。
没有交付单、审批流与职责分离；修复前由操作人直接确认。
"""

from __future__ import annotations

import json

from ..core import db
from ..core.auth import require
from ..core.errors import ApiError, E_CONFLICT, E_NOT_FOUND, E_PARAM, E_PRECHECK
from ..executors.base import get_executor
from ..rules import engine
from . import assets as assets_svc
from . import blueprints as bp_svc
from . import check_progress
from . import execution as exec_svc
from . import planner
from . import policy

STATUS_LABEL = {
    "draft": "准备中",
    "checked": "已体检",
    "executing": "修复中",
    "fixed": "已修复",
    "verified": "已复验",
    "failed": "修复失败",
}


def _public(row: dict) -> dict:
    plan = db.dec(row.get("plan_payload") or "null") or {}
    verify = db.dec(row.get("verify"), None)
    return {
        "id": row["id"],
        "name": row["name"],
        "status": row["status"],
        "status_label": STATUS_LABEL.get(row["status"], row["status"]),
        "environment": row["environment"],
        "environment_label": policy.ENV_LABEL.get(row["environment"], row["environment"]),
        "asset_count": row.get("asset_count") or 0,
        "blueprint_id": row["blueprint_id"],
        "blueprint_name": row.get("blueprint_name") or row["blueprint_id"],
        "blueprint_version": row["blueprint_version"],
        "rules_pack_version": row["rules_pack_version"],
        "created_by": row["created_by"],
        "plan_id": row["plan_id"],
        "task_id": row["task_id"],
        "risk_level": plan.get("risk_level"),
        "changes": (plan.get("stats") or {}).get("changes"),
        "verify_conclusion": row["verify_conclusion"],
        "verify": verify,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _raw(order_id: str) -> dict:
    row = db.query_one("SELECT * FROM orders WHERE id=? AND deleted_at IS NULL", (order_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "操作记录不存在", 404)
    return row


def _task_exists(task_id: str) -> bool:
    return bool(db.query_one("SELECT id FROM tasks WHERE id=?", (task_id,)))


def _safe_bp(bp_id: str) -> dict | None:
    try:
        return bp_svc.get(bp_id)
    except ApiError:
        return None


def _brief(asset: dict) -> dict:
    return {
        "id": asset["id"],
        "hostname": asset["hostname"],
        "management_ip": asset["management_ip"],
        "os_label": asset["os_label"],
        "environment": asset["environment"],
        "environment_label": asset["environment_label"],
        "status": asset["status"],
        "compat": asset["compat"],
        "lifecycle": asset["lifecycle"],
    }


def get(order_id: str) -> dict:
    row = db.query_one(
        "SELECT o.*, (SELECT payload FROM plans p WHERE p.order_id=o.id ORDER BY p.created_at DESC, p.rowid DESC LIMIT 1) AS plan_payload,"
        " (SELECT COUNT(*) FROM order_assets oa WHERE oa.order_id=o.id) AS asset_count"
        " FROM orders o WHERE o.id=? AND o.deleted_at IS NULL",
        (order_id,),
    )
    if not row:
        raise ApiError(E_NOT_FOUND, "操作记录不存在", 404)
    bp = _safe_bp(row["blueprint_id"])
    row["blueprint_name"] = bp["name"] if bp else row["blueprint_id"]
    data = _public(row)
    data["asset_ids"] = [r["asset_id"] for r in db.query(
        "SELECT asset_id FROM order_assets WHERE order_id=? ORDER BY asset_id", (order_id,))]
    data["assets"] = [_brief(a) for a in assets_svc.list_assets(limit=500) if a["id"] in data["asset_ids"]]
    data["precheck"] = planner.latest_precheck(order_id)
    data["plan"] = planner.latest_plan(order_id)
    data["task"] = exec_svc.get_task(row["task_id"]) if row["task_id"] and _task_exists(row["task_id"]) else None
    return data


def latest_run(asset_id: str) -> dict | None:
    """某台主机最近一次体检/修复记录。

    utcnow() 只精确到秒，同一秒内的两次运行仅按 created_at 排序会取到旧记录；
    以 rowid 作为次级排序键保证"后写入者更新"。
    """
    return db.query_one(
        "SELECT o.* FROM orders o JOIN order_assets oa ON oa.order_id=o.id "
        "WHERE oa.asset_id=? AND o.deleted_at IS NULL ORDER BY o.created_at DESC, o.rowid DESC LIMIT 1",
        (asset_id,),
    )


def asset_state(asset_id: str) -> dict:
    """主机当前状态：最近一次运行 + 体检结果/计划/任务/复验。"""
    asset = assets_svc.get_asset(asset_id)
    row = latest_run(asset_id)
    if not row:
        return {"asset": asset, "run": None}
    return {"asset": asset, "run": get(row["id"])}


def check(asset_id: str, user: dict, blueprint_id: str | None = None) -> dict:
    """体检：只读采集 → 判定合规 → 生成变更计划（不执行任何写操作）。"""
    require(user, "order.write", "体检")
    asset = assets_svc.raw_asset(asset_id)
    if not asset["environment"] or asset["environment"] not in policy.ENV_POLICY:
        raise ApiError(E_CONFLICT, "主机环境待补充，请先补充主机环境后再体检", 409,
                       hint="环境为必填项，请在主机管理「编辑主机」选择：生产环境 / 预生产 / 测试环境 / 初始交付")
    bp = bp_svc.get(blueprint_id or bp_svc.recommend(asset))
    order = {
        "id": db.next_id("RUN"),
        "name": asset["hostname"],
        "environment": asset["environment"],
        "blueprint_id": bp["blueprint_id"],
        "blueprint_version": bp["version"],
        "rules_pack_version": bp["rules_pack"],
        "check_only": 1 if bp.get("check_only") else 0,
        "status": "draft",
        "created_by": user["username"],
        "created_by_display": user["display"],
        "created_at": db.utcnow(),
        "updated_at": db.utcnow(),
    }
    db.insert("orders", order)
    db.insert("order_assets", {"order_id": order["id"], "asset_id": asset["id"]})

    check_progress.start(asset_id, "准备体检计划…")

    def _prog(**kw):
        check_progress.update(asset_id, **kw)

    try:
        planner.precheck(order, user["username"], progress=_prog)
        _prog(message="生成修复计划…", percent=96)
        plan = planner.build_plan(order, user["username"])
    except Exception as exc:
        check_progress.finish(asset_id, False, error=str(exc))
        # 体检/计划中途失败不能留下没有 plan 的 draft 孤儿单：否则 latest_run 会指向它，
        # 之后所有"最近一次"查询都落到这条空记录上。
        for table in ("prechecks", "plans"):
            db.execute(f"DELETE FROM {table} WHERE order_id=?", (order["id"],))
        db.execute("DELETE FROM order_assets WHERE order_id=?", (order["id"],))
        db.execute("DELETE FROM orders WHERE id=?", (order["id"],))
        raise
    check_progress.finish(asset_id, True, message="体检完成")
    db.update("orders", "id", order["id"], {
        "status": "checked", "plan_id": plan["plan_id"], "updated_at": db.utcnow()
    })
    from ..core import audit

    audit.audit(user["username"], "run.checked", order["id"],
                detail={"asset": asset_id, "plan": plan["plan_id"], "changes": plan["stats"]["changes"]})
    return get(order["id"])


def batch_check(asset_ids, user: dict, blueprint_id: str | None = None) -> dict:
    """批量体检：对选中的每台主机各执行一次只读体检（各自生成一条运行记录）。

    逐台隔离：某台失败只体现在它自己的结果里，不影响其它主机。
    返回精简汇总（不内嵌每台的完整计划，前端点击「查看详情」再取单机状态）。
    """
    require(user, "order.write", "体检")
    if not isinstance(asset_ids, list) or not asset_ids:
        raise ApiError(E_PARAM, "请至少选择一台主机", 422)
    clean: list[str] = []
    for item in asset_ids:
        if not isinstance(item, str) or not item.strip():
            raise ApiError(E_PARAM, "主机编号必须是非空字符串数组", 422)
        aid = item.strip()
        if aid not in clean:
            clean.append(aid)
    if len(clean) > 50:
        raise ApiError(E_PARAM, "一次最多体检 50 台主机", 422)

    results: list[dict] = []
    for aid in clean:
        try:
            run = check(aid, user, blueprint_id)
        except ApiError as exc:
            results.append({"asset_id": aid, "ok": False, "error": exc.message, "hint": exc.hint})
            continue
        except Exception as exc:  # noqa: BLE001 - 单台异常隔离
            results.append({"asset_id": aid, "ok": False, "error": f"体检失败：{exc}"})
            continue
        plan = run.get("plan") or {}
        host = (plan.get("hosts") or [{}])[0]
        stats = plan.get("stats") or {}
        items = host.get("items") or []
        total = len(items)
        compliant = stats.get("compliant", sum(1 for i in items if i.get("action") == "compliant"))
        results.append({
            "asset_id": aid,
            "hostname": host.get("hostname") or run.get("name"),
            "ok": True,
            "run_id": run["id"],
            "status": run["status"],
            "status_label": run.get("status_label"),
            "host_status": host.get("status") or "change",
            "reason": host.get("reason") or "",
            "blueprint_id": run["blueprint_id"],
            "blueprint_name": run["blueprint_name"],
            "summary": {
                "total": total,
                "compliant": compliant,
                "fixable": stats.get("changes", 0),
                "manual": stats.get("manual", 0),
                "forbidden": stats.get("forbidden", 0),
                "check_only": stats.get("check_only", 0),
            },
            "rate": round(compliant * 100 / total) if total else None,
            "created_at": run["created_at"],
        })

    from ..core import audit

    audit.audit(user["username"], "run.batch_checked", None, detail={
        "hosts": len(clean),
        "ok": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
    })
    return {
        "checked_at": db.utcnow(),
        "blueprint_id": blueprint_id or "",
        "results": results,
        "summary": {
            "total": len(results),
            "ok": sum(1 for r in results if r["ok"]),
            "failed": sum(1 for r in results if not r["ok"]),
            "with_fixable": sum(1 for r in results if r["ok"] and (r.get("summary") or {}).get("fixable")),
        },
    }


def _select_codes(order_id: str, plan: dict, codes: list[str] | None) -> dict:
    """按操作人选定的检查项裁剪计划：未选中的可自动项标为 skipped。codes=None 表示全部可自动项。"""
    if codes is not None:
        wanted: set[str] = set()
        for code in codes:
            if not isinstance(code, str) or not code.strip():
                raise ApiError(E_PARAM, "codes 的每一项必须是检查项编号字符串", 422)
            wanted.add(code.strip())
        for host in plan["hosts"]:
            for item in host["items"]:
                if item["action"] in ("auto", "confirm"):
                    item["skipped"] = item["code"] not in wanted
        remaining = sum(
            1 for h in plan["hosts"] for i in h["items"]
            if i["action"] in ("auto", "confirm") and not i["skipped"]
        )
        if remaining == 0:
            raise ApiError(E_CONFLICT, "所选项目中没有可自动修复的项", 409,
                           hint="请选择标有「自动执行」的检查项，或直接点「一键修复」")
    plan["digest"] = planner.plan_digest(plan)
    plan["stats"]["changes"] = sum(
        1 for h in plan["hosts"] for i in h["items"]
        if i["action"] in ("auto", "confirm") and not i["skipped"]
    )
    db.execute(
        "UPDATE plans SET digest=?, payload=?, stats=? WHERE id=?",
        (plan["digest"], json.dumps(plan, ensure_ascii=False),
         json.dumps(plan["stats"], ensure_ascii=False), plan["plan_id"]),
    )
    return plan


def fix(order_id: str, user: dict, codes: list[str] | None = None,
        idempotency_key: str | None = None) -> dict:
    """修复：执行最近一次体检生成的计划；codes 为空表示修复全部可自动项。"""
    require(user, "task.run", "修复")
    order = _raw(order_id)
    if order["status"] not in ("checked", "fixed", "failed"):
        raise ApiError(E_CONFLICT, f"当前状态（{STATUS_LABEL.get(order['status'], order['status'])}）不允许修复", 409,
                       hint="请重新体检后再生计划")
    plan = planner.latest_plan(order_id)
    if not plan:
        raise ApiError(E_PRECHECK, "还没有变更计划，请先体检", 422)
    if idempotency_key is not None and len(idempotency_key) > 128:
        raise ApiError(E_PARAM, "Idempotency-Key 过长（最多 128 字符）", 422)
    plan = _select_codes(order_id, plan, codes)
    result = exec_svc.create_task(order, plan, user["username"], {"inject_failure": False}, idempotency_key)
    if not result.get("idempotent_replay"):
        db.update("orders", "id", order_id, {
            "status": "executing", "task_id": result["task_id"], "updated_at": db.utcnow()
        })
    return {"task": exec_svc.get_task(result["task_id"]), "replay": result.get("idempotent_replay", False)}


def verify(order_id: str, user: dict) -> dict:
    require(user, "order.write", "复验")
    order = _raw(order_id)
    if order["status"] not in ("checked", "executing", "fixed", "failed", "verified"):
        raise ApiError(E_CONFLICT, f"当前状态（{STATUS_LABEL.get(order['status'], order['status'])}）不能复验", 409)

    plan = planner.latest_plan(order_id)
    if not plan:
        raise ApiError(E_PRECHECK, "没有计划可对照", 422)
    pack_version = plan["rules_pack_version"]
    rules = {r["code"]: r for r in engine.pack_rules(pack_version)}
    ex = get_executor()
    hosts_out = []
    executed_codes: set[tuple[str, str]] = set()
    task = exec_svc.get_task(order["task_id"]) if order["task_id"] and _task_exists(order["task_id"]) else None
    for host in (task["hosts"] if task else []):
        if host["status"] == "success":
            plan_host = next((h for h in plan["hosts"] if h["asset_id"] == host["asset_id"]), None)
            if plan_host:
                for item in plan_host["items"]:
                    if item["action"] in ("auto", "confirm") and not item["skipped"]:
                        executed_codes.add((host["asset_id"], item["code"]))

    residual: list[dict] = []
    still_bad: list[dict] = []
    verified_hosts = 0
    total = 0
    compliant = 0
    host_plans = [h for h in plan["hosts"] if h["status"] != "blocked"]
    total_hosts = max(1, len(host_plans))
    for hi, host_plan in enumerate(host_plans):
        aid = host_plan["asset_id"]
        pkey = f"verify:{aid}"
        host_label = host_plan.get("hostname") or aid
        base = int(12 * hi / total_hosts)
        span = 84.0 / total_hosts
        check_progress.start(aid, f"准备复验 {host_label}…", key=pkey)
        try:
            check_progress.update(aid, key=pkey, message=f"连接主机 {host_label}…", percent=base + 2)
            row = assets_svc.raw_asset(aid)
            probe = ex.probe(row)
            if not probe.reachable:
                check_progress.finish(aid, False, error=f"主机 {host_label} 不可达，无法复验", key=pkey)
                raise ApiError(E_CONFLICT, f"主机 {host_label} 不可达，无法复验："
                                           f"{probe.detail or '连接失败'}", 409,
                               hint="请先恢复主机 SSH 连接与凭据，再重新体检/复验")
            # 每台主机只读一次：以前这里为统计达标数又 read_states 了一遍，真机下等于读两遍 SSH
            host_rules = [rules[c] for c in dict.fromkeys(i["code"] for i in host_plan["items"]) if c in rules]

            def _rule_progress(i: int, t: int, code: str,
                               _aid: str = aid, _key: str = pkey, _base: int = base,
                               _span: float = span, _label: str = host_label) -> None:
                pct = int(_base + 4 + _span * min(1.0, i / max(1, t)))
                check_progress.update(_aid, key=_key,
                                      message=f"复验 {_label} 读取状态（{i}/{t}）…",
                                      percent=pct, done=i, total=t)

            check_progress.update(aid, key=pkey, message=f"读取 {host_label} 复验状态（0/{len(host_rules)}）…",
                                  percent=base + 4, done=0, total=len(host_rules))
            read = ex.read_states(row, host_rules, on_progress=_rule_progress)
        except ApiError:
            raise
        except Exception as exc:  # noqa: BLE001 - 记录进度失败原因后按原样抛出
            check_progress.finish(aid, False, error=str(exc), key=pkey)
            raise
        findings = []
        for rule in host_rules:
            value = read.values.get(engine.state_key(rule), "unknown")
            item = engine.evaluate(rule, value)
            if read.errors.get(rule["code"]):
                item["status"] = "unknown"
                item["current"] = "读取失败：" + read.errors[rule["code"]]
            plan_item = next((i for i in host_plan["items"] if i["code"] == rule["code"]), None)
            was_executed = (host_plan["asset_id"], rule["code"]) in executed_codes
            item["executed"] = was_executed
            total += 1
            if item["status"] == "compliant":
                compliant += 1
            else:
                entry = {
                    "asset_id": host_plan["asset_id"],
                    "hostname": host_plan["hostname"],
                    "code": rule["code"],
                    "name": rule["name"],
                    "severity": rule["severity"],
                    "current": item["current"],
                    "target": item["target"],
                    "reason": ("执行后仍未达标" if was_executed
                               else ("需人工处理" if (plan_item and plan_item["action"] == "manual")
                                     else ("平台不提供自动执行" if (plan_item and plan_item["action"] == "forbidden")
                                           else "仅检查项，未做变更"))),
                }
                if was_executed:
                    still_bad.append(entry)
                else:
                    residual.append(entry)
            findings.append(item)
        verified_hosts += 1
        assets_svc.refresh_compliance(row["id"], pack_version, findings, f"VERIFY-{order_id}")
        check_progress.finish(aid, True, message="复验完成", key=pkey)

    if still_bad:
        conclusion = "fail"
    elif residual:
        conclusion = "partial"
    else:
        conclusion = "pass"

    payload = {
        "verified_at": db.utcnow(),
        "executor": ex.name,
        "simulated": ex.simulated,
        "plan_id": plan["plan_id"],
        "plan_digest": plan["digest"],
        "hosts": verified_hosts,
        "summary": {"total": total, "compliant": compliant, "still_bad": len(still_bad), "residual": len(residual)},
        "conclusion": conclusion,
        "conclusion_label": {"pass": "全部达标", "partial": "达标但有遗留风险", "fail": "仍有执行后未达标项"}[conclusion],
        "still_bad": still_bad,
        "residual": residual,
    }
    db.update("orders", "id", order_id, {
        "status": "verified",
        "verify": json.dumps(payload, ensure_ascii=False),
        "verify_conclusion": conclusion,
        "updated_at": db.utcnow(),
    })
    from ..core import audit

    audit.audit(user["username"], "run.verified", order_id, result=conclusion,
                detail={"summary": payload["summary"]})
    return payload
