"""交付单生命周期：草稿 → 体检 → 计划 → 审批 → 执行 → 复验。

状态机（合法迁移之外一律拒绝，不做"尽力而为"）：
  draft --precheck--> prechecked --plan--> planned --submit--> pending_approval
  planned --submit(免审批)--> approved
  pending_approval --approve--> approved / --reject--> rejected
  approved --execute--> executing --> executed / failed
  executed --verify--> verified
  任意未终结态 --cancel--> cancelled

审批与执行是分离的两步：审批只对"某个 digest 的计划"放行，
计划内容一旦变化（换蓝图、跳过变更项）digest 就变，原审批自动失效。
"""

from __future__ import annotations

import datetime as dt
import json

from ..core import db
from ..core.auth import require
from ..core.errors import ApiError, E_CONFLICT, E_FORBIDDEN, E_NOT_FOUND, E_PRECHECK, E_WINDOW
from ..executors.base import get_executor
from ..rules import engine
from . import assets as assets_svc
from . import blueprints as bp_svc
from . import execution as exec_svc
from . import planner
from . import policy

STATUS_LABEL = {
    "draft": "草稿",
    "prechecked": "已体检",
    "planned": "已生成计划",
    "pending_approval": "待审批",
    "approved": "已放行",
    "executing": "执行中",
    "executed": "已执行",
    "verified": "已复验",
    "failed": "执行失败",
    "rejected": "已驳回",
    "cancelled": "已取消",
}

APPROVAL_TTL_HOURS = 24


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
        "check_only": bool(row["check_only"]),
        "created_by": row["created_by"],
        "created_by_display": row["created_by_display"],
        "approved_by": row["approved_by"],
        "window_confirmed": bool(row["window_confirmed"]),
        "plan_id": row["plan_id"],
        "task_id": row["task_id"],
        "approval_id": row["approval_id"],
        "risk_level": plan.get("risk_level"),
        "requires_approval": plan.get("requires_approval"),
        "changes": (plan.get("stats") or {}).get("changes"),
        "verify_conclusion": row["verify_conclusion"],
        "verify": verify,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create(user: dict, payload: dict) -> dict:
    require(user, "order.write", "新建交付单")
    asset_ids = payload.get("asset_ids") or []
    if not asset_ids:
        raise ApiError(E_PRECHECK, "请至少选择一台主机", 422, hint="回到第 1 步勾选要交付的主机")
    rows = []
    for asset_id in dict.fromkeys(asset_ids):
        rows.append(assets_svc.raw_asset(asset_id))
    bp_id = payload.get("blueprint_id")
    if not bp_id:
        raise ApiError(E_PRECHECK, "请选择一套蓝图", 422, hint="可以使用平台推荐的默认蓝图")
    bp = bp_svc.get(bp_id)
    env = max((r["environment"] for r in rows), key=policy.rank)

    order = {
        "id": db.next_id("DO"),
        "name": payload.get("name") or f"{policy.ENV_LABEL.get(env, env)}交付 · {len(rows)} 台",
        "environment": env,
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
    for row in rows:
        db.insert("order_assets", {"order_id": order["id"], "asset_id": row["id"]})
    from ..core import audit

    audit.audit(user["username"], "order.created", order["id"],
                detail={"assets": [r["id"] for r in rows], "blueprint": bp["blueprint_id"], "env": env})
    return get(order["id"])


def get(order_id: str) -> dict:
    row = db.query_one(
        "SELECT o.*, (SELECT payload FROM plans p WHERE p.order_id=o.id ORDER BY p.created_at DESC LIMIT 1) AS plan_payload,"
        " (SELECT COUNT(*) FROM order_assets oa WHERE oa.order_id=o.id) AS asset_count"
        " FROM orders o WHERE o.id=? AND o.deleted_at IS NULL",
        (order_id,),
    )
    if not row:
        raise ApiError(E_NOT_FOUND, "交付单不存在", 404, hint="请回到「交付任务」列表确认")
    bp = _safe_bp(row["blueprint_id"])
    row["blueprint_name"] = bp["name"] if bp else row["blueprint_id"]
    data = _public(row)
    data["asset_ids"] = [r["asset_id"] for r in db.query(
        "SELECT asset_id FROM order_assets WHERE order_id=? ORDER BY asset_id", (order_id,))]
    data["assets"] = [_brief(a) for a in assets_svc.list_assets(limit=500) if a["id"] in data["asset_ids"]]
    data["precheck"] = planner.latest_precheck(order_id)
    data["plan"] = planner.latest_plan(order_id)
    data["approval"] = _approval_of(order_id)
    data["task"] = exec_svc.get_task(row["task_id"]) if row["task_id"] and _task_exists(row["task_id"]) else None
    return data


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


def list_orders(status: str | None = None, limit: int = 100) -> list[dict]:
    sql = (
        "SELECT o.*, (SELECT payload FROM plans p WHERE p.order_id=o.id ORDER BY p.created_at DESC LIMIT 1) AS plan_payload,"
        " (SELECT COUNT(*) FROM order_assets oa WHERE oa.order_id=o.id) AS asset_count"
        " FROM orders o WHERE o.deleted_at IS NULL"
    )
    params: list = []
    if status:
        sql += " AND o.status=?"
        params.append(status)
    sql += " ORDER BY o.created_at DESC LIMIT ?"
    params.append(max(1, min(limit, 200)))
    rows = db.query(sql, params)
    out = []
    for row in rows:
        bp = _safe_bp(row["blueprint_id"])
        row["blueprint_name"] = bp["name"] if bp else row["blueprint_id"]
        out.append(_public(row))
    return out


def set_blueprint(order_id: str, blueprint_id: str, user: dict) -> dict:
    require(user, "order.write", "更换蓝图")
    order = _raw(order_id)
    if order["status"] not in ("draft", "prechecked", "planned"):
        raise ApiError(E_CONFLICT, "当前状态不允许更换蓝图", 409, hint="请新建交付单")
    bp = bp_svc.get(blueprint_id)
    db.update("orders", "id", order_id, {
        "blueprint_id": bp["blueprint_id"],
        "blueprint_version": bp["version"],
        "rules_pack_version": bp["rules_pack"],
        "check_only": 1 if bp.get("check_only") else 0,
        "status": "draft",
        "plan_id": None,
        "updated_at": db.utcnow(),
    })
    from ..core import audit

    audit.audit(user["username"], "order.blueprint_changed", order_id,
                detail={"from": order["blueprint_id"], "to": bp["blueprint_id"]})
    return get(order_id)


def run_precheck(order_id: str, user: dict) -> dict:
    require(user, "order.write", "执行体检")
    order = _raw(order_id)
    if order["status"] not in ("draft", "prechecked", "planned"):
        raise ApiError(E_CONFLICT, "当前状态不允许重新体检", 409)
    payload = planner.precheck(order, user["username"])
    db.update("orders", "id", order_id, {"status": "prechecked", "updated_at": db.utcnow()})
    return payload


def make_plan(order_id: str, user: dict) -> dict:
    require(user, "order.write", "生成变更计划")
    order = _raw(order_id)
    if order["status"] not in ("prechecked", "planned", "draft"):
        raise ApiError(E_CONFLICT, "当前状态不允许生成计划", 409)
    plan = planner.build_plan(order, user["username"])
    db.update("orders", "id", order_id, {
        "status": "planned", "plan_id": plan["plan_id"], "updated_at": db.utcnow()
    })
    return plan


def submit(order_id: str, user: dict, note: str | None = None) -> dict:
    require(user, "order.write", "提交审批")
    order = _raw(order_id)
    if order["status"] not in ("planned", "prechecked"):
        raise ApiError(E_CONFLICT, "请先生成变更计划再提交", 409, hint="回到第 3 步生成变更计划")
    plan = planner.latest_plan(order_id)
    if not plan:
        raise ApiError(E_PRECHECK, "还没有变更计划", 422)
    if plan["digest"] != _plan_digest_from_db(plan["plan_id"]):
        raise ApiError(E_CONFLICT, "计划内容已变化，请重新生成计划", 409)

    stats = plan["stats"]
    if stats["changes"] == 0 and stats["forbidden"] == 0 and stats["manual"] == 0:
        db.update("orders", "id", order_id, {"status": "approved", "updated_at": db.utcnow()})
        return get(order_id)

    if not plan["requires_approval"]:
        db.update("orders", "id", order_id, {
            "status": "approved", "approved_by": "auto", "updated_at": db.utcnow()
        })
        from ..core import audit

        audit.audit(user["username"], "order.auto_approved", order_id,
                    detail={"reason": "该环境免审批", "plan": plan["plan_id"]})
        return get(order_id)

    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=APPROVAL_TTL_HOURS)).replace(microsecond=0).isoformat()
    approval_id = db.next_id("AP")
    db.insert("approvals", {
        "id": approval_id,
        "order_id": order_id,
        "plan_id": plan["plan_id"],
        "plan_digest": plan["digest"],
        "requested_by": user["username"],
        "requested_at": db.utcnow(),
        "status": "pending",
        "expires_at": expires,
    })
    db.update("orders", "id", order_id, {
        "status": "pending_approval", "approval_id": approval_id, "updated_at": db.utcnow()
    })
    from ..core import audit

    audit.audit(user["username"], "approval.requested", order_id,
                detail={"approval": approval_id, "plan": plan["plan_id"], "digest": plan["digest"], "note": note})
    return get(order_id)


def decide(approval_id: str, user: dict, decision: str, comment: str | None,
           window_confirmed: bool) -> dict:
    require(user, "approval.decide", "审批")
    row = db.query_one("SELECT * FROM approvals WHERE id=?", (approval_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "审批单不存在", 404)
    if row["status"] != "pending":
        raise ApiError(E_CONFLICT, f"该审批已处理（{row['status']}）", 409)
    if row["expires_at"] and row["expires_at"] <= db.utcnow():
        db.update("approvals", "id", approval_id, {"status": "expired"})
        raise ApiError(E_CONFLICT, "审批已过期，请重新提交", 409)
    if row["requested_by"] == user["username"]:
        raise ApiError(E_FORBIDDEN, "不能审批自己提交的操作（职责分离）", 403,
                       hint="请由其他审批人处理，或切换身份")

    plan = planner.get_plan(row["plan_id"])
    if plan["digest"] != row["plan_digest"] or plan["digest"] != _plan_digest_from_db(plan["plan_id"]):
        raise ApiError(E_CONFLICT, "计划内容已变化，该审批作废", 409, hint="请让申请人重新生成计划")

    if decision not in ("approve", "reject"):
        raise ApiError(E_CONFLICT, "未知审批结论", 400)
    if decision == "approve" and plan["requires_window"] and not window_confirmed:
        raise ApiError(E_WINDOW, "生产变更需要确认在维护窗口内执行", 422,
                       hint="请勾选「确认该操作在维护窗口内」后再通过")

    db.update("approvals", "id", approval_id, {
        "status": "approved" if decision == "approve" else "rejected",
        "approver_id": user["username"],
        "decided_at": db.utcnow(),
        "decision": decision,
        "comment": comment,
        "window_confirmed": 1 if window_confirmed else 0,
    })
    if decision == "approve":
        db.update("orders", "id", row["order_id"], {
            "status": "approved",
            "approved_by": user["username"],
            "window_confirmed": 1 if window_confirmed else 0,
            "updated_at": db.utcnow(),
        })
    else:
        db.update("orders", "id", row["order_id"], {"status": "rejected", "updated_at": db.utcnow()})
    from ..core import audit

    audit.audit(user["username"], f"approval.{decision}d", row["order_id"],
                detail={"approval": approval_id, "comment": comment, "window_confirmed": window_confirmed})
    return get(row["order_id"])


def execute(order_id: str, user: dict, idempotency_key: str | None, inject_failure: bool) -> dict:
    require(user, "task.run", "执行变更")
    order = _raw(order_id)
    if order["status"] not in ("approved", "executed", "failed"):
        raise ApiError(E_CONFLICT, f"当前状态（{STATUS_LABEL.get(order['status'])}）不允许执行", 409,
                       hint="需要先完成审批" if order["status"] == "pending_approval" else None)
    plan = planner.latest_plan(order_id)
    if not plan:
        raise ApiError(E_PRECHECK, "没有可执行的变更计划", 422)
    if plan["requires_window"] and not order["window_confirmed"]:
        raise ApiError(E_WINDOW, "生产变更未确认维护窗口，拒绝执行", 422,
                       hint="请由审批人确认维护窗口后再执行")
    if plan["requires_approval"] and not order["approved_by"]:
        raise ApiError(E_CONFLICT, "计划尚未审批放行", 409)

    result = exec_svc.create_task(order, plan, user["username"], {"inject_failure": bool(inject_failure)},
                                  idempotency_key)
    # 幂等重放不能把已经收敛的单据退回「执行中」——否则重放会覆盖任务的终态，
    # 让本已结束的交付单重新变成不可执行、也不可复验的中间状态。
    if not result.get("idempotent_replay"):
        db.update("orders", "id", order_id, {
            "status": "executing", "task_id": result["task_id"], "updated_at": db.utcnow()
        })
    return {"task": exec_svc.get_task(result["task_id"]), "replay": result.get("idempotent_replay", False)}


def verify(order_id: str, user: dict) -> dict:
    require(user, "order.write", "复验")
    order = _raw(order_id)
    if order["status"] not in ("executed", "failed", "approved", "verified", "executing"):
        raise ApiError(E_CONFLICT, f"当前状态（{STATUS_LABEL.get(order['status'])}）不能复验", 409)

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
    for host_plan in plan["hosts"]:
        if host_plan["status"] == "blocked":
            continue
        row = assets_svc.raw_asset(host_plan["asset_id"])
        host_rules = [rules[c] for c in {i["code"] for i in host_plan["items"]} if c in rules]
        read = ex.read_states(row, host_rules)
        findings = []
        for rule in host_rules:
            value = read.values.get(engine.state_key(rule), "unknown")
            item = engine.evaluate(rule, value)
            plan_item = next((i for i in host_plan["items"] if i["code"] == rule["code"]), None)
            was_executed = (host_plan["asset_id"], rule["code"]) in executed_codes
            item["executed"] = was_executed
            if item["status"] != "compliant":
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

    total = sum(len(h["items"]) for h in plan["hosts"] if h["status"] == "change")
    compliant = 0
    for host_plan in plan["hosts"]:
        if host_plan["status"] != "change":
            continue
        row = assets_svc.raw_asset(host_plan["asset_id"])
        host_rules = [rules[c] for c in {i["code"] for i in host_plan["items"]} if c in rules]
        read = ex.read_states(row, host_rules)
        for rule in host_rules:
            if engine.compare(rule["check"]["kind"], read.values.get(engine.state_key(rule), ""), rule["check"]["expect"]):
                compliant += 1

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

    audit.audit(user["username"], "order.verified", order_id, result=conclusion,
                detail={"summary": payload["summary"]})
    return payload


def cancel(order_id: str, user: dict) -> dict:
    require(user, "order.write", "取消交付单")
    order = _raw(order_id)
    if order["status"] in ("verified", "cancelled"):
        raise ApiError(E_CONFLICT, "该交付单已结束", 409)
    db.update("orders", "id", order_id, {"status": "cancelled", "updated_at": db.utcnow()})
    from ..core import audit

    audit.audit(user["username"], "order.cancelled", order_id)
    return get(order_id)


def list_approvals(user: dict, status: str = "pending") -> list[dict]:
    rows = db.query("SELECT * FROM approvals WHERE status=? ORDER BY requested_at DESC LIMIT 100", (status,))
    out = []
    for row in rows:
        order = db.query_one("SELECT * FROM orders WHERE id=?", (row["order_id"],)) or {}
        plan = planner.latest_plan(row["order_id"]) or {}
        out.append({
            "id": row["id"],
            "order_id": row["order_id"],
            "order_name": order.get("name"),
            "environment": order.get("environment"),
            "environment_label": policy.ENV_LABEL.get(order.get("environment", ""), order.get("environment")),
            "requested_by": row["requested_by"],
            "requested_at": row["requested_at"],
            "expires_at": row["expires_at"],
            "status": row["status"],
            "plan_id": row["plan_id"],
            "plan_digest": row["plan_digest"],
            "risk_level": plan.get("risk_level"),
            "restart_count": (plan.get("stats") or {}).get("restart"),
            "changes": (plan.get("stats") or {}).get("changes"),
            "requires_window": plan.get("requires_window"),
            "self": row["requested_by"] == user["username"],
            "can_decide": (row["requested_by"] != user["username"] and row["status"] == "pending"),
        })
    return out


def _approval_of(order_id: str) -> dict | None:
    row = db.query_one("SELECT * FROM approvals WHERE order_id=? ORDER BY requested_at DESC LIMIT 1", (order_id,))
    return row


def _raw(order_id: str) -> dict:
    row = db.query_one("SELECT * FROM orders WHERE id=? AND deleted_at IS NULL", (order_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "交付单不存在", 404)
    return row


def _plan_digest_from_db(plan_id: str) -> str:
    row = db.query_one("SELECT digest FROM plans WHERE id=?", (plan_id,))
    return row["digest"] if row else ""
