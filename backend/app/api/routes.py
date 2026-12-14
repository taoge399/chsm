"""HTTP 路由层：只做鉴权、参数校验、调用服务、统一响应。

所有写操作都不直接改目标主机/云资源——它们只创建"计划 + 审批 + 任务"，
这是"API 直调不能绕过生产保护"的落点。
"""

from __future__ import annotations

import json
from typing import Any

from ..core.router import ApiError, E_CONFLICT, E_NEED_APPROVAL, E_NOT_FOUND, E_PRECHECK, E_BUSY, route, guarded
from ..core.security import login as do_login, logout as do_logout, public_user, require, user_by_token, USERS, can
from ..core.state import STORE, now_iso, new_id
from ..seed import ENV_LABEL, ENV_POLICY
from ..services import blueprints as bps
from ..services import execution, planner, reports
from .. import version as ver

ENV_RANK = {"test": 1, "delivery": 2, "staging": 3, "production": 4}


# ---------------------------------------------------------------- helpers

def _user(ctx) -> dict:
    return ctx["user"]


def _order(order_id: str) -> dict:
    order = STORE.data["orders"].get(order_id)
    if not order:
        raise ApiError(E_NOT_FOUND, "交付单不存在或已被删除", 404)
    return order


def _public_order(order: dict) -> dict:
    plan = order.get("plan") or {}
    return {
        "id": order["id"],
        "name": order["name"],
        "status": order["status"],
        "environment": order["environment"],
        "environment_label": ENV_LABEL.get(order["environment"], order["environment"]),
        "asset_count": len(order["asset_ids"]),
        "blueprint_id": order["blueprint_id"],
        "blueprint_name": order["blueprint_name"],
        "check_only": order.get("check_only", False),
        "created_by_display": order["created_by_display"],
        "approved_by_display": order.get("approved_by_display"),
        "created_at": order["created_at"],
        "risk_level": plan.get("risk_level"),
        "requires_approval": plan.get("requires_approval"),
        "task_id": order.get("task_id"),
        "approval_id": order.get("approval_id"),
        "verify_conclusion": (order.get("verify") or {}).get("conclusion"),
    }


def _task_public(task: dict) -> dict:
    return task


# ---------------------------------------------------------------- auth

@route("POST", r"/api/v1/auth/login")
@guarded
def auth_login(ctx, **kw):
    body = ctx["body"]
    result = do_login(body.get("username", ""), body.get("password", ""))
    STORE.audit(result["user"]["username"], "auth.login", "session", {"role": result["user"]["role"]}, ctx["rid"])
    STORE.save()
    return {"code": 0, "message": "success", "data": result, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/auth/logout")
@guarded
def auth_logout(ctx, **kw):
    do_logout(ctx["token"])
    return {"code": 0, "message": "success", "data": None, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/auth/me")
@guarded
def auth_me(ctx, **kw):
    return {"code": 0, "message": "success", "data": public_user(_user(ctx)), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/demo/users")
@guarded
def demo_users(ctx, **kw):
    return {
        "code": 0,
        "message": "success",
        "data": [public_user(u) for u in USERS.values()],
        "request_id": ctx["rid"],
    }


# ---------------------------------------------------------------- assets

@route("GET", r"/api/v1/assets")
@guarded
def list_assets(ctx, **kw):
    require(_user(ctx), "asset.read")
    items = []
    for a in STORE.data["assets"]:
        policy = ENV_POLICY.get(a["environment"], {})
        items.append(
            {
                **a,
                "environment_label": ENV_LABEL.get(a["environment"], a["environment"]),
                "readonly_protected": policy.get("readonly_default", False),
                "recommended_blueprint": bps.recommend(a),
            }
        )
    return {"code": 0, "message": "success", "data": items, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)")
@guarded
def get_asset(ctx, asset_id: str):
    require(_user(ctx), "asset.read")
    for a in STORE.data["assets"]:
        if a["id"] == asset_id:
            return {"code": 0, "message": "success", "data": a, "request_id": ctx["rid"]}
    raise ApiError(E_NOT_FOUND, "主机不存在", 404)


# ---------------------------------------------------------------- blueprints

@route("GET", r"/api/v1/blueprints")
@guarded
def list_blueprints(ctx, **kw):
    require(_user(ctx), "asset.read")
    data = []
    for bp in bps.load_all():
        pub = bps.public_bp(bp)
        pub["items"] = [
            {"code": i["code"], "name": i["name"], "risk": i["risk"], "action": i["action"]}
            for i in bp["items"]
        ]
        data.append(pub)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- delivery orders

@route("GET", r"/api/v1/delivery-orders")
@guarded
def list_orders(ctx, **kw):
    require(_user(ctx), "asset.read")
    orders = sorted(STORE.data["orders"].values(), key=lambda o: o["created_at"], reverse=True)
    return {
        "code": 0,
        "message": "success",
        "data": [_public_order(o) for o in orders],
        "request_id": ctx["rid"],
    }


@route("POST", r"/api/v1/delivery-orders")
@guarded
def create_order(ctx, **kw):
    user = _user(ctx)
    require(user, "order.write")
    body = ctx["body"]
    asset_ids = body.get("asset_ids") or []
    if not asset_ids:
        raise ApiError(E_PRECHECK, "请至少选择一台主机", 422)
    blueprint_id = body.get("blueprint_id")
    if not blueprint_id:
        raise ApiError(E_PRECHECK, "请选择一套蓝图（可先用平台推荐）", 422)
    try:
        bp = bps.get(blueprint_id)
    except KeyError:
        raise ApiError(E_NOT_FOUND, "蓝图不存在", 404)

    env = max(
        (next((a["environment"] for a in STORE.data["assets"] if a["id"] == aid), "test") for aid in asset_ids),
        key=lambda e: ENV_RANK.get(e, 0),
    )
    with STORE.lock:
        order = {
            "id": new_id("DO", STORE.next_seq("order")),
            "name": body.get("name") or f"{ENV_LABEL.get(env, env)}交付 · {len(asset_ids)} 台",
            "asset_ids": asset_ids,
            "blueprint_id": bp["blueprint_id"],
            "blueprint_name": bp["name"],
            "blueprint_version": bp["version"],
            "check_only": bool(bp.get("check_only")),
            "environment": env,
            "status": "draft",
            "created_by": user["username"],
            "created_by_display": user["display"],
            "approved_by": None,
            "approved_by_display": None,
            "window_confirmed": False,
            "precheck": None,
            "plan": None,
            "approval_id": None,
            "task_id": None,
            "verify": None,
            "report_no": None,
            "created_at": now_iso(),
            "updated_at": now_iso(),
        }
        STORE.data["orders"][order["id"]] = order
        STORE.audit(user["username"], "order.create", order["id"],
                    {"assets": asset_ids, "blueprint": bp["blueprint_id"], "env": env}, ctx["rid"])
        STORE.save()
    return {"code": 0, "message": "success", "data": _public_order(order), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)")
@guarded
def get_order(ctx, order_id: str):
    require(_user(ctx), "asset.read")
    order = _order(order_id)
    plan = order.get("plan")
    task = STORE.data["tasks"].get(order["task_id"]) if order.get("task_id") else None
    approval = STORE.data["approvals"].get(order["approval_id"]) if order.get("approval_id") else None
    return {
        "code": 0,
        "message": "success",
        "data": {
            **_public_order(order),
            "precheck": order.get("precheck"),
            "plan": plan,
            "plan_digest": planner.plan_digest(plan) if plan else None,
            "approval": approval,
            "task": task,
            "verify": order.get("verify"),
            "window_confirmed": order.get("window_confirmed"),
            "report_no": order.get("report_no"),
        },
        "request_id": ctx["rid"],
    }


@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/precheck")
@guarded
def order_precheck(ctx, order_id: str):
    user = _user(ctx)
    require(user, "order.write")
    order = _order(order_id)
    if order["status"] in ("executing", "executed", "completed"):
        raise ApiError(E_CONFLICT, "该交付单已进入执行阶段，不能重复体检", 409)
    result = planner.precheck(order)
    order["precheck"] = result
    order["status"] = "blocked" if result["summary"]["conclusion"] == "blocked" else "prechecked"
    order["updated_at"] = now_iso()
    STORE.audit(user["username"], "order.precheck", order_id, result["summary"], ctx["rid"])
    STORE.save()
    return {"code": 0, "message": "success", "data": result, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/plan")
@guarded
def order_plan(ctx, order_id: str):
    user = _user(ctx)
    require(user, "order.write")
    order = _order(order_id)
    if not order.get("precheck"):
        raise ApiError(E_PRECHECK, "请先完成体检，再生成变更计划", 422)
    if order["status"] in ("pending_approval", "approved", "executing", "executed", "completed"):
        raise ApiError(E_CONFLICT, "该交付单已提交审批，如需修改请新建交付单", 409)
    plan = planner.build_plan(order)
    plan["digest"] = planner.plan_digest(plan)
    order["plan"] = plan
    order["status"] = "planned"
    order["updated_at"] = now_iso()
    STORE.data["plans"][plan["plan_id"]] = plan
    STORE.audit(user["username"], "order.plan", order_id, {"plan": plan["plan_id"], "digest": plan["digest"],
                                                           "stats": plan["stats"]}, ctx["rid"])
    STORE.save()
    return {"code": 0, "message": "success", "data": plan, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/plan/toggle")
@guarded
def toggle_item(ctx, order_id: str):
    """规则级控制：允许逐条跳过，不允许只能整体执行。"""
    user = _user(ctx)
    require(user, "order.write")
    order = _order(order_id)
    plan = order.get("plan")
    if not plan:
        raise ApiError(E_PRECHECK, "请先生成变更计划", 422)
    if order["status"] in ("pending_approval", "approved", "executing", "executed", "completed"):
        raise ApiError(E_CONFLICT, "计划已提交审批，不能再修改", 409)
    body = ctx["body"]
    code = body.get("code")
    asset_id = body.get("asset_id")
    for host in plan["hosts"]:
        if host["asset_id"] != asset_id:
            continue
        for item in host["items"]:
            if item["code"] == code:
                if item["action"] in ("forbidden", "compliant"):
                    raise ApiError(E_CONFLICT, "该项不可调整（禁止项或已合规）", 409)
                item["skipped"] = bool(body.get("skipped"))
                plan["digest"] = planner.plan_digest(plan)
                order["updated_at"] = now_iso()
                STORE.audit(user["username"], "order.plan_toggle", order_id,
                            {"asset": asset_id, "code": code, "skipped": item["skipped"]}, ctx["rid"])
                STORE.save()
                return {"code": 0, "message": "success", "data": plan, "request_id": ctx["rid"]}
    raise ApiError(E_NOT_FOUND, "计划中未找到该规则项", 404)


@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/blueprint")
@guarded
def change_blueprint(ctx, order_id: str):
    """草稿阶段允许换蓝图；换蓝图必须重新体检，避免用旧结论套新标准。"""
    user = _user(ctx)
    require(user, "order.write")
    order = _order(order_id)
    if order["status"] in ("pending_approval", "approved", "executing", "executed", "completed"):
        raise ApiError(E_CONFLICT, "该交付单已提交审批，不能更换蓝图", 409)
    try:
        bp = bps.get(ctx["body"].get("blueprint_id") or "")
    except KeyError:
        raise ApiError(E_NOT_FOUND, "蓝图不存在", 404)
    order.update(
        {
            "blueprint_id": bp["blueprint_id"],
            "blueprint_name": bp["name"],
            "blueprint_version": bp["version"],
            "check_only": bool(bp.get("check_only")),
            "precheck": None,
            "plan": None,
            "status": "draft",
            "updated_at": now_iso(),
        }
    )
    STORE.audit(user["username"], "order.change_blueprint", order_id,
                {"blueprint": bp["blueprint_id"], "version": bp["version"]}, ctx["rid"])
    STORE.save()
    return {"code": 0, "message": "已切换蓝图，需重新体检", "data": _public_order(order), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/submit")
@guarded
def submit_approval(ctx, order_id: str):
    user = _user(ctx)
    require(user, "order.write")
    order = _order(order_id)
    plan = order.get("plan")
    if not plan:
        raise ApiError(E_PRECHECK, "请先生成变更计划", 422)
    if order["status"] in ("pending_approval", "approved"):
        raise ApiError(E_CONFLICT, "该计划已提交审批", 409)

    if not plan["requires_approval"]:
        order["status"] = "approved"
        order["window_confirmed"] = True
        order["approved_by"] = "system"
        order["approved_by_display"] = "系统自动（非生产环境，策略免审批）"
        order["updated_at"] = now_iso()
        STORE.audit(user["username"], "order.auto_approved", order_id, {"reason": "env policy"}, ctx["rid"])
        STORE.save()
        return {"code": 0, "message": "非生产环境，策略免审批，已直接放行", "data": _public_order(order),
                "request_id": ctx["rid"]}

    with STORE.lock:
        approval = {
            "id": new_id("AP", STORE.next_seq("approval")),
            "order_id": order_id,
            "plan_id": plan["plan_id"],
            "plan_digest": plan["digest"],
            "status": "pending",
            "requested_by": user["username"],
            "requested_by_display": user["display"],
            "decided_by": None,
            "decided_by_display": None,
            "comment": None,
            "window_confirmed": False,
            "created_at": now_iso(),
            "decided_at": None,
        }
        STORE.data["approvals"][approval["id"]] = approval
        order["approval_id"] = approval["id"]
        order["status"] = "pending_approval"
        order["updated_at"] = now_iso()
        STORE.audit(user["username"], "approval.request", approval["id"],
                    {"order": order_id, "plan_digest": plan["digest"], "risk": plan["risk_level"]}, ctx["rid"])
        STORE.save()
    return {"code": 0, "message": "已提交审批", "data": {"order": _public_order(order), "approval": approval},
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- approvals

@route("GET", r"/api/v1/approvals")
@guarded
def list_approvals(ctx, **kw):
    require(_user(ctx), "asset.read")
    items = sorted(STORE.data["approvals"].values(), key=lambda a: a["created_at"], reverse=True)
    out = []
    for a in items:
        order = STORE.data["orders"].get(a["order_id"], {})
        plan = order.get("plan") or {}
        out.append(
            {
                **a,
                "order_name": order.get("name"),
                "environment_label": ENV_LABEL.get(order.get("environment", ""), ""),
                "risk_level": plan.get("risk_level"),
                "hosts": [h["hostname"] for h in plan.get("hosts", [])],
                "stats": plan.get("stats"),
                "restart_count": plan.get("restart_count"),
            }
        )
    return {"code": 0, "message": "success", "data": out, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/approvals/(?P<approval_id>[^/]+)/decide")
@guarded
def decide_approval(ctx, approval_id: str):
    user = _user(ctx)
    require(user, "approval.decide")
    approval = STORE.data["approvals"].get(approval_id)
    if not approval:
        raise ApiError(E_NOT_FOUND, "审批单不存在", 404)
    if approval["status"] != "pending":
        raise ApiError(E_CONFLICT, "该审批单已处理，不能重复审批", 409)
    # 职责分离：申请人不得审批自己的交付单
    if approval["requested_by"] == user["username"]:
        raise ApiError(E_NEED_APPROVAL, "申请人不能审批自己提交的交付单，请由其他审批人处理", 403)

    body = ctx["body"]
    decision = body.get("decision")
    if decision not in ("approve", "reject"):
        raise ApiError(E_PRECHECK, "审批结论必须是 approve 或 reject", 422)

    order = _order(approval["order_id"])
    plan = order.get("plan") or {}
    if decision == "approve" and plan.get("requires_window") and not body.get("window_confirmed"):
        raise ApiError(E_PRECHECK, "生产环境必须在维护窗口内执行，请确认窗口后再批准", 422)

    approval["status"] = "approved" if decision == "approve" else "rejected"
    approval["decided_by"] = user["username"]
    approval["decided_by_display"] = user["display"]
    approval["comment"] = (body.get("comment") or "").strip() or None
    approval["window_confirmed"] = bool(body.get("window_confirmed"))
    approval["decided_at"] = now_iso()
    if decision == "approve":
        order["status"] = "approved"
        order["approved_by"] = user["username"]
        order["approved_by_display"] = user["display"]
        order["window_confirmed"] = bool(body.get("window_confirmed"))
    else:
        order["status"] = "rejected"
    order["updated_at"] = now_iso()
    STORE.audit(user["username"], f"approval.{approval['status']}", approval_id,
                {"order": order["id"], "comment": approval["comment"],
                 "window_confirmed": approval["window_confirmed"]}, ctx["rid"])
    STORE.save()
    return {"code": 0, "message": "审批已处理", "data": {"approval": approval, "order": _public_order(order)},
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- execute / verify / report

@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/execute")
@guarded
def execute_order(ctx, order_id: str):
    user = _user(ctx)
    require(user, "task.run")
    order = _order(order_id)
    plan = order.get("plan")
    if not plan:
        raise ApiError(E_PRECHECK, "没有变更计划，不能执行", 422)
    if planner.plan_digest(plan) != plan.get("digest"):
        raise ApiError(E_CONFLICT, "计划内容与审批时的指纹不一致，请重新生成计划并审批", 409)

    if plan["requires_approval"]:
        approval = STORE.data["approvals"].get(order.get("approval_id") or "")
        if not approval or approval["status"] != "approved":
            raise ApiError(E_NEED_APPROVAL, "该计划需要审批通过后才能执行（当前未通过审批）", 403)
        if approval["plan_digest"] != plan.get("digest"):
            raise ApiError(E_CONFLICT, "审批针对的计划已变更，请重新提交审批", 409)

    policy = ENV_POLICY.get(order["environment"], {})
    if policy.get("requires_window") and not order.get("window_confirmed"):
        raise ApiError(E_PRECHECK, "生产环境未确认维护窗口，禁止执行", 422)

    running = [t for t in STORE.data["tasks"].values() if t["status"] == "running" and t["environment"] == order["environment"]]
    if len(running) >= int(policy.get("max_concurrency", 2)):
        raise ApiError(E_BUSY, f"{ENV_LABEL.get(order['environment'])}并发已达上限（{policy.get('max_concurrency')}），请等待当前批次结束", 429)

    idem = ctx["headers"].get("idempotency-key")
    if idem:
        for t in STORE.data["tasks"].values():
            if t.get("idempotency_key") == idem:
                return {"code": 0, "message": "重复提交已识别，返回原任务", "data": {"task": t, "replay": True},
                        "request_id": ctx["rid"]}

    if plan.get("consumed"):
        raise ApiError(E_CONFLICT, "该计划已执行并消费，如需再次执行请重新体检生成新计划", 409)

    inject = bool(ctx["body"].get("inject_failure"))
    plan["consumed"] = True
    plan["consumed_at"] = now_iso()
    task = execution.create_task(order, plan, user["username"], inject, idem)
    order["task_id"] = task["id"]
    order["status"] = "executing"
    order["updated_at"] = now_iso()
    STORE.audit(user["username"], "order.execute", order_id,
                {"task": task["id"], "plan": plan["plan_id"], "inject_failure": inject,
                 "approved_by": order.get("approved_by_display")}, ctx["rid"])
    STORE.save()
    execution.start_task(task["id"], order, plan, inject)
    return {"code": 0, "message": "任务已下发", "data": {"task": task}, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/tasks")
@guarded
def list_tasks(ctx, **kw):
    require(_user(ctx), "asset.read")
    tasks = sorted(STORE.data["tasks"].values(), key=lambda t: t["created_at"], reverse=True)
    return {"code": 0, "message": "success", "data": tasks, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/tasks/(?P<task_id>[^/]+)")
@guarded
def get_task(ctx, task_id: str):
    require(_user(ctx), "asset.read")
    task = STORE.data["tasks"].get(task_id)
    if not task:
        raise ApiError(E_NOT_FOUND, "任务不存在", 404)
    return {"code": 0, "message": "success", "data": task, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/tasks/(?P<task_id>[^/]+)/stop")
@guarded
def stop_task(ctx, task_id: str):
    user = _user(ctx)
    require(user, "task.stop")
    try:
        task = execution.stop_task(task_id, user["username"])
    except KeyError:
        raise ApiError(E_NOT_FOUND, "任务不存在", 404)
    return {"code": 0, "message": "急停已下发", "data": task, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/verify")
@guarded
def verify_order(ctx, order_id: str):
    user = _user(ctx)
    require(user, "order.write")
    order = _order(order_id)
    task = STORE.data["tasks"].get(order.get("task_id") or "")
    if not task or task["status"] not in ("success", "partial", "failed", "stopped"):
        raise ApiError(E_CONFLICT, "任务尚未结束，不能复验", 409)
    result = reports.verify(order, order["plan"], task)
    order["verify"] = result
    order["status"] = "completed" if result["conclusion"] in ("pass", "pass_with_risk") else "blocked"
    order["report_no"] = "RPT-" + order["id"].split("-")[-1] + "-" + now_iso()[2:10].replace("-", "")
    order["updated_at"] = now_iso()
    STORE.audit(user["username"], "order.verify", order_id, result["summary"], ctx["rid"])
    STORE.save()
    return {"code": 0, "message": "复验完成", "data": {"verify": result, "report_no": order["report_no"]},
            "request_id": ctx["rid"]}


@route("GET", r"/api/v1/delivery-orders/(?P<order_id>[^/]+)/report")
@guarded
def order_report(ctx, order_id: str):
    require(_user(ctx), "report.read")
    order = _order(order_id)
    if not order.get("verify"):
        raise ApiError(E_CONFLICT, "尚未复验，不能生成签字报告", 409)
    task = STORE.data["tasks"].get(order.get("task_id") or "")
    fmt = (ctx["query"].get("format") or "md").lower()
    if fmt == "html":
        html = reports.to_html(order, order["plan"], task, order["verify"])
        return {
            "__raw__": True,
            "body": html.encode("utf-8"),
            "content_type": "text/html; charset=utf-8",
        }
    md = reports.to_markdown(order, order["plan"], task, order["verify"])
    return {
        "__raw__": True,
        "body": md.encode("utf-8"),
        "content_type": "text/markdown; charset=utf-8",
        "filename": f"{order.get('report_no') or order['id']}.md",
    }


# ---------------------------------------------------------------- system

@route("GET", r"/api/v1/health/version")
@guarded
def health_version(ctx, **kw):
    return {
        "code": 0,
        "message": "success",
        "data": {
            "objects": ver.OBJECTS,
            "platform": ver.PLATFORM_VERSION,
            "channel": ver.PLATFORM_CHANNEL,
            "build": ver.BUILD,
            "applied_patches": [],
            "available_updates": [],
            "gates": ver.GATES,
            "note": "原型阶段：未接入介质仓库，无可用补丁。自检不显示任何未验证的升级能力。",
        },
        "request_id": ctx["rid"],
    }


@route("GET", r"/api/v1/audit-logs")
@guarded
def audit_logs(ctx, **kw):
    require(_user(ctx), "audit.read")
    return {"code": 0, "message": "success", "data": STORE.data["audit"][-200:], "request_id": ctx["rid"]}


@route("GET", r"/api/v1/audit-logs/verify")
@guarded
def audit_verify(ctx, **kw):
    require(_user(ctx), "audit.read")
    result = STORE.verify_audit_chain()
    return {"code": 0, "message": "success", "data": result, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/dashboard")
@guarded
def dashboard(ctx, **kw):
    require(_user(ctx), "asset.read")
    assets = STORE.data["assets"]
    orders = list(STORE.data["orders"].values())
    approvals = [a for a in STORE.data["approvals"].values() if a["status"] == "pending"]
    env_count: dict[str, int] = {}
    os_count: dict[str, int] = {}
    for a in assets:
        env_count[a["environment"]] = env_count.get(a["environment"], 0) + 1
        os_count[a["os_name"]] = os_count.get(a["os_name"], 0) + 1
    return {
        "code": 0,
        "message": "success",
        "data": {
            "assets": len(assets),
            "env_count": [{"key": k, "label": ENV_LABEL.get(k, k), "count": v} for k, v in env_count.items()],
            "os_count": [{"key": k, "count": v} for k, v in sorted(os_count.items(), key=lambda x: -x[1])],
            "orders_total": len(orders),
            "orders_pending_approval": len([o for o in orders if o["status"] == "pending_approval"]),
            "orders_completed": len([o for o in orders if o["status"] == "completed"]),
            "approvals_pending": len(approvals),
            "tasks_running": len([t for t in STORE.data["tasks"].values() if t["status"] == "running"]),
            "recent_orders": [_public_order(o) for o in sorted(orders, key=lambda o: o["created_at"], reverse=True)[:5]],
            "recent_audit": STORE.data["audit"][-8:],
        },
        "request_id": ctx["rid"],
    }


@route("POST", r"/api/v1/demo/reset")
@guarded
def demo_reset(ctx, **kw):
    require(_user(ctx), "system.admin")
    from ..seed import ASSETS
    with STORE.lock:
        STORE.data["orders"] = {}
        STORE.data["plans"] = {}
        STORE.data["tasks"] = {}
        STORE.data["approvals"] = {}
        STORE.data["audit"] = []
        STORE.data["counters"] = {}
        STORE.data["assets"] = [dict(a) for a in ASSETS]
        STORE.audit(_user(ctx)["username"], "demo.reset", "all")
        STORE.save()
    return {"code": 0, "message": "演示数据已重置", "data": None, "request_id": ctx["rid"]}
