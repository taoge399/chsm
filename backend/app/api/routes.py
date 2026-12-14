"""HTTP 路由：只做鉴权、参数校验、调用服务、统一响应。

所有能改客户主机的操作都不在这里直接执行——它们只创建"计划 + 审批 + 任务"。
这是"调接口也绕不过生产保护"的落点。
"""

from __future__ import annotations

from ..core import auth, config, db
from ..core.errors import ApiError, E_CONFLICT, E_PARAM
from ..core.http import route
from ..rules import engine
from ..services import assets as assets_svc
from ..services import blueprints as bp_svc
from ..services import execution as exec_svc
from ..services import orders as orders_svc
from ..services import planner, reports, system

# ---------------------------------------------------------------- 认证


def _cookie(value: str | None) -> str:
    if value is None:
        return f"{config.COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    attrs = f"{config.COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={config.SESSION_TTL_HOURS * 3600}"
    return attrs + ("; Secure" if config.COOKIE_SECURE else "")


@route("POST", r"/api/v1/auth/login")
def login(ctx):
    body = ctx["body"]
    result = auth.login(body.get("username", ""), body.get("password", ""), ctx["ip"],
                        ctx["headers"].get("user-agent"))
    from ..core import audit

    audit.audit(result["user"]["username"], "auth.login", "session", detail={"ip": ctx["ip"]})
    return {**result, "__cookie__": _cookie(result["token"])}


@route("POST", r"/api/v1/auth/logout")
def logout(ctx):
    auth.logout(ctx["token"])
    from ..core import audit

    audit.audit(ctx["user"]["username"], "auth.logout", "session")
    return {"code": 0, "message": "success", "data": None, "request_id": ctx["rid"], "__cookie__": _cookie(None)}


@route("GET", r"/api/v1/auth/me")
def me(ctx):
    # 回传 CSRF 令牌供前端双提交校验；它只在同源、已认证的响应里出现
    data = {**auth.public_user(ctx["user"]), "csrf": ctx["session"]["csrf"]}
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/auth/password")
def change_password(ctx):
    body = ctx["body"]
    auth.change_password(ctx["user"], body.get("old_password", ""), body.get("new_password", ""))
    from ..core import audit

    audit.audit(ctx["user"]["username"], "auth.password_changed", "user")
    return {"code": 0, "message": "success", "data": {"relogin": True}, "request_id": ctx["rid"],
            "__cookie__": _cookie(None)}


@route("GET", r"/api/v1/users")
def users(ctx):
    auth.require(ctx["user"], "system.admin", "查看用户")
    return {"code": 0, "message": "success", "data": auth.list_users(), "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 系统


@route("GET", r"/api/v1/health/version")
def health(ctx):
    return {"code": 0, "message": "success", "data": system.version_info(), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/system/self-check")
def self_check(ctx):
    auth.require(ctx["user"], "system.admin", "系统自检")
    return {"code": 0, "message": "success", "data": system.self_check(), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/system/dashboard")
def dashboard(ctx):
    auth.require(ctx["user"], "asset.read", "查看工作台")
    return {"code": 0, "message": "success", "data": system.dashboard(), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/system/audit")
def audit_list(ctx):
    auth.require(ctx["user"], "audit.read", "查看审计日志")
    limit = int(ctx["query"].get("limit") or 100)
    return {"code": 0, "message": "success", "data": system.audit_export(limit), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/system/reload-rules")
def reload_rules(ctx):
    auth.require(ctx["user"], "system.admin", "重新加载规则包")
    engine.sync_packs()
    bp_svc.invalidate()
    from ..core import audit

    audit.audit(ctx["user"]["username"], "system.rules_reloaded", None)
    return {"code": 0, "message": "success", "data": bp_svc.rule_pack_status(), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/system/activate-rules")
def activate_rules(ctx):
    pack_version = (ctx["body"] or {}).get("pack_version")
    return {"code": 0, "message": "success",
            "data": system.activate_rules(pack_version, ctx["user"]), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/rules")
def rules(ctx):
    auth.require(ctx["user"], "asset.read", "查看规则库")
    pack = engine.active_pack()
    data = []
    for rule in engine.pack_rules(pack["pack_version"]):
        mode = (rule.get("remediate") or {}).get("mode", "check")
        data.append({
            "code": rule["code"],
            "name": rule["name"],
            "category": rule["category"],
            "category_label": rule.get("category_label", rule["category"]),
            "severity": rule["severity"],
            "applies_to": rule["applies_to"],
            "kind": rule["check"]["kind"],
            "mode": mode,
            "target": engine.display_target(rule),
            "requires_restart": bool((rule.get("remediate") or {}).get("requires_restart")),
            "rollback": (rule.get("remediate") or {}).get("rollback", "none"),
            "note": (rule.get("remediate") or {}).get("note", ""),
            "rationale": rule.get("rationale", ""),
        })
    return {"code": 0, "message": "success",
            "data": {"pack": bp_svc.rule_pack_status(), "rules": data,
                     "executor": system.version_info()["executor"]},
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 资产


@route("GET", r"/api/v1/assets")
def assets(ctx):
    auth.require(ctx["user"], "asset.read", "查看主机")
    q = ctx["query"]
    data = assets_svc.list_assets(
        environment=q.get("environment"), provider=q.get("provider"), os_family=q.get("os_family"),
        keyword=q.get("keyword"), status=q.get("status"),
    )
    for item in data:
        item["recommended_blueprint"] = bp_svc.recommend({"compat": item["compat"], "environment": item["environment"]})
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/import")
def asset_import(ctx):
    auth.require(ctx["user"], "asset.write", "批量导入")
    text = ctx["body"].get("csv") or ""
    if not text.strip():
        raise ApiError(E_PARAM, "没有可导入的内容", 422, hint="请上传 CSV 文件或粘贴表格内容")
    result = assets_svc.import_assets(text, ctx["user"]["username"])
    for row in db.query("SELECT id FROM assets WHERE deleted_at IS NULL"):
        try:
            assets_svc.init_states(row["id"])
        except ApiError:
            pass
    return {"code": 0, "message": "success", "data": result, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/import/template")
def asset_template(ctx):
    csv_text = (
        "hostname,management_ip,business_ip,provider,environment,os_family,os_name,os_version,arch,"
        "credential_ref,ssh_port,business,owner\n"
        "demo-host-01,10.0.0.11,,ctyun,delivery,rhel,Rocky Linux,9.4,x86_64,root,22,示例业务,张伟\n"
    )
    return {"__raw__": True, "body": csv_text.encode("utf-8-sig"), "content_type": "text/csv; charset=utf-8",
            "filename": "chsm-assets-template.csv"}


@route("POST", r"/api/v1/assets")
def asset_create(ctx):
    data = assets_svc.create_asset(ctx["body"], ctx["user"]["username"])
    assets_svc.init_states(data["id"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)")
def asset_detail(ctx, asset_id: str):
    auth.require(ctx["user"], "asset.read", "查看主机")
    return {"code": 0, "message": "success", "data": assets_svc.host_detail(asset_id), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)")
def asset_update(ctx, asset_id: str):
    data = assets_svc.update_asset(asset_id, ctx["body"], ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("DELETE", r"/api/v1/assets/(?P<asset_id>[^/]+)")
def asset_delete(ctx, asset_id: str):
    assets_svc.delete_asset(asset_id, ctx["user"])
    return {"code": 0, "message": "success", "data": None, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/test")
def asset_test(ctx, asset_id: str):
    return {"code": 0, "message": "success", "data": assets_svc.test_connection(asset_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/trust-host")
def asset_trust(ctx, asset_id: str):
    return {"code": 0, "message": "success", "data": assets_svc.trust_host(asset_id, ctx["user"]),
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 蓝图


@route("GET", r"/api/v1/blueprints")
def blueprints(ctx):
    auth.require(ctx["user"], "asset.read", "查看蓝图")
    data = [bp_svc.public_bp(bp) for bp in bp_svc.cached_all()]
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 交付单


@route("GET", r"/api/v1/orders")
def orders_list(ctx):
    auth.require(ctx["user"], "asset.read", "查看交付单")
    return {"code": 0, "message": "success",
            "data": orders_svc.list_orders(ctx["query"].get("status")), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders")
def order_create(ctx):
    return {"code": 0, "message": "success", "data": orders_svc.create(ctx["user"], ctx["body"]),
            "request_id": ctx["rid"]}


@route("GET", r"/api/v1/orders/(?P<order_id>[^/]+)")
def order_detail(ctx, order_id: str):
    auth.require(ctx["user"], "asset.read", "查看交付单")
    return {"code": 0, "message": "success", "data": orders_svc.get(order_id), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/blueprint")
def order_blueprint(ctx, order_id: str):
    bp_id = ctx["body"].get("blueprint_id")
    if not bp_id:
        raise ApiError(E_PARAM, "缺少 blueprint_id", 422)
    return {"code": 0, "message": "success", "data": orders_svc.set_blueprint(order_id, bp_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/precheck")
def order_precheck(ctx, order_id: str):
    return {"code": 0, "message": "success", "data": orders_svc.run_precheck(order_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/plan")
def order_plan(ctx, order_id: str):
    return {"code": 0, "message": "success", "data": orders_svc.make_plan(order_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/plan/toggle")
def order_plan_toggle(ctx, order_id: str):
    auth.require(ctx["user"], "order.write", "调整变更项")
    body = ctx["body"]
    for field in ("asset_id", "code"):
        if not body.get(field):
            raise ApiError(E_PARAM, f"缺少 {field}", 422)
    plan = planner.toggle_item(order_id, body["asset_id"], body["code"], bool(body.get("skipped")),
                               ctx["user"]["username"])
    return {"code": 0, "message": "success", "data": plan, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/submit")
def order_submit(ctx, order_id: str):
    return {"code": 0, "message": "success",
            "data": orders_svc.submit(order_id, ctx["user"], ctx["body"].get("note")), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/execute")
def order_execute(ctx, order_id: str):
    key = ctx["headers"].get("idempotency-key")
    data = orders_svc.execute(order_id, ctx["user"], key, bool(ctx["body"].get("inject_failure")))
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/verify")
def order_verify(ctx, order_id: str):
    return {"code": 0, "message": "success", "data": orders_svc.verify(order_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/orders/(?P<order_id>[^/]+)/cancel")
def order_cancel(ctx, order_id: str):
    return {"code": 0, "message": "success", "data": orders_svc.cancel(order_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("GET", r"/api/v1/orders/(?P<order_id>[^/]+)/report")
def order_report(ctx, order_id: str):
    auth.require(ctx["user"], "report.read", "生成报告")
    fmt = (ctx["query"].get("format") or "json").lower()
    data = reports.build(order_id, ctx["user"]["username"])
    if fmt == "md":
        return {"__raw__": True, "body": data["markdown"].encode("utf-8"),
                "content_type": "text/markdown; charset=utf-8", "filename": f"{data['report_no']}.md"}
    if fmt == "html":
        with open(data["html_file"], "rb") as fh:
            body = fh.read()
        return {"__raw__": True, "body": body, "content_type": "text/html; charset=utf-8",
                "filename": f"{data['report_no']}.html"}
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 审批


@route("GET", r"/api/v1/approvals")
def approvals(ctx):
    auth.require(ctx["user"], "asset.read", "查看审批")
    status = ctx["query"].get("status") or "pending"
    return {"code": 0, "message": "success", "data": orders_svc.list_approvals(ctx["user"], status),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/approvals/(?P<approval_id>[^/]+)/decide")
def approval_decide(ctx, approval_id: str):
    body = ctx["body"]
    data = orders_svc.decide(approval_id, ctx["user"], body.get("decision", ""),
                             body.get("comment"), bool(body.get("window_confirmed")))
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 任务


@route("GET", r"/api/v1/tasks")
def tasks(ctx):
    auth.require(ctx["user"], "asset.read", "查看任务")
    return {"code": 0, "message": "success", "data": exec_svc.list_tasks(), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/tasks/(?P<task_id>[^/]+)")
def task_detail(ctx, task_id: str):
    auth.require(ctx["user"], "asset.read", "查看任务")
    return {"code": 0, "message": "success", "data": exec_svc.get_task(task_id), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/tasks/(?P<task_id>[^/]+)/stop")
def task_stop(ctx, task_id: str):
    auth.require(ctx["user"], "task.stop", "急停任务")
    return {"code": 0, "message": "success", "data": exec_svc.stop_task(task_id, ctx["user"]["username"]),
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 演示


@route("POST", r"/api/v1/demo/drift")
def demo_drift(ctx):
    if not config.DEMO:
        raise ApiError(E_CONFLICT, "演示模式已关闭", 409)
    body = ctx["body"]
    data = assets_svc.drift(body.get("asset_id"), int(body.get("count") or 3), ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/demo/reset")
def demo_reset(ctx):
    if not config.DEMO:
        raise ApiError(E_CONFLICT, "演示模式已关闭", 409)
    auth.require(ctx["user"], "system.admin", "重置演示数据")
    for table in ("task_steps", "task_hosts", "tasks", "approvals", "plans", "prechecks",
                  "order_assets", "orders", "idempotency", "asset_compliance"):
        db.execute(f"DELETE FROM {table}")
    reset_states = bool(ctx["body"].get("reset_states", True))
    for row in db.query("SELECT id FROM assets WHERE deleted_at IS NULL"):
        try:
            assets_svc.init_states(row["id"], reset=reset_states)
        except ApiError:
            pass
    from ..core import audit

    audit.audit(ctx["user"]["username"], "demo.reset", None, detail={"note": "清空业务数据，保留审计"})
    return {"code": 0, "message": "success", "data": {"reset": True}, "request_id": ctx["rid"]}
