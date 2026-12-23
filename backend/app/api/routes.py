"""HTTP 路由：只做鉴权、参数校验、调用服务、统一响应。

内部版：体检/修复/复验直接针对主机发起，不再有交付单、审批、职责分离。
"""

from __future__ import annotations

from ..core import auth, config, db
from ..core.errors import ApiError, E_CONFLICT, E_PARAM
from ..core.http import route
from ..rules import engine
from ..services import assets as assets_svc
from ..services import appscan as appscan_svc
from ..services import blueprints as bp_svc
from ..services import check_progress
from ..services import ctyun as ctyun_svc
from ..services import execution as exec_svc
from ..services import orders as orders_svc
from ..services import reports, system
from ..services import scripts as scripts_svc
from ..services import vulnscan as vuln_svc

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


def _int_arg(value, name: str, default: int, lo: int, hi: int) -> int:
    if value in (None, ""):
        return default
    try:
        num = int(str(value).strip())
    except (TypeError, ValueError):
        raise ApiError(E_PARAM, f"参数 {name} 必须是整数", 422)
    if num < lo or num > hi:
        raise ApiError(E_PARAM, f"参数 {name} 超出范围（{lo}-{hi}）", 422)
    return num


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
    auth.require(ctx["user"], "audit.read", "查看操作日志")
    limit = _int_arg(ctx["query"].get("limit"), "limit", 100, 1, 5000)
    return {"code": 0, "message": "success", "data": system.audit_export(limit), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/system/reload-rules")
def reload_rules(ctx):
    auth.require(ctx["user"], "system.admin", "重新加载规则包")
    engine.sync_packs()
    bp_svc.invalidate()
    from ..core import audit

    audit.audit(ctx["user"]["username"], "system.rules_reloaded", None)
    return {"code": 0, "message": "success", "data": bp_svc.rule_pack_status(), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/rules")
def rules(ctx):
    auth.require(ctx["user"], "asset.read", "查看规则库")
    pack = engine.active_pack()
    catalog = engine.pack_catalog(pack["pack_version"])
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
            "standards": engine.format_standards(rule.get("standards"), catalog),
            "standard_refs": rule.get("standards") or [],
        })
    return {"code": 0, "message": "success",
            "data": {"pack": bp_svc.rule_pack_status(), "rules": data,
                     "standards": [{"id": s["id"], "name": s.get("name"), "short": s.get("short") or s.get("name")}
                                   for s in catalog.values()],
                     "executor": system.version_info()["executor"]},
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 天翼云只读关联与云资源检查


@route("GET", r"/api/v1/cloud/ctyun")
def ctyun_config(ctx):
    auth.require(ctx["user"], "asset.read", "查看天翼云只读配置")
    return {"code": 0, "message": "success", "data": ctyun_svc.public_config(), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/cloud/ctyun")
def ctyun_config_save(ctx):
    auth.require(ctx["user"], "system.admin", "保存天翼云只读凭据")
    data = ctyun_svc.save_config(ctx["body"] or {}, ctx["user"]["username"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/cloud/ctyun/test")
def ctyun_config_test(ctx):
    auth.require(ctx["user"], "system.admin", "测试天翼云只读凭据")
    data = ctyun_svc.test_connection(ctx["body"] or {})
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/cloud/ctyun/instances")
def ctyun_instances(ctx):
    auth.require(ctx["user"], "asset.read", "查询天翼云云主机实例")
    data = ctyun_svc.list_instances_public()
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/cloud/ctyun/sync-hosts")
def ctyun_sync_hosts(ctx):
    auth.require(ctx["user"], "asset.write", "识别天翼云云主机")
    body = ctx["body"] or {}
    region_ids = body.get("region_ids") if isinstance(body.get("region_ids"), list) else None
    data = ctyun_svc.sync_hosts(ctx["user"]["username"], body, region_ids=region_ids)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/cloud/ctyun/scan")
def ctyun_scan(ctx):
    auth.require(ctx["user"], "asset.read", "天翼云 VPC 与安全组只读检查")
    body = ctx["body"] or {}
    region_ids = body.get("region_ids") if isinstance(body.get("region_ids"), list) else None
    data = ctyun_svc.scan_resources(region_ids=region_ids)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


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
        item["recommended_blueprint"] = bp_svc.recommend(item)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/import")
def asset_import(ctx):
    auth.require(ctx["user"], "asset.write", "批量导入")
    text = ctx["body"].get("csv")
    if text is None:
        text = ""
    if not isinstance(text, str):
        raise ApiError(E_PARAM, "csv 必须是字符串", 422, hint="请上传 CSV 文件或粘贴表格内容")
    if not text.strip():
        raise ApiError(E_PARAM, "没有可导入的内容", 422, hint="请上传 CSV 文件或粘贴表格内容")
    result = assets_svc.import_assets(text, ctx["user"])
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
        "web-host-01,10.0.0.11,,public_cloud,delivery,rhel,Rocky Linux,9.4,x86_64,root,22,业务系统,运维管理员\n"
    )
    return {"__raw__": True, "body": csv_text.encode("utf-8-sig"), "content_type": "text/csv; charset=utf-8",
            "filename": "chsm-assets-template.csv"}


@route("POST", r"/api/v1/assets")
def asset_create(ctx):
    auth.require(ctx["user"], "asset.write", "新增主机")
    data = assets_svc.create_asset(ctx["body"], ctx["user"])
    assets_svc.init_states(data["id"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/probe")
def asset_probe(ctx):
    auth.require(ctx["user"], "asset.write", "探测主机")
    data = assets_svc.probe_new_host(ctx["body"] or {}, ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/quick")
def asset_quick_add(ctx):
    auth.require(ctx["user"], "asset.write", "新增主机")
    data = assets_svc.quick_add_host(ctx["body"] or {}, ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)/edit-form")
def asset_edit_form(ctx, asset_id: str):
    auth.require(ctx["user"], "asset.write", "编辑主机")
    return {"code": 0, "message": "success", "data": assets_svc.edit_form(asset_id, ctx["user"]),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/probe")
def asset_edit_probe(ctx, asset_id: str):
    data = assets_svc.probe_edit_host(asset_id, ctx["body"] or {}, ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/reconnect")
def asset_reconnect(ctx, asset_id: str):
    data = assets_svc.reconnect_asset(asset_id, ctx["body"] or {}, ctx["user"])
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
    body = ctx["body"] or {}
    confirm = bool(body.get("confirm"))
    fingerprint = body.get("fingerprint")
    if fingerprint is not None and not isinstance(fingerprint, str):
        raise ApiError(E_PARAM, "fingerprint 必须是字符串", 422)
    return {"code": 0, "message": "success",
            "data": assets_svc.trust_host(asset_id, ctx["user"], confirm=confirm, fingerprint=fingerprint),
            "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)/cloud-check")
def asset_cloud_check(ctx, asset_id: str):
    auth.require(ctx["user"], "asset.read", "查看主机天翼云云资源只读检查")
    data = ctyun_svc.asset_cloud_check(asset_id)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/cloud/bind")
def asset_cloud_bind(ctx, asset_id: str):
    auth.require(ctx["user"], "asset.write", "关联天翼云云主机")
    data = ctyun_svc.bind_asset(asset_id, ctx["body"] or {}, ctx["user"]["username"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/cloud/unbind")
def asset_cloud_unbind(ctx, asset_id: str):
    auth.require(ctx["user"], "asset.write", "解除天翼云云主机关联")
    data = ctyun_svc.unbind_asset(asset_id, ctx["user"]["username"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 体检 / 修复 / 复验


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)/state")
def asset_state(ctx, asset_id: str):
    auth.require(ctx["user"], "asset.read", "查看体检状态")
    return {"code": 0, "message": "success", "data": orders_svc.asset_state(asset_id),
            "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)/check/progress")
def asset_check_progress(ctx, asset_id: str):
    auth.require(ctx["user"], "order.write", "查看体检进度")
    data = check_progress.get(asset_id) or {
        "asset_id": asset_id, "running": False, "stage": "idle", "message": "",
        "done": 0, "total": 0, "percent": 0, "elapsed": 0, "error": None,
    }
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/check")
def asset_check(ctx, asset_id: str):
    bp_id = (ctx["body"] or {}).get("blueprint_id")
    if bp_id is not None and not isinstance(bp_id, str):
        raise ApiError(E_PARAM, "blueprint_id 必须是字符串", 422)
    data = orders_svc.check(asset_id, ctx["user"], bp_id)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/fix")
def asset_fix(ctx, asset_id: str):
    body = ctx["body"] or {}
    run_id = body.get("run_id")
    if run_id is not None and not isinstance(run_id, str):
        raise ApiError(E_PARAM, "run_id 必须是字符串", 422)
    if run_id:
        run = orders_svc.get(run_id)
        if asset_id not in run.get("asset_ids", []):
            raise ApiError(E_PARAM, "运行记录与主机不匹配", 422)
        target_id = run_id
    else:
        row = orders_svc.latest_run(asset_id)
        if not row:
            raise ApiError(E_CONFLICT, "请先体检", 409)
        target_id = row["id"]
    codes = body.get("codes")
    if codes is not None and not isinstance(codes, list):
        raise ApiError(E_PARAM, "codes 必须是检查项编号数组", 422)
    key = ctx["headers"].get("idempotency-key")
    data = orders_svc.fix(target_id, ctx["user"], codes, key)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)/verify/progress")
def asset_verify_progress(ctx, asset_id: str):
    auth.require(ctx["user"], "order.write", "查看复验进度")
    data = check_progress.get(asset_id, key=f"verify:{asset_id}") or {
        "asset_id": asset_id, "running": False, "stage": "idle", "message": "",
        "done": 0, "total": 0, "percent": 0, "elapsed": 0, "error": None,
    }
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/assets/(?P<asset_id>[^/]+)/verify")
def asset_verify(ctx, asset_id: str):
    run_id = (ctx["body"] or {}).get("run_id")
    if run_id is not None and not isinstance(run_id, str):
        raise ApiError(E_PARAM, "run_id 必须是字符串", 422)
    if run_id:
        run = orders_svc.get(run_id)
        if asset_id not in run.get("asset_ids", []):
            raise ApiError(E_PARAM, "运行记录与主机不匹配", 422)
        target_id = run_id
    else:
        row = orders_svc.latest_run(asset_id)
        if not row:
            raise ApiError(E_CONFLICT, "请先体检", 409)
        target_id = row["id"]
    data = orders_svc.verify(target_id, ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/assets/(?P<asset_id>[^/]+)/report")
def asset_report(ctx, asset_id: str):
    auth.require(ctx["user"], "report.read", "生成报告")
    # 先解析目标运行：显式 run_id 优先校验归属（避免拿别的主机的运行出报告），
    # 未指定时才回退到该主机最近一次运行。
    run_id = ctx["query"].get("run_id")
    if run_id:
        run = orders_svc.get(run_id)
        if asset_id not in run.get("asset_ids", []):
            raise ApiError(E_PARAM, "运行记录与主机不匹配", 422)
    else:
        row = orders_svc.latest_run(asset_id)
        if not row:
            raise ApiError(E_CONFLICT, "请先体检", 409)
        run_id = row["id"]
    fmt = (ctx["query"].get("format") or "json").lower()
    data = reports.build(run_id, ctx["user"]["username"])
    if fmt == "md":
        return {"__raw__": True, "body": data["markdown"].encode("utf-8"),
                "content_type": "text/markdown; charset=utf-8", "filename": f"{data['report_no']}.md"}
    if fmt == "html":
        with open(data["html_file"], "rb") as fh:
            body = fh.read()
        return {"__raw__": True, "body": body, "content_type": "text/html; charset=utf-8",
                "filename": f"{data['report_no']}.html"}
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 蓝图


@route("GET", r"/api/v1/blueprints")
def blueprints(ctx):
    auth.require(ctx["user"], "asset.read", "查看蓝图")
    data = [bp_svc.public_bp(bp) for bp in bp_svc.cached_all()]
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


# ---------------------------------------------------------------- 批量体检


@route("GET", r"/api/v1/checks/progress")
def batch_check_progress(ctx):
    auth.require(ctx["user"], "order.write", "查看体检进度")
    ids = [x for x in (ctx["query"].get("ids") or "").split(",") if x][:50]
    items = [p for p in (check_progress.get(i) for i in ids) if p]
    return {"code": 0, "message": "success", "data": {"items": items}, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/checks")
def batch_check(ctx):
    """一次体检多台主机（每台各自生成一次运行记录，单台失败互不影响）。"""
    body = ctx["body"] or {}
    bp_id = body.get("blueprint_id")
    if bp_id is not None and not isinstance(bp_id, str):
        raise ApiError(E_PARAM, "blueprint_id 必须是字符串", 422)
    data = orders_svc.batch_check(body.get("asset_ids"), ctx["user"], (bp_id or "").strip() or None)
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 脚本部署


@route("GET", r"/api/v1/scripts")
def script_list(ctx):
    auth.require(ctx["user"], "asset.read", "查看脚本")
    return {"code": 0, "message": "success", "data": scripts_svc.list_scripts(), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/scripts")
def script_create(ctx):
    data = scripts_svc.create_script(ctx["body"] or {}, ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/scripts/(?P<script_id>[^/]+)")
def script_detail(ctx, script_id: str):
    auth.require(ctx["user"], "asset.read", "查看脚本")
    return {"code": 0, "message": "success", "data": scripts_svc.get_script(script_id),
            "request_id": ctx["rid"]}


@route("POST", r"/api/v1/scripts/(?P<script_id>[^/]+)")
def script_update(ctx, script_id: str):
    data = scripts_svc.update_script(script_id, ctx["body"] or {}, ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("DELETE", r"/api/v1/scripts/(?P<script_id>[^/]+)")
def script_delete(ctx, script_id: str):
    scripts_svc.delete_script(script_id, ctx["user"])
    return {"code": 0, "message": "success", "data": None, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/scripts/(?P<script_id>[^/]+)/run")
def script_run(ctx, script_id: str):
    body = ctx["body"] or {}
    data = scripts_svc.run_script(script_id, body.get("asset_ids"), body.get("args", ""), ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/script-runs")
def script_runs(ctx):
    auth.require(ctx["user"], "asset.read", "查看脚本执行记录")
    limit = _int_arg(ctx["query"].get("limit"), "limit", 20, 1, 100)
    return {"code": 0, "message": "success", "data": scripts_svc.list_runs(limit), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/script-runs/(?P<run_id>[^/]+)")
def script_run_detail(ctx, run_id: str):
    auth.require(ctx["user"], "asset.read", "查看脚本执行记录")
    return {"code": 0, "message": "success", "data": scripts_svc.get_run(run_id), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/script-runs/(?P<run_id>[^/]+)/stop")
def script_run_stop(ctx, run_id: str):
    return {"code": 0, "message": "success", "data": scripts_svc.stop_run(run_id, ctx["user"]),
            "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 漏洞扫描


@route("GET", r"/api/v1/vuln/db")
def vuln_db(ctx):
    auth.require(ctx["user"], "asset.read", "查看漏洞特征库")
    return {"code": 0, "message": "success", "data": vuln_svc.db_info(), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/vuln/sync")
def vuln_sync(ctx):
    data = vuln_svc.start_sync(ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/vuln/scan")
def vuln_scan(ctx):
    body = ctx["body"] or {}
    data = vuln_svc.scan(body.get("asset_ids"), ctx["user"])
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("GET", r"/api/v1/vuln/scans")
def vuln_scans(ctx):
    auth.require(ctx["user"], "asset.read", "查看漏洞扫描记录")
    limit = _int_arg(ctx["query"].get("limit"), "limit", 20, 1, 100)
    return {"code": 0, "message": "success", "data": vuln_svc.list_scans(limit), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/vuln/scans/(?P<scan_id>[^/]+)")
def vuln_scan_detail(ctx, scan_id: str):
    auth.require(ctx["user"], "asset.read", "查看漏洞扫描结果")
    return {"code": 0, "message": "success", "data": vuln_svc.get_scan(scan_id), "request_id": ctx["rid"]}


# ---------------------------------------------------------------- 应用漏洞扫描（公网暴露面）


@route("GET", r"/api/v1/appscan/meta")
def appscan_meta(ctx):
    auth.require(ctx["user"], "asset.read", "查看应用漏洞规则")
    return {"code": 0, "message": "success", "data": appscan_svc.meta(), "request_id": ctx["rid"]}


@route("POST", r"/api/v1/appscan/scan")
def appscan_scan(ctx):
    body = ctx["body"] or {}
    data = appscan_svc.scan(body.get("asset_ids"), ctx["user"], target_mode=body.get("target_mode"),
                            ports=body.get("ports"), deep=body.get("deep"))
    return {"code": 0, "message": "success", "data": data, "request_id": ctx["rid"]}


@route("POST", r"/api/v1/appscan/sync")
def appscan_sync(ctx):
    return {"code": 0, "message": "success", "data": appscan_svc.start_sync(ctx["user"]),
            "request_id": ctx["rid"]}


@route("GET", r"/api/v1/appscan/scans")
def appscan_scans(ctx):
    auth.require(ctx["user"], "asset.read", "查看应用漏洞扫描记录")
    limit = _int_arg(ctx["query"].get("limit"), "limit", 20, 1, 100)
    return {"code": 0, "message": "success", "data": appscan_svc.list_scans(limit), "request_id": ctx["rid"]}


@route("GET", r"/api/v1/appscan/scans/(?P<scan_id>[^/]+)")
def appscan_scan_detail(ctx, scan_id: str):
    auth.require(ctx["user"], "asset.read", "查看应用漏洞扫描结果")
    return {"code": 0, "message": "success", "data": appscan_svc.get_scan(scan_id), "request_id": ctx["rid"]}
