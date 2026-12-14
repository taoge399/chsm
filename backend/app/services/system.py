"""系统自检、仪表盘与运行信息。

自检里的每一项都必须能给出"好/坏"和一句可执行的建议，不允许只显示一个灯。
这是"现场能不能自己排障"的分水岭：客户现场没有开发人员，只有这套自检。
"""

from __future__ import annotations

import shutil

from ..core import audit as audit_mod
from ..core import auth, config, db
from ..core.errors import ApiError, E_NOT_FOUND, E_PARAM
from .. import version
from ..executors.base import get_executor
from ..rules import engine
from . import blueprints as bp_svc
from . import policy


def version_info() -> dict:
    info = version.describe()
    pack = {}
    try:
        pack = bp_svc.rule_pack_status()
    except Exception as exc:  # noqa: BLE001
        pack = {"error": str(exc)}
    patches = db.query("SELECT * FROM applied_patches ORDER BY applied_at DESC LIMIT 20")
    return {
        "platform": info,
        "schema_version": db.schema_version(),
        "executor": {"mode": get_executor().name, "simulated": get_executor().simulated},
        "rules_pack": pack,
        "applied_patches": [
            {"patch_id": p["patch_id"], "kind": p["kind"], "version": p["version"],
             "result": p["result"], "state": p["state"], "applied_at": p["applied_at"]}
            for p in patches
        ],
        "mode": {"demo": config.DEMO, "cookie_secure": config.COOKIE_SECURE},
        "db_path": str(config.DB_PATH),
    }


def self_check() -> dict:
    checks: list[dict] = []

    def add(key: str, label: str, ok: bool | None, detail: str, hint: str = "", severity: str = "warn") -> None:
        checks.append({"key": key, "label": label, "ok": ok, "detail": detail, "hint": hint,
                       "severity": severity if ok is not True else "info"})

    # 1. 数据库可写
    try:
        db.execute("INSERT INTO settings (key, value) VALUES ('self_check_probe', ?) "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (db.utcnow(),))
        add("db", "数据库可读写", True, f"SQLite {db.connect().execute('select sqlite_version()').fetchone()[0]} · schema v{db.schema_version()}")
    except Exception as exc:  # noqa: BLE001
        add("db", "数据库可读写", False, f"写入失败：{exc}", "检查磁盘空间与 var/ 目录权限", "error")

    # 2. 审计链
    try:
        chain = audit_mod.verify()
        add("audit", "审计链完整性", chain["ok"],
            f"{chain['entries']} 条记录，链头 {chain['head'][:12]}…" if chain["ok"] else f"在第 {chain.get('broken_at')} 条断裂",
            "审计链断裂说明数据被外部修改，请导出审计并上报", "error")
    except Exception as exc:  # noqa: BLE001
        add("audit", "审计链完整性", False, f"校验失败：{exc}", "", "error")

    # 3. 规则包
    try:
        status = bp_svc.rule_pack_status()
        ok = not status.get("errors")
        add("rules", "规则包可加载", ok,
            f"生效版本 {status['active']}（{status['rule_count']} 条规则）" if ok
            else "；".join(f"{k}: {v}" for k, v in status["errors"].items()),
            "规则包校验失败会整包拒绝，请修正 rules/packs 下的文件", "error")
    except Exception as exc:  # noqa: BLE001
        add("rules", "规则包可加载", False, f"{exc}", "检查 rules/packs 目录", "error")

    # 4. 蓝图完整性
    try:
        broken = [b["blueprint_id"] for b in map(bp_svc.public_bp, bp_svc.cached_all()) if b.get("error")]
        add("blueprints", "蓝图与规则包匹配", not broken,
            "全部蓝图可解析" if not broken else f"以下蓝图引用了不存在的规则：{', '.join(broken)}",
            "检查蓝图 rule_codes 与规则包版本是否一致", "error")
    except Exception as exc:  # noqa: BLE001
        add("blueprints", "蓝图与规则包匹配", False, str(exc), "", "error")

    # 5. 磁盘
    try:
        usage = shutil.disk_usage(str(config.VAR_DIR))
        free_gb = usage.free / (1024 ** 3)
        add("disk", "数据目录磁盘空间", free_gb >= 2,
            f"剩余 {free_gb:.1f} GB（{config.VAR_DIR}）", "低于 2 GB 时备份与报告可能失败，请清理或扩容")
    except Exception as exc:  # noqa: BLE001
        add("disk", "数据目录磁盘空间", False, str(exc), "", "error")

    # 6. 备份目录可写
    try:
        probe = config.BACKUP_DIR / ".probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        add("backup", "备份目录可写", True, str(config.BACKUP_DIR))
    except Exception as exc:  # noqa: BLE001
        add("backup", "备份目录可写", False, f"{exc}", "备份失败意味着变更无法回滚，必须修复", "error")

    # 7. 版本一致性（三态：git 不可用 / 有 git 但无 tag / 有 tag 比对）
    info = version.describe()
    if not info.get("git"):
        add("version", "版本可交叉校验", None,
            f"VERSION={info['version']}，无法读取 git 信息（无 .git 或未安装 git）",
            "发布包形态下以 VERSION 与发布清单为准；如需提交级追溯请保留 .git")
    elif info["tag"] is None:
        add("version", "版本与 tag 一致", None, f"当前 {info['version']}（提交 {info['commit']}，无 v* tag，属开发态）",
            "正式发布必须打 annotated tag 并让 VERSION 与之相同")
    else:
        add("version", "版本与 tag 一致", info["tag_matches"],
            f"VERSION={info['version']}，tag={info['tag']}，提交 {info['commit']}",
            "两者不一致会导致现场无法判断实际版本", "error")

    # 8. 执行通道
    ex = get_executor()
    if ex.simulated:
        add("executor", "执行通道", None, "仿真执行器：不会连接任何真实主机",
            "生产部署请设置 CHSM_EXECUTOR=ssh，并按联调清单验证")
    else:
        trusted = len(list((config.VAR_DIR / "known_hosts").glob("*.hosts"))) if (config.VAR_DIR / "known_hosts").exists() else 0
        add("executor", "执行通道", True, f"SSH 执行器：已登记 {trusted} 台主机指纹",
            "未登记指纹的主机会被拒绝连接（防中间人）")

    # 9. 待处理事项
    pending = db.query_one("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'")["n"]
    interrupted = db.query_one("SELECT COUNT(*) AS n FROM tasks WHERE status='interrupted'")["n"]
    add("pending", "待处理事项", pending == 0 and interrupted == 0,
        f"{pending} 个待审批，{interrupted} 个中断任务",
        "待审批超过 24 小时会过期；中断任务需要人工确认后重新提交")

    # 10. 演示模式
    add("demo", "演示模式", None if config.DEMO else True,
        "已开启（内置演示账号、drift 演练接口可用）" if config.DEMO else "已关闭",
        "生产环境请设置 CHSM_DEMO=0", "error" if config.DEMO else "info")

    failed = [c for c in checks if c["ok"] is False]
    return {
        "checked_at": db.utcnow(),
        "ok": not failed,
        "errors": len(failed),
        "warnings": len([c for c in checks if c["ok"] is None]),
        "checks": checks,
    }


def activate_rules(pack_version: str, user: dict) -> dict:
    """切换生效的规则包版本。

    规则包是"安全结论的唯一来源"，换版本必须显式、可审计、可回退：
    - 只允许系统管理员操作；
    - 目标包必须已加载且整包校验通过（不允许带病切换）；
    - 写入审计；旧版本数据仍保留在库中，报告可凭冻结版本复现。
    """
    auth.require(user, "system.admin", "切换规则包")
    pack_version = (pack_version or "").strip()
    packs = {p["pack_version"]: p for p in engine.sync_packs()}
    if not packs:
        raise ApiError(E_PARAM, "没有可用的规则包", 500, hint="先检查 rules/packs 目录")
    if pack_version not in packs:
        raise ApiError(E_NOT_FOUND, f"规则包不存在：{pack_version}", 404,
                       hint=f"可选：{', '.join(sorted(packs))}；新包放到 rules/packs 下后点「重新加载」")
    errs = engine.validate_pack(packs[pack_version])
    if errs:
        raise ApiError(E_PARAM, "目标规则包校验未通过，拒绝切换：" + "；".join(errs), 422)

    before = engine.active_pack()["pack_version"]
    db.set_setting("active_rules_pack", pack_version)
    bp_svc.invalidate()
    audit_mod.audit(user["username"], "system.rules_activated", pack_version,
                    detail={"from": before, "to": pack_version})
    return {"from": before, "to": pack_version, "status": bp_svc.rule_pack_status()}


def dashboard() -> dict:
    assets = db.query("SELECT * FROM assets WHERE deleted_at IS NULL")
    compliance = {r["asset_id"]: r for r in db.query("SELECT * FROM asset_compliance")}
    env_count: dict[str, int] = {}
    provider_count: dict[str, int] = {}
    os_count: dict[str, int] = {}
    for a in assets:
        env_count[a["environment"]] = env_count.get(a["environment"], 0) + 1
        provider_count[a["provider"]] = provider_count.get(a["provider"], 0) + 1
        key = f"{a['os_name']} {a['os_version']}"
        os_count[key] = os_count.get(key, 0) + 1

    total = len(assets)
    rated = [c for c in compliance.values() if c["total"]]
    avg = round(sum(c["compliant"] * 100 / c["total"] for c in rated) / len(rated)) if rated else None
    noncompliant = sum(c["noncompliant"] for c in rated)

    risky = []
    for a in assets:
        c = compliance.get(a["id"])
        if c and c["noncompliant"]:
            risky.append({
                "asset_id": a["id"], "hostname": a["hostname"], "environment": a["environment"],
                "environment_label": policy.ENV_LABEL.get(a["environment"], a["environment"]),
                "noncompliant": c["noncompliant"], "rate": round(c["compliant"] * 100 / c["total"]) if c["total"] else None,
            })
    risky.sort(key=lambda x: (-x["noncompliant"], x["hostname"]))

    tasks = db.query("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status")
    orders = db.query("SELECT status, COUNT(*) AS n FROM orders GROUP BY status")
    return {
        "assets": {
            "total": total,
            "by_environment": [{"key": k, "label": policy.ENV_LABEL.get(k, k), "count": v} for k, v in sorted(env_count.items())],
            "by_provider": [{"key": k, "label": policy.PROVIDER_LABEL.get(k, k), "count": v} for k, v in sorted(provider_count.items())],
            "by_os": [{"key": k, "count": v} for k, v in sorted(os_count.items(), key=lambda x: -x[1])],
            "online": sum(1 for a in assets if a["status"] == "online"),
            "offline": sum(1 for a in assets if a["status"] == "offline"),
            "unverified_compat": sum(1 for a in assets if a["compat"] == "pending"),
            "eol": sum(1 for a in assets if a["lifecycle"] == "eol"),
        },
        "security": {
            "compliance_rate": avg,
            "noncompliant_items": noncompliant,
            "rated_hosts": len(rated),
            "top_risk": risky[:5],
        },
        "tasks": {row["status"]: row["n"] for row in tasks},
        "orders": {row["status"]: row["n"] for row in orders},
        "pending_approvals": db.query_one("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'")["n"],
        "recent_activity": audit_mod.tail(12),
        "executor": {"mode": get_executor().name, "simulated": get_executor().simulated},
        "rules_pack": engine.active_pack().get("pack_version"),
        "users": auth.list_users(),
    }


def audit_export(limit: int = 500) -> dict:
    rows = audit_mod.tail(limit)
    rows.reverse()
    chain = audit_mod.verify()
    return {"chain": chain, "entries": rows}
