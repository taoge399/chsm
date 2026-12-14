"""预检查与变更计划。

职责边界：
- 预检查只读：探测连通性、读当前配置、判合规，写 baseline_results 与合规快照；
- 计划只描述"当前值 → 目标值、影响、是否重启、能否回滚"，不执行任何写操作；
- 计划是审批对象，也是执行的唯一凭据（approved plan + digest）。计划内容一变，
  digest 就变，已发出的审批自动作废——防止"批的是 A、执行的是 B"。

单机阻塞不影响整批：探测失败/不兼容的主机被隔离为 blocked，其余照常出计划。
"""

from __future__ import annotations

import hashlib
import json

from ..core import db
from ..core.errors import ApiError, E_CONFLICT, E_NOT_FOUND, E_PRECHECK
from ..executors.base import get_executor
from ..rules import engine
from . import assets as assets_svc
from . import blueprints as bp_svc
from . import policy

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_LABEL = {"low": "低", "medium": "中", "high": "高", "critical": "严重"}
ACTION_LABEL = {
    "auto": "自动执行",
    "confirm": "确认后执行",
    "manual": "需人工处理",
    "check": "仅检查",
    "forbidden": "禁止自动执行",
    "compliant": "已合规",
}


def _mode_to_action(mode: str) -> str:
    return mode if mode in ACTION_LABEL else "check"


def precheck(order: dict, actor: str) -> dict:
    due = _order_assets(order)
    if not due:
        raise ApiError(E_PRECHECK, "交付单里没有主机", 422)
    bp = bp_svc.get(order["blueprint_id"])
    pack_version = order.get("rules_pack_version") or bp["rules_pack"]
    rules = bp_svc.resolve_rules(bp, pack_version)
    ex = get_executor()
    hosts: list[dict] = []
    scan_ref = db.next_id("SCAN")

    for asset_id in due:
        row = assets_svc.raw_asset(asset_id)
        blockers: list[str] = []
        warnings: list[str] = []
        probe = ex.probe(row)
        if not probe.reachable:
            blockers.append(probe.detail or "主机不可达")
        if not bp_svc.supports(bp, row):
            blockers.append(f"蓝图不适用于 {row['os_name']}（{row['os_family']}）")
        if row["compat"] == "pending" and not bp.get("check_only"):
            blockers.append(f"{row['os_name']} 兼容性未实机验证，只允许「只读体检」蓝图")
        elif row["compat"] == "pending":
            warnings.append("该发行版兼容性未实机验证，本次仅做只读检查")
        if row["compat"] == "eol":
            msg = f"{row['os_name']} {row['os_version']} 已停止维护（EOL）"
            if order["environment"] == "delivery" and not bp.get("check_only"):
                blockers.append(msg + "，不能作为新交付系统；如需评估请改用只读体检")
            else:
                warnings.append(msg + "，建议纳入迁移计划")
        if row["lifecycle"] == "eol" and row["compat"] != "eol":
            warnings.append(f"{row['os_name']} {row['os_version']} 生命周期已结束")

        states: dict[str, str] = {}
        findings: list[dict] = []
        if probe.reachable:
            read = ex.read_states(dict(row), rules)
            states = read.values
            for rule in rules:
                value = read.values.get(engine.state_key(rule), "unknown")
                item = engine.evaluate(rule, value)
                if read.errors.get(rule["code"]):
                    item["status"] = "unknown"
                    item["current"] = "读取失败：" + read.errors[rule["code"]]
                findings.append(item)
            assets_svc.refresh_compliance(row["id"], pack_version, findings, scan_ref)
            db.update("assets", "id", row["id"], {"status": "online", "updated_at": db.utcnow()})
        else:
            db.update("assets", "id", row["id"], {"status": "offline", "updated_at": db.utcnow()})

        summary = _summarize(findings)
        hosts.append(
            {
                "asset_id": row["id"],
                "hostname": row["hostname"],
                "management_ip": row["management_ip"],
                "os": f"{row['os_name']} {row['os_version']} ({row['arch']})",
                "os_family": row["os_family"],
                "environment": row["environment"],
                "environment_label": policy.ENV_LABEL.get(row["environment"], row["environment"]),
                "compat": row["compat"],
                "lifecycle": row["lifecycle"],
                "reachable": probe.reachable,
                "probe_detail": probe.detail,
                "blockers": blockers,
                "warnings": warnings,
                "status": "blocked" if blockers else "ready",
                "findings": findings,
                "summary": summary,
            }
        )

    blocked = [h for h in hosts if h["status"] == "blocked"]
    if blocked and len(blocked) < len(hosts):
        conclusion = "warn"
    elif blocked:
        conclusion = "blocked"
    else:
        conclusion = "pass" if all(h["summary"]["noncompliant"] == 0 for h in hosts) else "warn"

    payload = {
        "scan_ref": scan_ref,
        "checked_at": db.utcnow(),
        "executor": ex.name,
        "simulated": ex.simulated,
        "blueprint_id": bp["blueprint_id"],
        "blueprint_version": bp["version"],
        "rules_pack_version": pack_version,
        "hosts": hosts,
        "summary": {
            "total": len(hosts),
            "ready": len(hosts) - len(blocked),
            "blocked": len(blocked),
            "noncompliant": sum(h["summary"]["noncompliant"] for h in hosts),
            "conclusion": conclusion,
        },
    }
    db.insert(
        "prechecks",
        {"id": scan_ref, "order_id": order["id"], "payload": json.dumps(payload, ensure_ascii=False),
         "created_at": db.utcnow()},
    )
    from ..core import audit

    audit.audit(
        actor,
        "order.precheck",
        order["id"],
        result="success" if conclusion != "blocked" else "blocked",
        detail={"scan_ref": scan_ref, "ready": payload["summary"]["ready"], "blocked": len(blocked)},
    )
    return payload


def latest_precheck(order_id: str) -> dict | None:
    row = db.query_one("SELECT payload FROM prechecks WHERE order_id=? ORDER BY created_at DESC LIMIT 1", (order_id,))
    return db.dec(row["payload"]) if row else None


def _summarize(findings: list[dict]) -> dict:
    total = len(findings)
    compliant = sum(1 for f in findings if f["status"] == "compliant")
    unknown = sum(1 for f in findings if f["status"] == "unknown")
    return {
        "total": total,
        "compliant": compliant,
        "noncompliant": total - compliant - unknown,
        "unknown": unknown,
        "rate": round(compliant * 100 / total) if total else None,
    }


def build_plan(order: dict, actor: str) -> dict:
    pre = latest_precheck(order["id"])
    if not pre:
        raise ApiError(E_PRECHECK, "还没有做体检，不能生成变更计划", 422, hint="请先执行第 2 步「体检」")
    if pre["blueprint_version"] != order["blueprint_version"]:
        raise ApiError(E_CONFLICT, "蓝图已更新，旧体检结果失效，请重新体检", 409)

    bp = bp_svc.get(order["blueprint_id"])
    rules = {r["code"]: r for r in bp_svc.resolve_rules(bp, pre["rules_pack_version"])}
    hosts: list[dict] = []
    stats = {"hosts": 0, "changes": 0, "automated": 0, "manual": 0, "check_only": 0,
             "forbidden": 0, "compliant": 0, "restart": 0}
    max_sev = 0

    for host in pre["hosts"]:
        if host["status"] == "blocked":
            hosts.append({**{k: host[k] for k in ("asset_id", "hostname", "management_ip", "os",
                                                  "environment", "environment_label")},
                          "status": "blocked", "reason": "；".join(host["blockers"]), "items": []})
            continue
        items = []
        for finding in host["findings"]:
            rule = rules.get(finding["code"], {})
            rem = rule.get("remediate") or {}
            mode = finding["mode"]
            if finding["status"] == "compliant":
                action = "compliant"
                stats["compliant"] += 1
            elif finding["status"] == "unknown":
                # 值未知时不能替客户决定自动修复；但"禁止自动执行""必须人工"是策略
                # 结论，与读数无关，必须照原样显示（否则内核升级会变成"仅检查"）。
                policy_action = _mode_to_action(mode)
                if policy_action in ("forbidden", "manual"):
                    action = policy_action
                    if action == "forbidden":
                        stats["forbidden"] += 1
                    else:
                        stats["manual"] += 1
                    max_sev = max(max_sev, SEV_RANK.get(finding["severity"], 1))
                else:
                    action = "check"
                    stats["check_only"] += 1
            else:
                action = _mode_to_action(mode)
                if action in ("auto", "confirm"):
                    stats["changes"] += 1
                    stats["automated"] += 1
                    max_sev = max(max_sev, SEV_RANK.get(finding["severity"], 1))
                elif action == "manual":
                    stats["manual"] += 1
                    max_sev = max(max_sev, SEV_RANK.get(finding["severity"], 1))
                elif action == "forbidden":
                    stats["forbidden"] += 1
                    max_sev = max(max_sev, SEV_RANK.get(finding["severity"], 1))
                else:
                    stats["check_only"] += 1
            if action in ("auto", "confirm") and finding["requires_restart"]:
                stats["restart"] += 1
            items.append(
                {
                    "code": finding["code"],
                    "name": finding["name"],
                    "category": finding["category"],
                    "category_label": finding["category_label"],
                    "severity": finding["severity"],
                    "current": finding["current"],
                    "target": finding["target"],
                    "value": finding["value"],
                    "expect": finding["expect"],
                    "action": action,
                    "action_label": ACTION_LABEL.get(action, action),
                    "requires_restart": finding["requires_restart"],
                    "rollback": finding["rollback"],
                    "note": finding["note"],
                    "skipped": False,
                }
            )
        stats["hosts"] += 1
        hosts.append(
            {
                "asset_id": host["asset_id"],
                "hostname": host["hostname"],
                "management_ip": host["management_ip"],
                "os": host["os"],
                "environment": host["environment"],
                "environment_label": host["environment_label"],
                "status": "change",
                "reason": "",
                "items": items,
            }
        )

    env_policy = policy.policy_for(order["environment"])
    changes = [i for h in hosts for i in h["items"] if i["action"] in ("auto", "confirm")]
    risk_level = {v: k for k, v in SEV_RANK.items()}.get(max_sev, "low")
    requires_approval = bool(changes) and bool(env_policy["requires_approval"])
    if order["environment"] == "production" and changes:
        requires_approval = True
        risk_level = "high" if SEV_RANK.get(risk_level, 0) < 3 else risk_level

    plan = {
        "plan_id": db.next_id("PL"),
        "order_id": order["id"],
        "created_at": db.utcnow(),
        "scan_ref": pre["scan_ref"],
        "blueprint_id": bp["blueprint_id"],
        "blueprint_name": bp["name"],
        "blueprint_version": bp["version"],
        "rules_pack_version": pre["rules_pack_version"],
        "environment": order["environment"],
        "environment_label": env_policy["label"],
        "executor": pre["executor"],
        "risk_level": risk_level,
        "risk_label": SEV_LABEL.get(risk_level, risk_level),
        "requires_approval": requires_approval,
        "requires_window": bool(env_policy["requires_window"]) and bool(changes),
        "concurrency_limit": env_policy["max_concurrency"],
        "gray_batch": env_policy["gray_batch"],
        "stats": stats,
        "consumed": False,
        "hosts": hosts,
    }
    plan["digest"] = plan_digest(plan)
    db.insert(
        "plans",
        {
            "id": plan["plan_id"],
            "order_id": order["id"],
            "digest": plan["digest"],
            "risk_level": plan["risk_level"],
            "requires_approval": 1 if plan["requires_approval"] else 0,
            "requires_window": 1 if plan["requires_window"] else 0,
            "restart_count": stats["restart"],
            "stats": json.dumps(stats, ensure_ascii=False),
            "payload": json.dumps(plan, ensure_ascii=False),
            "created_at": plan["created_at"],
        },
    )
    from ..core import audit

    audit.audit(actor, "order.plan_built", order["id"],
                detail={"plan_id": plan["plan_id"], "digest": plan["digest"], "changes": stats["changes"]})
    return plan


def plan_digest(plan: dict) -> str:
    body = {
        "plan_id": plan["plan_id"],
        "blueprint": [plan["blueprint_id"], plan["blueprint_version"], plan["rules_pack_version"]],
        "hosts": [
            [h["asset_id"], h["status"],
             [[i["code"], i["expect"], i["action"], bool(i["skipped"])] for i in h["items"]]]
            for h in plan["hosts"]
        ],
    }
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def get_plan(plan_id: str) -> dict:
    row = db.query_one("SELECT * FROM plans WHERE id=?", (plan_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "变更计划不存在", 404)
    return db.dec(row["payload"])


def latest_plan(order_id: str) -> dict | None:
    row = db.query_one("SELECT payload FROM plans WHERE order_id=? ORDER BY created_at DESC LIMIT 1", (order_id,))
    return db.dec(row["payload"]) if row else None


def toggle_item(order_id: str, asset_id: str, code: str, skipped: bool, actor: str) -> dict:
    row = db.query_one("SELECT * FROM plans WHERE order_id=? ORDER BY created_at DESC LIMIT 1", (order_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "还没有变更计划", 404)
    if row["consumed_at"]:
        raise ApiError(E_CONFLICT, "计划已执行过，不能再修改", 409, hint="请重新体检并生成新计划")
    plan = db.dec(row["payload"])
    target = None
    for host in plan["hosts"]:
        if host["asset_id"] != asset_id:
            continue
        for item in host["items"]:
            if item["code"] == code:
                if item["action"] not in ("auto", "confirm"):
                    raise ApiError(E_CONFLICT, f"「{item['name']}」不是可执行的变更项，无法跳过", 409)
                item["skipped"] = bool(skipped)
                target = item
    if target is None:
        raise ApiError(E_NOT_FOUND, "计划中找不到该变更项", 404)
    plan["digest"] = plan_digest(plan)
    plan["stats"]["changes"] = sum(
        1 for h in plan["hosts"] for i in h["items"] if i["action"] in ("auto", "confirm") and not i["skipped"]
    )
    db.execute("UPDATE plans SET digest=?, payload=?, stats=? WHERE id=?",
               (plan["digest"], json.dumps(plan, ensure_ascii=False),
                json.dumps(plan["stats"], ensure_ascii=False), plan["plan_id"]))
    from ..core import audit

    audit.audit(actor, "plan.item_toggled", plan["plan_id"],
                detail={"asset": asset_id, "code": code, "skipped": bool(skipped), "new_digest": plan["digest"]})
    return plan


def _order_assets(order: dict) -> list[str]:
    rows = db.query("SELECT asset_id FROM order_assets WHERE order_id=? ORDER BY asset_id", (order["id"],))
    ids = [r["asset_id"] for r in rows]
    return ids or order.get("asset_ids") or []
