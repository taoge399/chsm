"""预检查与变更计划的生成。

设计要点（对应 CONSTRAINTS 底座）：
- 检查优先：没有预检查结论不允许生成计划；
- 计划只描述"当前值 → 目标值 → 影响 → 能否回滚"，不执行任何写操作；
- 计划是审批对象，也是执行前置条件的唯一凭据（approved_plan_id）；
- 单机可被隔离（blocked），不允许一台主机的阻塞拖垮整批。
"""

from __future__ import annotations

import hashlib
import json
import zlib

from ..core.state import now_iso, new_id, STORE
from ..seed import ENV_LABEL, ENV_POLICY
from . import blueprints as bps

RISK_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
RISK_LABEL = {"low": "低", "medium": "中", "high": "高", "critical": "严重"}
ACTION_LABEL = {
    "auto": "自动执行",
    "confirm": "需确认",
    "manual": "人工处理",
    "check": "仅检查",
    "forbidden": "禁止自动执行",
}


def find_asset(asset_id: str) -> dict:
    for a in STORE.data["assets"]:
        if a["id"] == asset_id:
            return a
    return {}


def precheck(order: dict) -> dict:
    """模拟连通性 + 系统识别 + 兼容性判定。"""
    bp = bps.get(order["blueprint_id"])
    hosts = []
    for asset_id in order["asset_ids"]:
        asset = find_asset(asset_id)
        if not asset:
            continue
        blockers: list[str] = []
        warnings: list[str] = []

        if asset["status"] != "online":
            blockers.append("主机不可达（SSH 连接失败），请检查网络与凭据")
        if not bps.supports(bp, asset):
            blockers.append(f"当前蓝图不适配 {asset['os_name']}（{asset['os_family']}）")
        if asset.get("compat") == "pending":
            if bp.get("check_only"):
                warnings.append("该发行版兼容性未实机验证，已降级为只读检查")
            else:
                blockers.append(
                    f"{asset['os_name']} 兼容性未通过实机验证，只允许只读检查（请改用「仅检查」蓝图）"
                )
        if asset.get("lifecycle") == "eol":
            msg = f"{asset['os_name']} {asset['os_version']} 已停止维护（EOL），不建议作为新交付系统"
            if order["environment"] == "delivery" and not bp.get("check_only"):
                blockers.append(msg + "，如需继续请改用「仅检查」蓝图")
            else:
                warnings.append(msg)

        policy = ENV_POLICY.get(order["environment"], {})
        if policy.get("requires_window") and not bp.get("check_only"):
            warnings.append("生产环境修复需在维护窗口内执行，并至少 1 台灰度")

        hosts.append(
            {
                "asset_id": asset["id"],
                "hostname": asset["hostname"],
                "management_ip": asset["management_ip"],
                "os_detected": f"{asset['os_name']} {asset['os_version']} ({asset['arch']})",
                "environment": asset["environment"],
                "environment_label": ENV_LABEL.get(asset["environment"], asset["environment"]),
                "reachable": asset["status"] == "online",
                "compat": asset.get("compat"),
                "lifecycle": asset.get("lifecycle"),
                "blockers": blockers,
                "warnings": warnings,
                "status": "blocked" if blockers else "ready",
            }
        )

    blocked = [h for h in hosts if h["status"] == "blocked"]
    conclusion = "blocked" if blocked and len(blocked) == len(hosts) else ("warn" if blocked or any(h["warnings"] for h in hosts) else "pass")
    return {
        "checked_at": now_iso(),
        "blueprint_id": bp["blueprint_id"],
        "blueprint_version": bp["version"],
        "hosts": hosts,
        "summary": {
            "total": len(hosts),
            "ready": len(hosts) - len(blocked),
            "blocked": len(blocked),
            "conclusion": conclusion,
        },
    }


def build_plan(order: dict) -> dict:
    bp = bps.get(order["blueprint_id"])
    hosts = []
    total_change = total_compliant = total_check = total_forbidden = total_manual = restart_count = 0
    max_risk = 0

    for asset_id in order["asset_ids"]:
        asset = find_asset(asset_id)
        if not asset:
            continue
        check = next((h for h in order.get("precheck", {}).get("hosts", []) if h["asset_id"] == asset_id), None)
        if check and check["status"] == "blocked":
            hosts.append(
                {
                    "asset_id": asset["id"],
                    "hostname": asset["hostname"],
                    "management_ip": asset["management_ip"],
                    "os": f"{asset['os_name']} {asset['os_version']}",
                    "environment": asset["environment"],
                    "environment_label": ENV_LABEL.get(asset["environment"], asset["environment"]),
                    "status": "blocked",
                    "reason": "；".join(check["blockers"]),
                    "items": [],
                }
            )
            continue

        items = []
        for item in bp["items"]:
            cur = bps.current_value(item, asset)
            if cur.get("compliant"):
                items.append(
                    {
                        "code": item["code"],
                        "name": item["name"],
                        "category": item["category"],
                        "current": cur["current"],
                        "target": item["target"],
                        "risk": item["risk"],
                        "risk_label": RISK_LABEL[item["risk"]],
                        "action": "compliant",
                        "action_label": "已合规",
                        "requires_restart": item["requires_restart"],
                        "rollback": item["rollback"],
                        "note": item["note"],
                        "skipped": False,
                    }
                )
                total_compliant += 1
                continue

            action = item["action"]
            if action == "check":
                total_check += 1
            elif action == "forbidden":
                total_forbidden += 1
                max_risk = max(max_risk, RISK_ORDER[item["risk"]])
            else:
                total_change += 1
                if action == "manual":
                    total_manual += 1
                if item["requires_restart"]:
                    restart_count += 1
                max_risk = max(max_risk, RISK_ORDER[item["risk"]])
            items.append(
                {
                    "code": item["code"],
                    "name": item["name"],
                    "category": item["category"],
                    "current": cur["current"],
                    "target": item["target"],
                    "risk": item["risk"],
                    "risk_label": RISK_LABEL[item["risk"]],
                    "action": action,
                    "action_label": ACTION_LABEL[action],
                    "requires_restart": item["requires_restart"],
                    "rollback": item["rollback"],
                    "note": item["note"],
                    "skipped": False,
                }
            )

        hosts.append(
            {
                "asset_id": asset["id"],
                "hostname": asset["hostname"],
                "management_ip": asset["management_ip"],
                "os": f"{asset['os_name']} {asset['os_version']}",
                "environment": asset["environment"],
                "environment_label": ENV_LABEL.get(asset["environment"], asset["environment"]),
                "status": "change",
                "reason": "",
                "items": items,
            }
        )

    policy = ENV_POLICY.get(order["environment"], {})
    changes = [i for h in hosts for i in h["items"] if i["action"] in ("auto", "confirm", "manual")]
    requires_approval = bool(changes) and bool(policy.get("requires_approval"))
    if order["environment"] == "production" and changes:
        requires_approval = True
        max_risk = max(max_risk, RISK_ORDER["high"])

    snapshot_seed = json.dumps(
        [[h["asset_id"], [(i["code"], i["current"]) for i in h["items"]]] for h in hosts],
        ensure_ascii=False,
        sort_keys=True,
    )
    return {
        "plan_id": new_id("PL", STORE.next_seq("plan")),
        "order_id": order["id"],
        "created_at": now_iso(),
        "blueprint_id": bp["blueprint_id"],
        "blueprint_name": bp["name"],
        "blueprint_version": bp["version"],
        "rules_pack_version": bp["rules_pack"],
        "environment": order["environment"],
        "environment_label": ENV_LABEL.get(order["environment"], order["environment"]),
        "risk_level": {v: k for k, v in RISK_ORDER.items()}.get(max_risk, "low"),
        "requires_approval": requires_approval,
        "requires_window": bool(policy.get("requires_window")) and order["environment"] == "production",
        "restart_count": restart_count,
        "snapshot_ref": "SNAP-" + hashlib.sha256(snapshot_seed.encode()).hexdigest()[:12].upper(),
        "consumed": False,
        "stats": {
            "hosts": len(hosts),
            "changes": total_change,
            "compliant": total_compliant,
            "check_only": total_check,
            "forbidden": total_forbidden,
            "manual": total_manual,
        },
        "hosts": hosts,
    }


def plan_digest(plan: dict) -> str:
    """计划指纹：审批对象一旦变化，指纹必须变，防止"批的是 A、执行的是 B"。"""
    body = {
        "plan_id": plan["plan_id"],
        "blueprint": [plan["blueprint_id"], plan["blueprint_version"], plan["rules_pack_version"]],
        "hosts": [
            [h["asset_id"], h["status"], [[i["code"], i["target"], i["action"], i["skipped"]] for i in h["items"]]]
            for h in plan["hosts"]
        ],
    }
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


def stable_jitter(seed: str, span: int) -> int:
    return zlib.crc32(seed.encode()) % max(span, 1)
