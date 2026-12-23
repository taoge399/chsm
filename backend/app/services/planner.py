"""预检查与变更计划。

职责边界：
- 预检查只读：探测连通性、读当前配置、判合规，写 baseline_results 与合规快照；
- 计划只描述"当前值 → 目标值、影响、是否重启、能否回滚"，不执行任何写操作；
- 计划是执行的唯一凭据（plan + digest）。计划内容一变，digest 就变，
  已确认的修复不能拿旧指纹去执行——防止"看的是 A、修的是 B"。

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


def _downgrade_unfixable(finding: dict, action: str, rem: dict,
                         rule: dict | None = None, host: dict | None = None) -> tuple[str, str]:
    """把「选了也必然失败 / 会切断管理通道」的修复降级为人工处理，返回 (动作, 附加说明)。

    典型场景一：目标机没装 auditd / rsyslog（service_state=not-found）却要求启用服务。
    执行器会明确拒绝（不假装成功），但若一键修复把它算进可自动项，执行失败会触发
    整机回滚，把其余本来能修的项也一起退回去。这类项应在计划阶段就标成人工处理。

    典型场景二：平台本身用 root 账号接入，却要下发 PermitRootLogin no——生效后
    连回滚用的 SSH 连接都建不起来，机器会被直接锁死，绝不能进入一键修复。
    """
    if action in ("auto", "confirm"):
        if (finding.get("value") in ("not-found", "not-installed")
                and rem.get("action") in ("enable_service", "enable_firewall")):
            return "manual", "目标机未安装该服务，需先安装对应软件包后再启用。"
        check = (rule or {}).get("check") or {}
        if rem.get("action") == "set_sshd":
            key_low = str(check.get("key", "")).strip().lower()
            value_low = str(rem.get("value", "")).strip().lower()
            credential = str((host or {}).get("credential_ref") or "").strip().lower()
            password_managed = bool((host or {}).get("has_password"))
            # 1) 平台正用口令登录这台主机时，关闭口令认证会立刻切断管理通道，
            #    连回滚都连不上（真机已踩过：PasswordAuthentication no 直接把平台锁在外面）。
            if key_low == "passwordauthentication" and value_low == "no" and password_managed:
                return "manual", ("平台当前通过口令登录管理该主机，关闭口令认证会立即断开管理通道且无法自动回滚；"
                                  "请先配置并验证公钥登录（保留带外控制台）后再人工关闭。")
            # 2) root 是当前接入账号时，禁止自动禁用 root 登录。
            if (key_low == "permitrootlogin" and value_low in ("no", "prohibit-password")
                    and credential == "root"):
                return "manual", ("当前接入账号为 root，下发 PermitRootLogin no 会切断管理通道；"
                                  "请先配置可 sudo 的非 root 账号，再禁用 root 登录。")
            # 3) 其它会改变 SSH 接入方式的项（认证方式 / 监听端口 / 访问白名单等）
            #    同样不自动下发，避免任何一次“加固”把远程连接关在门外。
            access_keys = {
                "pubkeyauthentication", "usepam", "kbdinteractiveauthentication",
                "challengeresponseauthentication", "permitemptypasswords", "allowusers", "denyusers",
                "allowgroups", "denygroups", "authenticationmethods", "port", "listenaddress",
                "hostbasedauthentication", "permituserenvironment", "allowagentforwarding",
            }
            if key_low in access_keys:
                return "manual", ("该项会改变 SSH 接入方式，可能导致远程连接中断或无法登录；"
                                  "需人工在带外控制台确认后执行（或登记豁免）。")
    return action, ""


def split_rules_for_asset(rules: list[dict], os_family: str) -> tuple[list[dict], list[dict]]:
    """按资产 os_family 把规则拆成（适用规则, 不适用规则）。

    蓝图会把所有规则编号都列出来（例如同时含 firewalld 的 FW-001 与 ufw 的 FW-002），
    扩展开后必须按资产 os_family 过滤：否则 Ubuntu 上会读到 rhel 专属的 firewalld，
    并被「一键修复」当成可执行项，最终因未安装 firewalld 而整机回滚。
    不适用规则不再静默丢弃：返回给 precheck 与报告显式列出条数和编号，
    避免系统族识别偏差变成无感知的覆盖缺口。
    """
    applicable: list[dict] = []
    not_applicable: list[dict] = []
    for rule in rules:
        if os_family in rule.get("applies_to", []):
            applicable.append(rule)
        else:
            not_applicable.append(rule)
    return applicable, not_applicable


def rules_for_asset(rules: list[dict], os_family: str) -> list[dict]:
    """只保留适用于该系统族的规则（不适用明细见 split_rules_for_asset）。"""
    return split_rules_for_asset(rules, os_family)[0]


def _not_applicable_payload(rules: list[dict]) -> dict:
    """报告/precheck 使用的不适用规则明细：条数 + 规则编号（保持蓝图顺序）。"""
    return {"count": len(rules), "codes": [r.get("code", "") for r in rules]}


def precheck(order: dict, actor: str, progress=None) -> dict:
    """只读预检查。progress 为可选的进度回调，签名为 progress(**kwargs)。"""
    def _prog(**kw):
        if progress:
            try:
                progress(**kw)
            except Exception:  # noqa: BLE001 - 进度上报失败不能影响体检本身
                pass

    due = _order_assets(order)
    if not due:
        raise ApiError(E_PRECHECK, "运行记录里没有主机", 422)
    bp = bp_svc.get(order["blueprint_id"])
    pack_version = order.get("rules_pack_version") or bp["rules_pack"]
    rules = bp_svc.resolve_rules(bp, pack_version)
    ex = get_executor()
    hosts: list[dict] = []
    scan_ref = db.next_id("SCAN")
    _prog(message="探测主机连通性与系统信息…", percent=4)

    for asset_id in due:
        row = assets_svc.raw_asset(asset_id)
        blockers: list[str] = []
        warnings: list[str] = []
        if not row["environment"] or row["environment"] not in policy.ENV_POLICY:
            blockers.append("主机环境待补充，请先补充主机环境")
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

        # 只对适用于该系统族的规则做检查与判定：Firewalld 只属于 RHEL 系，
        # 在 Ubuntu 上既读不到也不该去启（否则一键修复会因未安装 firewalld 整机回滚）。
        host_rules, na_rules = split_rules_for_asset(rules, row["os_family"])
        not_applicable = _not_applicable_payload(na_rules)
        if not host_rules:
            # 一条适用规则都没有时不能当"全部通过"：那是规则包覆盖缺口，必须拦下来说清楚
            blockers.append(f"规则包 {pack_version} 中没有适用于 {row['os_family']} 系统族的规则")
        states: dict[str, str] = {}
        findings: list[dict] = []
        if probe.reachable and host_rules:
            total_rules = len(host_rules)
            _prog(message=f"读取 {row['hostname']} 基线配置（0/{total_rules}）…",
                  percent=8, done=0, total=total_rules)

            def _rule_progress(i: int, total: int, code: str) -> None:
                pct = 8 + int(84 * i / max(1, total))
                _prog(message=f"读取 {row['hostname']} 基线配置（{i}/{total}）…",
                      percent=pct, done=i, total=total)

            read = ex.read_states(dict(row), host_rules, on_progress=_rule_progress)
            states = read.values
            for rule in host_rules:
                value = read.values.get(engine.state_key(rule), "unknown")
                item = engine.evaluate(rule, value)
                if read.errors.get(rule["code"]):
                    item["status"] = "unknown"
                    item["current"] = "读取失败：" + read.errors[rule["code"]]
                findings.append(item)
            _prog(message="判定规则并刷新合规基线…", percent=94, done=total_rules, total=total_rules)
            assets_svc.refresh_compliance(row["id"], pack_version, findings, scan_ref)
            db.update("assets", "id", row["id"], {"status": "online", "status_detail": probe.detail or "", "updated_at": db.utcnow()})
        elif probe.reachable:
            db.update("assets", "id", row["id"], {"status": "online", "status_detail": probe.detail or "", "updated_at": db.utcnow()})
        else:
            db.update("assets", "id", row["id"], {"status": "offline", "status_detail": probe.detail or "", "updated_at": db.utcnow()})

        summary = _summarize(findings)
        hosts.append(
            {
                "asset_id": row["id"],
                "hostname": row["hostname"],
                "management_ip": row["management_ip"],
                "os": f"{row['os_name']} {row['os_version']} ({row['arch']})",
                "os_family": row["os_family"],
                "credential_ref": row["credential_ref"],
                "has_password": bool(row.get("ssh_password")),
                "environment": row["environment"],
                "environment_label": policy.ENV_LABEL.get(row["environment"], row["environment"]) if row["environment"] else "待补充",
                "compat": row["compat"],
                "lifecycle": row["lifecycle"],
                "reachable": probe.reachable,
                "probe_detail": probe.detail,
                "blockers": blockers,
                "warnings": warnings,
                "status": "blocked" if blockers else "ready",
                "findings": findings,
                "not_applicable": not_applicable,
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
    row = db.query_one(
        "SELECT payload FROM prechecks WHERE order_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1", (order_id,)
    )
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
    catalog = engine.pack_catalog(pre["rules_pack_version"])
    hosts: list[dict] = []
    stats = {"hosts": 0, "changes": 0, "automated": 0, "manual": 0, "check_only": 0,
             "forbidden": 0, "compliant": 0, "restart": 0}
    max_sev = 0

    for host in pre["hosts"]:
        if host["status"] == "blocked":
            hosts.append({**{k: host[k] for k in ("asset_id", "hostname", "management_ip", "os",
                                                  "environment", "environment_label")},
                          "status": "blocked", "reason": "；".join(host["blockers"]), "items": [],
                          "not_applicable": host.get("not_applicable") or {"count": 0, "codes": []}})
            continue
        items = []
        for finding in host["findings"]:
            rule = rules.get(finding["code"], {})
            rem = rule.get("remediate") or {}
            mode = finding["mode"]
            note_extra = ""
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
                action, note_extra = _downgrade_unfixable(finding, action, rem, rule, host)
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
                    "note": (finding["note"] + (" " + note_extra if note_extra else "")).strip(),
                    "standards": engine.format_standards(finding.get("standards"), catalog),
                    "rationale": finding.get("rationale") or "",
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
                "not_applicable": host.get("not_applicable") or {"count": 0, "codes": []},
            }
        )

    env_policy = policy.policy_for(order["environment"])
    risk_level = {v: k for k, v in SEV_RANK.items()}.get(max_sev, "low")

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
        "simulated": bool(pre.get("simulated")),
        "risk_level": risk_level,
        "risk_label": SEV_LABEL.get(risk_level, risk_level),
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
        # 执行通道与仿真标记也冻结进指纹：同一份计划不能在另一个通道上被执行/复现
        "executor": [plan.get("executor"), bool(plan.get("simulated"))],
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
    row = db.query_one(
        "SELECT payload FROM plans WHERE order_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1", (order_id,)
    )
    return db.dec(row["payload"]) if row else None


def _order_assets(order: dict) -> list[str]:
    rows = db.query("SELECT asset_id FROM order_assets WHERE order_id=? ORDER BY asset_id", (order["id"],))
    ids = [r["asset_id"] for r in rows]
    return ids or order.get("asset_ids") or []
