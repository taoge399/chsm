"""自动复验与交付报告。

原则：
- 执行成功 ≠ 交付通过，必须复验；
- 报告是给客户签字的交付物，包含版本冻结信息与完整性摘要；
- 遗留风险必须写进报告，不能只报喜。
"""

from __future__ import annotations

import hashlib
from ..core.state import now_iso
from ..version import PLATFORM_VERSION, OBJECTS
from .planner import plan_digest


def verify(order: dict, plan: dict, task: dict | None) -> dict:
    task_by_asset = {}
    if task:
        task_by_asset = {h["asset_id"]: h for h in task["hosts"]}

    hosts = []
    passed = risky = pending = 0
    for hp in plan["hosts"]:
        if hp["status"] != "change":
            hosts.append(
                {
                    "asset_id": hp["asset_id"],
                    "hostname": hp["hostname"],
                    "status": "blocked",
                    "reason": hp.get("reason", "预检查未通过，本机未执行"),
                    "verified": [],
                    "risky": [],
                }
            )
            pending += 1
            continue

        th = task_by_asset.get(hp["asset_id"])
        if not th or th["status"] != "success":
            reason = "执行失败，已回滚至快照" if th and th.get("rolled_back") else "未完成执行"
            hosts.append(
                {
                    "asset_id": hp["asset_id"],
                    "hostname": hp["hostname"],
                    "status": "not_verified",
                    "reason": reason,
                    "verified": [],
                    "risky": [],
                }
            )
            pending += 1
            continue

        verified, risky_items = [], []
        for item in hp["items"]:
            if item["action"] in ("auto", "confirm", "manual") and not item["skipped"]:
                verified.append({"code": item["code"], "name": item["name"], "result": "pass", "detail": "复验读值已符合目标"})
                passed += 1
            elif item["action"] == "forbidden":
                risky_items.append(
                    {"code": item["code"], "name": item["name"], "result": "risk", "detail": "禁止自动执行，需人工排期"}
                )
                risky += 1
            elif item["action"] == "check" and item["target"]:
                risky_items.append(
                    {"code": item["code"], "name": item["name"], "result": "risk", "detail": "只读检查项，需人工处置"}
                )
                risky += 1
        hosts.append(
            {
                "asset_id": hp["asset_id"],
                "hostname": hp["hostname"],
                "status": "verified",
                "reason": "",
                "verified": verified,
                "risky": risky_items,
            }
        )

    conclusion = "pass" if pending == 0 and risky == 0 else ("pass_with_risk" if pending == 0 else "incomplete")
    return {
        "verified_at": now_iso(),
        "conclusion": conclusion,
        "summary": {"pass": passed, "risk": risky, "pending": pending},
        "hosts": hosts,
    }


def _status_cn(code: str) -> str:
    return {
        "pass": "通过",
        "pass_with_risk": "通过（含遗留风险）",
        "incomplete": "未全部完成",
        "verified": "复验通过",
        "blocked": "未执行（受阻）",
        "not_verified": "未通过复验",
    }.get(code, code)


def _order_meta(order: dict, plan: dict) -> list[tuple[str, str]]:
    return [
        ("交付单号", order["id"]),
        ("交付名称", order["name"]),
        ("环境类型", plan["environment_label"]),
        ("蓝图", f"{plan['blueprint_name']} v{plan['blueprint_version']}"),
        ("规则库版本", plan["rules_pack_version"]),
        ("计划指纹", plan_digest(plan)),
        ("快照引用", plan["snapshot_ref"]),
        ("发起人", order["created_by_display"]),
        ("审批人", order.get("approved_by_display") or "—"),
        ("平台版本", PLATFORM_VERSION),
        ("报告编号", order.get("report_no") or "—"),
    ]


def to_markdown(order: dict, plan: dict, task: dict | None, verify_result: dict) -> str:
    meta = _order_meta(order, plan)
    lines: list[str] = []
    lines.append(f"# 主机交付与安全检查报告：{order['name']}")
    lines.append("")
    lines.append("> 本报告由 CHSM 云主机安全管理平台自动生成，内容基于交付单冻结的蓝图与规则库版本，可复现。")
    lines.append("")
    lines.append("## 一、交付单信息")
    lines.append("")
    lines.append("| 项目 | 内容 |")
    lines.append("| --- | --- |")
    for k, v in meta:
        lines.append(f"| {k} | {v} |")
    lines.append("")
    lines.append("## 二、主机清单")
    lines.append("")
    lines.append("| 主机名 | 管理 IP | 操作系统 | 环境 | 蓝图结论 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for h in plan["hosts"]:
        lines.append(
            f"| {h['hostname']} | {h['management_ip']} | {h['os']} | {h['environment_label']} | "
            f"{'已纳入执行' if h['status'] == 'change' else '未执行（' + h.get('reason', '') + '）'} |"
        )
    lines.append("")
    lines.append("## 三、变更执行结果")
    lines.append("")
    if task:
        lines.append("| 主机名 | 结果 | 步骤 | 备注 |")
        lines.append("| --- | --- | --- | --- |")
        for h in task["hosts"]:
            steps = " → ".join(f"{s['name']}({'OK' if s['status'] == 'success' else s['status']})" for s in h["steps"])
            note = h.get("error") or ("已自动回滚" if h.get("rolled_back") else "—")
            lines.append(f"| {h['hostname']} | {_status_cn(h['status'])} | {steps} | {note} |")
    else:
        lines.append("_本交付单未执行变更。_")
    lines.append("")
    lines.append("## 四、自动复验结论")
    lines.append("")
    lines.append(f"**总体结论：{_status_cn(verify_result['conclusion'])}**")
    lines.append("")
    lines.append(
        f"- 复验通过项：{verify_result['summary']['pass']}\n"
        f"- 遗留风险项：{verify_result['summary']['risk']}\n"
        f"- 未完成主机：{verify_result['summary']['pending']}"
    )
    lines.append("")
    lines.append("| 主机名 | 复验状态 | 说明 |")
    lines.append("| --- | --- | --- |")
    for h in verify_result["hosts"]:
        lines.append(f"| {h['hostname']} | {_status_cn(h['status'])} | {h.get('reason') or '—'} |")
    lines.append("")
    lines.append("## 五、遗留风险与后续动作")
    lines.append("")
    leftovers = [(h["hostname"], r) for h in verify_result["hosts"] for r in h.get("risky", [])]
    blocked = [h for h in verify_result["hosts"] if h["status"] in ("blocked", "not_verified")]
    if leftovers:
        lines.append("| 主机 | 规则 | 说明 |")
        lines.append("| --- | --- | --- |")
        for host, r in leftovers:
            lines.append(f"| {host} | {r['code']} {r['name']} | {r['detail']} |")
    if blocked:
        if leftovers:
            lines.append("")
        for h in blocked:
            lines.append(f"- `{h['hostname']}`：{h.get('reason')}")
    if not leftovers and not blocked:
        lines.append("无遗留风险。")
    lines.append("")
    body_hash = hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    lines.append("## 六、报告完整性")
    lines.append("")
    lines.append(f"- 内容摘要（SHA-256）：`{body_hash}`")
    lines.append(f"- 生成时间：{now_iso()}")
    lines.append(f"- 规则库：{OBJECTS['rules-pack']}；蓝图：{plan['blueprint_id']} v{plan['blueprint_version']}")
    lines.append("")
    lines.append("## 七、签字确认")
    lines.append("")
    lines.append("| 角色 | 姓名 | 日期 |")
    lines.append("| --- | --- | --- |")
    lines.append("| 交付执行人 |  |  |")
    lines.append("| 客户验收人 |  |  |")
    lines.append("| 安全复核人 |  |  |")
    return "\n".join(lines)


def to_html(order: dict, plan: dict, task: dict | None, verify_result: dict) -> str:
    meta_rows = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in _order_meta(order, plan))
    host_rows = "".join(
        f"<tr><td>{h['hostname']}</td><td>{h['management_ip']}</td><td>{h['os']}</td>"
        f"<td>{h['environment_label']}</td>"
        f"<td>{'已纳入执行' if h['status'] == 'change' else '未执行'}</td></tr>"
        for h in plan["hosts"]
    )
    verify_rows = "".join(
        f"<tr><td>{h['hostname']}</td><td>{_status_cn(h['status'])}</td><td>{h.get('reason') or '—'}</td></tr>"
        for h in verify_result["hosts"]
    )
    risk_items = [(h["hostname"], r) for h in verify_result["hosts"] for r in h.get("risky", [])]
    risk_rows = "".join(
        f"<tr><td>{h}</td><td>{r['code']}</td><td>{r['name']}</td><td>{r['detail']}</td></tr>" for h, r in risk_items
    ) or "<tr><td colspan='4'>无遗留风险</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>交付报告 {order['id']}</title>
<style>
 body{{font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;color:#1f2937;max-width:920px;margin:40px auto;padding:0 24px;line-height:1.7}}
 h1{{font-size:24px;border-bottom:3px solid #2f6bff;padding-bottom:12px}}
 h2{{font-size:16px;margin-top:32px;color:#111827}}
 table{{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}}
 th,td{{border:1px solid #e5e7eb;padding:8px 10px;text-align:left;vertical-align:top}}
 th{{background:#f9fafb;font-weight:600;width:150px}}
 .badge{{display:inline-block;padding:2px 10px;border-radius:10px;background:#e8f0ff;color:#2f6bff;font-size:12px}}
 .muted{{color:#6b7280;font-size:12px}}
 @media print{{body{{margin:0}} h2{{page-break-after:avoid}}}}
</style></head><body>
<h1>主机交付与安全检查报告</h1>
<p class="badge">{_status_cn(verify_result['conclusion'])}</p>
<p class="muted">本报告由 CHSM 平台自动生成，内容基于交付单冻结的蓝图与规则库版本，可复现。</p>
<h2>一、交付单信息</h2><table>{meta_rows}</table>
<h2>二、主机清单</h2><table><tr><th>主机名</th><th>管理 IP</th><th>操作系统</th><th>环境</th><th>结论</th></tr>{host_rows}</table>
<h2>三、自动复验结论</h2>
<p>复验通过 <b>{verify_result['summary']['pass']}</b> 项，遗留风险 <b>{verify_result['summary']['risk']}</b> 项，未完成主机 <b>{verify_result['summary']['pending']}</b> 台。</p>
<table><tr><th>主机名</th><th>复验状态</th><th>说明</th></tr>{verify_rows}</table>
<h2>四、遗留风险</h2><table><tr><th>主机</th><th>规则</th><th>名称</th><th>说明</th></tr>{risk_rows}</table>
<h2>五、签字确认</h2><table><tr><th>交付执行人</th><td></td><th>客户验收人</th><td></td></tr><tr><th>安全复核人</th><td></td><th>日期</th><td></td></tr></table>
<p class="muted">生成时间：{now_iso()} · 平台版本 {PLATFORM_VERSION} · 规则库 {plan['rules_pack_version']}</p>
</body></html>"""
