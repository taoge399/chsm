"""交付报告：能直接交给甲方签字的那一份。

原则：
- 结论来自复验读数，不来自"任务执行成功"；
- 只写做过的事，没做的（禁止项、人工项、仅检查项）作为遗留风险显式列出；
- 报告自带版本冻结信息（蓝图/规则包/计划指纹）与报告自身指纹，可复核；
- 同时产出 Markdown（进仓库/工单）与可打印 HTML（现场签字）。
"""

from __future__ import annotations

import hashlib
import html
import json
import re

from ..core import config, db
from ..core.errors import ApiError, E_CONFLICT
from ..executors.base import get_executor
from . import orders as orders_svc

CONCLUSION_LABEL = {"pass": "全部达标", "partial": "达标但有遗留风险", "fail": "存在执行后未达标项"}


def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |")
    return "\n".join(out)


def _na_info(host: dict) -> dict | None:
    """读取计划主机的不适用规则明细；旧计划（P1-5 之前生成）没有 not_applicable 键时返回 None。

    不能用 `or {}` 把“键缺失”与“显式 0 条”混为一谈：缺失应写“未记录”，否则旧报告会被误读为
    “没有不适用规则”，掩盖当时的覆盖缺口。
    """
    na = host.get("not_applicable")
    if not isinstance(na, dict):
        return None
    codes = [str(c) for c in (na.get("codes") or []) if c]
    count = na.get("count")
    count = count if isinstance(count, int) else len(codes)
    return {"count": count, "codes": codes}


def _na_cell(host: dict):
    """主机清单表「不适用规则数」单元格：缺失写「未记录」，否则写条数。"""
    info = _na_info(host)
    return "未记录" if info is None else info["count"]


def _na_line(host: dict) -> str:
    """变更明细里的不适用规则说明行：缺失与显式 0 条必须可区分。"""
    info = _na_info(host)
    if info is None:
        return "不适用于该系统族的规则：未记录（旧计划缺少 not_applicable 字段）。"
    if info["count"]:
        return f"不适用于该系统族的规则：{info['count']} 条（{', '.join(info['codes']) or '编号缺失'}）。"
    return "不适用于该系统族的规则：0 条。"


def _item_result(host: dict, item: dict, host_result: dict | None) -> str:
    """报告里的「结果」只能写真实发生过的事：计划里有 ≠ 已执行。"""
    if item.get("skipped"):
        return "已跳过"
    if item["action"] not in ("auto", "confirm"):
        return "—"
    if not host_result:
        return "未执行"
    status = host_result.get("status")
    if status == "success":
        return "已执行"
    if status == "failed":
        return "失败（已回滚）" if host_result.get("rolled_back") else "失败（回滚未完成，需人工）"
    if status == "skipped":
        return "未执行（急停/未下发）"
    if status in ("pending", "running"):
        return "未执行"
    return "未执行"


def build(order_id: str, actor: str) -> dict:
    order = orders_svc.get(order_id)
    if not order.get("plan"):
        raise ApiError(E_CONFLICT, "还没有变更计划，无法生成报告", 409,
                       hint="请先完成体检与计划步骤")
    plan = order["plan"]
    verify = order.get("verify") or {}
    task = order.get("task") or {}
    cur_ex = get_executor()
    # 执行通道以本次运行冻结在计划里的为准，而不是"现在"的进程执行器：
    # 切换执行器后不能把当年的仿真运行写成 SSH 真实执行。
    executor = plan.get("executor") or cur_ex.name
    simulated = bool(plan["simulated"]) if "simulated" in plan else (executor == "simulate" or bool(cur_ex.simulated))

    generated_at = db.utcnow()
    conclusion = order.get("verify_conclusion") or ""
    host_result = {h["asset_id"]: h for h in (task.get("hosts") or [])} if task else {}

    # 报告按「运行状态指纹」幂等：同一状态重复获取返回同一份文件与同一 sha256，
    # 状态变化（重新复验、又跑了任务）才生成新编号，不再覆盖旧报告文件。
    state_hash = hashlib.sha256(json.dumps({
        "plan": plan["plan_id"], "digest": plan["digest"],
        "task": [task.get("id"), task.get("status"), task.get("finished_at")],
        "verify": verify.get("verified_at"), "conclusion": conclusion,
    }, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:8]
    report_no = f"RPT-{order['id'].split('-')[-1]}-{generated_at[:10].replace('-', '')}-{state_hash}"
    cached = db.dec(db.setting(f"report:{order_id}"), {}) or {}
    if cached.get("state_hash") == state_hash:
        md_path = cached.get("md_file")
        html_path = cached.get("html_file")
        if md_path and html_path and config.REPORT_DIR.joinpath(md_path).is_file() and config.REPORT_DIR.joinpath(html_path).is_file():
            return {
                "report_no": cached["report_no"],
                "markdown": config.REPORT_DIR.joinpath(md_path).read_text(encoding="utf-8"),
                "sha256": cached["sha256"],
                "generated_at": cached["generated_at"],
                "md_file": str(config.REPORT_DIR / md_path),
                "html_file": str(config.REPORT_DIR / html_path),
                "cached": True,
            }

    lines: list[str] = []
    add = lines.append
    add(f"# 主机安全体检修复报告 · {order['name']}")
    add("")
    add(f"- 报告编号：`{report_no}`")
    add(f"- 运行编号：`{order['id']}`")
    add(f"- 生成时间：{generated_at}")
    add(f"- 生成人：{actor}")
    add(f"- 环境类型：{order['environment_label']}")
    add(f"- 蓝图：{order['blueprint_name']} `{order['blueprint_version']}`")
    add(f"- 规则包：`{plan['rules_pack_version']}`")
    add(f"- 变更计划：`{plan['plan_id']}` 指纹 `{plan['digest']}`")
    add(f"- 执行通道：{'仿真（未连接真实主机）' if simulated else 'SSH 真实执行'}（{executor}）")
    add("")

    add("## 一、结论")
    add("")
    if verify:
        summary = verify.get("summary", {})
        add(
            f"**复验结论：{CONCLUSION_LABEL.get(conclusion, conclusion)}**"
            f"（检查项 {summary.get('total', 0)} 项，达标 {summary.get('compliant', 0)} 项，"
            f"执行后仍未达标 {summary.get('still_bad', 0)} 项，遗留风险 {summary.get('residual', 0)} 项）"
        )
    else:
        add("**尚未复验**：执行结果未经读数验证，本报告不能作为达标证明。")
    add("")
    if order.get("task"):
        sm = task.get("summary") or {}
        add(
            f"- 任务 `{task.get('id')}` 状态：{task.get('status')}（成功 {sm.get('success', 0)} 台 / "
            f"失败 {sm.get('failed', 0)} 台 / 未执行 {sm.get('skipped', 0)} 台）"
        )
    add("")

    add("## 二、主机清单")
    add("")
    rows = []
    for host in plan["hosts"]:
        bad = next((h for h in (verify.get("still_bad") or []) if h["asset_id"] == host["asset_id"]), None)
        hr = host_result.get(host["asset_id"])
        executed = sum(1 for i in host["items"] if _item_result(host, i, hr) == "已执行")
        manual = sum(1 for i in host["items"] if i["action"] == "manual")
        forbidden = sum(1 for i in host["items"] if i["action"] == "forbidden")
        rows.append([
            host["hostname"], host["management_ip"], host["os"], host["environment_label"],
            "已隔离" if host["status"] == "blocked" else "可执行",
            executed, manual, forbidden, bad["name"] if bad else "—", _na_cell(host),
        ])
    add(_md_table(["主机", "管理 IP", "操作系统", "环境", "状态", "已执行变更项", "人工项", "禁止项",
                   "未达标项", "不适用规则数"], rows))
    add("")

    add("## 三、变更明细")
    add("")
    for host in plan["hosts"]:
        add(f"### {host['hostname']}（{host['management_ip']}）")
        add("")
        add(_na_line(host))
        add("")
        if host["status"] == "blocked":
            add(f"该主机被隔离，未下发任何变更。原因：{host['reason']}")
            add("")
            continue
        hr = host_result.get(host["asset_id"])
        rows = []
        for item in host["items"]:
            rows.append([
                item["code"], item["name"], item["severity"],
                item["current"], item["target"], item["action_label"],
                "；".join(item.get("standards") or []) or "—",
                "是" if item["requires_restart"] else "否",
                {"auto": "自动回滚", "manual": "人工回滚", "none": "不可回滚"}.get(item["rollback"], item["rollback"]),
                _item_result(host, item, hr),
            ])
        add(_md_table(["编号", "检查项", "风险", "变更前", "目标", "处理方式", "标准依据", "需重启", "回滚方式", "结果"], rows))
        add("")

    add("## 四、遗留风险")
    add("")
    residual = verify.get("residual") or []
    still_bad = verify.get("still_bad") or []
    if not residual and not still_bad:
        add("无。本次涉及的检查项均已达标。")
    else:
        if still_bad:
            add("### 4.1 执行后仍未达标（需立即处理）")
            add("")
            add(_md_table(["主机", "编号", "检查项", "当前值", "目标"],
                          [[r["hostname"], r["code"], r["name"], r["current"], r["target"]] for r in still_bad]))
            add("")
        if residual:
            add("### 4.2 平台按设计未自动处理（需人工或后续变更）")
            add("")
            add(_md_table(["主机", "编号", "检查项", "当前值", "目标", "原因"],
                          [[r["hostname"], r["code"], r["name"], r["current"], r["target"], r["reason"]]
                           for r in residual]))
            add("")
    add("")

    add("## 五、操作记录")
    add("")
    logs = db.query(
        "SELECT ts, actor, action, result FROM audit_logs WHERE target IN (?,?) ORDER BY seq ASC LIMIT 60",
        (order["id"], order.get("task_id") or "-"),
    )
    if logs:
        add(_md_table(["时间", "操作人", "动作", "结果"], [[l["ts"], l["actor"], l["action"], l["result"]] for l in logs]))
    else:
        add("（尚无操作记录）")
    add("")

    add("## 六、版本与可复现性")
    add("")
    add(f"- 蓝图 `{order['blueprint_id']}@{order['blueprint_version']}`")
    add(f"- 规则包 `{plan['rules_pack_version']}`")
    add(f"- 计划指纹 `{plan['digest']}`")
    add(f"- 平台版本 `{_platform_version()}`")
    add("- 历史报告可通过上述冻结版本复现；规则包多版本共存，升级不会改写旧结论。")
    add("")

    add("## 七、边界声明")
    add("")
    add("- 本报告只覆盖报告列出的检查项，不等同于等保测评或渗透测试结论。")
    add("- 平台不承诺所有操作都能自动回滚；内核升级、文件系统改动等按设计仅提供人工方案。")
    if simulated:
        add("- **本次执行使用仿真执行器，未连接真实主机**；结论仅用于功能演示与流程演练。")
    add("")
    add("## 八、客户验收")
    add("")
    add(_md_table(["验收结论", "客户签字", "日期", "备注"], [["□ 通过　□ 有条件通过　□ 不通过", "", "", ""]]))
    add("")

    markdown = "\n".join(lines)
    digest = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    markdown += f"\n---\n报告指纹（SHA-256）：`{digest}`\n"

    config.REPORT_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", report_no)
    md_path = config.REPORT_DIR / f"{safe}.md"
    html_path = config.REPORT_DIR / f"{safe}.html"
    md_path.write_text(markdown, encoding="utf-8")
    html_path.write_text(_to_html(markdown, report_no, digest), encoding="utf-8")
    db.set_setting(f"report:{order_id}", json.dumps({
        "state_hash": state_hash, "report_no": report_no, "sha256": digest,
        "generated_at": generated_at, "md_file": md_path.name, "html_file": html_path.name,
    }, ensure_ascii=False))

    from ..core import audit

    audit.audit(actor, "report.generated", order_id, detail={"report": report_no, "sha256": digest})
    return {
        "report_no": report_no,
        "markdown": markdown,
        "sha256": digest,
        "generated_at": generated_at,
        "md_file": str(md_path),
        "html_file": str(html_path),
        "cached": False,
    }


def _platform_version() -> str:
    """报告里的平台版本。带上提交号，让"可复现"落到可核对的位置。"""
    from .. import version

    try:
        info = version.describe()
        text = info.get("version", "unknown")
        if info.get("commit"):
            text += f"（提交 `{info['commit']}`）"
        elif not info.get("git"):
            text += "（发布包形态，无 git 信息，以发布清单为准）"
        return text
    except Exception:  # noqa: BLE001
        return "unknown"


def _inline(text: str) -> str:
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    return text


def _to_html(markdown: str, report_no: str, digest: str) -> str:
    out = [
        "<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>",
        f"<title>{html.escape(report_no)} · CHSM 交付报告</title>",
        "<style>",
        "@page{size:A4;margin:18mm 14mm}",
        "body{font-family:-apple-system,'Segoe UI','Microsoft YaHei',sans-serif;color:#1c2430;line-height:1.7;max-width:960px;margin:0 auto;padding:24px}",
        "h1{font-size:22px;border-bottom:2px solid #1c6fd8;padding-bottom:10px}",
        "h2{font-size:17px;margin-top:28px;color:#12457f}",
        "h3{font-size:15px;margin-top:20px}",
        "table{border-collapse:collapse;width:100%;font-size:12px;margin:10px 0}",
        "th,td{border:1px solid #cfd8e3;padding:6px 8px;text-align:left;vertical-align:top}",
        "th{background:#f2f6fb}",
        "code{background:#eef2f7;padding:1px 4px;border-radius:3px;font-size:12px}",
        "ul{padding-left:20px}",
        "hr{border:none;border-top:1px solid #dde3ec;margin:24px 0}",
        "</style></head><body>",
    ]
    in_table = False
    for raw in markdown.splitlines():
        line = raw.rstrip()
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(c and set(c) <= {"-", ":"} for c in cells):
                continue
            tag = "td" if in_table else "th"
            if not in_table:
                out.append("<table>")
                in_table = True
            out.append("<tr>" + "".join(f"<{tag}>{_inline(c)}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if not line:
            continue
        if line.startswith("# "):
            out.append(f"<h1>{_inline(line[2:])}</h1>")
        elif line.startswith("## "):
            out.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("### "):
            out.append(f"<h3>{_inline(line[4:])}</h3>")
        elif line.startswith("- "):
            out.append(f"<li>{_inline(line[2:])}</li>")
        elif line.startswith("---"):
            out.append("<hr>")
        else:
            out.append(f"<p>{_inline(line)}</p>")
    if in_table:
        out.append("</table>")
    out.append(
        f"<hr><p style='font-size:12px;color:#5b6b7f'>报告编号 {html.escape(report_no)} · "
        f"报告指纹 SHA-256 <code>{digest}</code></p></body></html>"
    )
    return "\n".join(out)
