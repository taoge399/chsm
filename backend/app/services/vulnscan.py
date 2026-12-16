"""轻量漏洞扫描：组件版本特征匹配 + 高危监听端口暴露检查。

边界（界面上也会原样展示，不夸大能力）：
- 离线特征库 `rules/vulnerability/vuln-db.json` 只收录少量常见组件的已知漏洞版本边界
  与高风险监听端口，不是完整 CVE 情报源；不会做 PoC 探测、不会扫描 Web 漏洞；
- 版本比较基于上游修复版本，发行版回移植补丁会造成误报，因此命中项标注「可信度」
  并默认视为「疑似」，需结合厂商公告人工复核；
- 扫描只读：采集已安装包版本、内核、监听端口，不修改主机。
"""

from __future__ import annotations

import json
import pathlib
import re

from ..core import config, db
from ..core.auth import require
from ..core.errors import ApiError, E_INTERNAL, E_NOT_FOUND, E_PARAM
from ..executors.base import get_executor
from . import assets as assets_svc
from . import policy

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
MAX_HOSTS = 50

_DB_FILE = config.RULES_DIR / "vulnerability" / "vuln-db.json"
_CACHE: dict = {"mtime": None, "data": None}

_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:p(\d+))?")


def parse_version(text: str) -> tuple[int, int, int, int] | None:
    """把版本串归一化为 (major, minor, patch, p-level) 便于比较。

    支持 "1:8.9p1-3ubuntu0.10"、"8.7p1-38.el9"、"1.9.5p2-1.el9"、"0.120"、"5.6.0"：
    去掉 Debian epoch 前缀后取前导数字段（不足三位补 0）与可选的 p 修订号。
    """
    s = str(text or "").strip()
    if not s:
        return None
    s = re.sub(r"^\d+:", "", s)
    m = _VERSION_RE.match(s)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2], int(m.group(2) or 0))


def load_vuln_db() -> dict:
    path = pathlib.Path(_DB_FILE)
    if not path.is_file():
        raise ApiError(E_INTERNAL, f"漏洞特征库缺失：{path.name}", 500,
                       hint="请确认 rules/vulnerability/vuln-db.json 随发布包一同部署")
    try:
        mtime = path.stat().st_mtime
    except OSError as exc:
        raise ApiError(E_INTERNAL, f"漏洞特征库无法读取：{exc}", 500)
    if _CACHE["data"] is None or _CACHE["mtime"] != mtime:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ApiError(E_INTERNAL, f"漏洞特征库解析失败：{exc}", 500)
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise ApiError(E_INTERNAL, "漏洞特征库格式不正确（缺少 entries 数组）", 500)
        _CACHE.update({"mtime": mtime, "data": data})
    return _CACHE["data"]


def db_info() -> dict:
    data = load_vuln_db()
    return {
        "version": data.get("version") or "unknown",
        "updated_at": data.get("updated_at") or "",
        "notes": data.get("notes") or "",
        "cve_count": len(data.get("entries") or []),
        "port_count": len(data.get("risky_ports") or []),
        "cves": [
            {"id": e.get("id"), "title": e.get("title"), "severity": e.get("severity"),
             "packages": e.get("packages") or [], "fixed": e.get("fixed") or ""}
            for e in (data.get("entries") or [])
        ],
        "risky_ports": [
            {"port": p.get("port"), "proto": p.get("proto") or "tcp",
             "service": p.get("service"), "severity": p.get("severity")}
            for p in (data.get("risky_ports") or [])
        ],
    }


def match_entry(entry: dict, packages: dict[str, str]) -> dict | None:
    """检查某个 CVE 特征是否命中已安装包；命中返回 {package, version}。"""
    gte = parse_version(entry.get("gte")) if entry.get("gte") else None
    lt = parse_version(entry.get("lt")) if entry.get("lt") else None
    if entry.get("gte") and gte is None:
        return None
    if entry.get("lt") and lt is None:
        return None
    for pkg in entry.get("packages") or []:
        version = packages.get(pkg)
        if not version:
            continue
        key = parse_version(version)
        if key is None:
            continue
        if gte is not None and key < gte:
            continue
        if lt is not None and key >= lt:
            continue
        return {"package": pkg, "version": version}
    return None


def evaluate_facts(facts: dict, vuln_db: dict) -> list[dict]:
    """用一台主机的事实（packages/kernel/ports）匹配特征库，返回风险项列表。"""
    findings: list[dict] = []
    packages = facts.get("packages") or {}
    for entry in vuln_db.get("entries") or []:
        hit = match_entry(entry, packages)
        if not hit:
            continue
        findings.append({
            "kind": "cve",
            "id": entry.get("id") or "",
            "title": entry.get("title") or "",
            "severity": entry.get("severity") or "medium",
            "severity_label": SEV_LABEL.get(entry.get("severity") or "", entry.get("severity") or ""),
            "component": f"{hit['package']} {hit['version']}",
            "package": hit["package"],
            "version": hit["version"],
            "fixed": entry.get("fixed") or "",
            "advice": entry.get("advice") or "",
            "confidence": entry.get("confidence") or "中",
            "note": entry.get("note") or "",
            "ref": entry.get("ref") or "",
            "evidence": f"已安装 {hit['package']} {hit['version']}",
        })

    port_rules = {(p.get("port"), p.get("proto") or "tcp"): p for p in (vuln_db.get("risky_ports") or [])}
    for port in facts.get("ports") or []:
        if not port.get("exposed"):
            continue
        proto = port.get("proto") or "tcp"
        meta = port_rules.get((port.get("port"), proto)) or port_rules.get((port.get("port"), "tcp"))
        if not meta:
            continue
        sev = meta.get("severity") or "medium"
        findings.append({
            "kind": "exposure",
            "id": f"EXPOSE-{port.get('port')}/{proto}",
            "title": f"高危端口对外监听：{meta.get('service') or port.get('port')}（{port.get('port')}/{proto}）",
            "severity": sev,
            "severity_label": SEV_LABEL.get(sev, sev),
            "component": f"{port.get('addr')}:{port.get('port')}/{proto}",
            "package": "",
            "version": "",
            "fixed": "关闭该端口，或仅监听 127.0.0.1 / 内网地址并配置防火墙白名单",
            "advice": meta.get("advice") or "",
            "confidence": "高",
            "note": "依据主机当前监听套接字（ss/netstat）判定。",
            "ref": "",
            "evidence": f"监听 {port.get('addr')}:{port.get('port')}/{proto}，对外可达",
        })

    findings.sort(key=lambda f: (-SEV_RANK.get(f.get("severity"), 0), f.get("kind") or "", f.get("id") or ""))
    return findings


def _counts(findings: list[dict]) -> dict:
    counts = {k: 0 for k in SEV_RANK}
    for f in findings:
        sev = f.get("severity") or "medium"
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _clean_ids(asset_ids) -> list[str]:
    if not isinstance(asset_ids, list) or not asset_ids:
        raise ApiError(E_PARAM, "请至少选择一台主机", 422)
    clean: list[str] = []
    for item in asset_ids:
        if not isinstance(item, str) or not item.strip():
            raise ApiError(E_PARAM, "主机编号必须是非空字符串数组", 422)
        aid = item.strip()
        if aid not in clean:
            clean.append(aid)
    if len(clean) > MAX_HOSTS:
        raise ApiError(E_PARAM, f"一次最多扫描 {MAX_HOSTS} 台主机", 422)
    return clean


def scan(asset_ids, user: dict) -> dict:
    require(user, "order.write", "漏洞扫描")
    clean = _clean_ids(asset_ids)
    vuln_db = load_vuln_db()
    ex = get_executor()
    hosts_out: list[dict] = []
    for aid in clean:
        try:
            row = assets_svc.raw_asset(aid)
        except ApiError as exc:
            hosts_out.append({"asset_id": aid, "hostname": aid, "management_ip": "", "os_label": "",
                              "os_family": "", "environment": "", "environment_label": "",
                              "ok": False, "error": exc.message, "findings": [],
                              "counts": _counts([]), "facts": {}})
            continue
        os_label = f"{row['os_name']} {row['os_version']}"
        env_label = policy.ENV_LABEL.get(row["environment"], row["environment"])
        base = {
            "asset_id": row["id"], "hostname": row["hostname"], "management_ip": row["management_ip"],
            "os_label": os_label, "os_family": row["os_family"], "environment": row["environment"],
            "environment_label": env_label,
        }
        try:
            facts = ex.collect_scan_facts(dict(row))
        except Exception as exc:  # noqa: BLE001 - 单台失败隔离
            facts = {"error": f"采集主机信息失败：{exc}"}
        if facts.get("error"):
            hosts_out.append({**base, "ok": False, "error": facts["error"], "findings": [],
                              "counts": _counts([]), "facts": {}})
            continue
        findings = evaluate_facts(facts, vuln_db)
        exposed = [p for p in (facts.get("ports") or []) if p.get("exposed")]
        hosts_out.append({
            **base, "ok": True, "error": None, "findings": findings, "counts": _counts(findings),
            "facts": {
                "package_count": len(facts.get("packages") or {}),
                "kernel": facts.get("kernel") or "",
                "listening_exposed": exposed[:20],
                "listening_total": len(facts.get("ports") or []),
            },
        })
        db.update("assets", "id", aid, {"status": "online", "updated_at": db.utcnow()})

    total_findings = sum(len(h["findings"]) for h in hosts_out)
    by_sev = {k: 0 for k in SEV_RANK}
    for h in hosts_out:
        for sev, n in h["counts"].items():
            by_sev[sev] = by_sev.get(sev, 0) + n
    scan_id = db.next_id("VSCAN")
    payload = {
        "id": scan_id,
        "created_at": db.utcnow(),
        "created_by": user["username"],
        "executor": ex.name,
        "simulated": ex.simulated,
        "db_version": vuln_db.get("version") or "unknown",
        "db": {"version": vuln_db.get("version") or "unknown",
               "updated_at": vuln_db.get("updated_at") or "",
               "notes": vuln_db.get("notes") or ""},
        "summary": {
            "hosts": len(hosts_out),
            "hosts_failed": sum(1 for h in hosts_out if not h["ok"]),
            "hosts_with_findings": sum(1 for h in hosts_out if h["findings"]),
            "findings": total_findings,
            "by_severity": by_sev,
        },
        "hosts": hosts_out,
    }
    db.insert("vuln_scans", {"id": scan_id, "created_by": user["username"],
                             "created_at": payload["created_at"],
                             "payload": json.dumps(payload, ensure_ascii=False)})
    from ..core import audit

    audit.audit(user["username"], "vuln.scan", scan_id,
                detail={"hosts": len(hosts_out), "findings": total_findings, "by_severity": by_sev})
    return payload


def list_scans(limit: int = 20) -> list[dict]:
    rows = db.query("SELECT * FROM vuln_scans ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (max(1, min(int(limit), 100)),))
    out = []
    for row in rows:
        payload = db.dec(row["payload"], {}) or {}
        out.append({
            "id": row["id"], "created_by": row["created_by"], "created_at": row["created_at"],
            "summary": payload.get("summary") or {},
            "db_version": payload.get("db_version") or "",
        })
    return out


def get_scan(scan_id: str) -> dict:
    row = db.query_one("SELECT * FROM vuln_scans WHERE id=?", (scan_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "扫描记录不存在", 404)
    return db.dec(row["payload"], {}) or {}
