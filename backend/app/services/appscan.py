"""应用漏洞扫描（公网暴露面主动探测）。

与系统漏洞扫描（读取主机内已安装软件包版本）互补：这里从网络侧主动连接目标地址，
发现开放端口、识别服务与版本，再匹配应用漏洞规则、高危暴露端口与配置弱项。
默认探测目标为资产登记的业务（私网）IP，未登记时回退管理 IP；可显式选择管理 IP。

只读边界：只做 TCP connect、读取服务横幅、发送只读 HTTP GET 与 Redis INFO / Memcached version，
不登录、不爆破、不执行漏洞利用、不修改目标主机与平台资产状态。
"""

from __future__ import annotations

import ipaddress
import json
from concurrent.futures import ThreadPoolExecutor

from ..core import audit, db
from ..core.auth import require
from ..core.errors import ApiError, E_NOT_FOUND, E_PARAM
from . import appvuln, appvulnsync, assets as assets_svc, netprobe
from . import policy

SEV_RANK = appvuln.SEV_RANK
MAX_HOSTS = 50
MAX_PORTS = 512
TARGET_MODES = {"business": "业务私网 IP", "management": "管理 IP"}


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


def _clean_ports(ports) -> list[int]:
    if ports is None:
        return list(netprobe.DEFAULT_PORTS)
    if not isinstance(ports, list) or not ports:
        raise ApiError(E_PARAM, "ports 必须是非空端口数组（1-65535）", 422)
    if len(ports) > MAX_PORTS:
        raise ApiError(E_PARAM, f"单次最多指定 {MAX_PORTS} 个端口", 422)
    out: list[int] = []
    for p in ports:
        if isinstance(p, bool) or not isinstance(p, int):
            raise ApiError(E_PARAM, "端口必须是整数", 422)
        if p < 1 or p > 65535:
            raise ApiError(E_PARAM, f"端口超出范围：{p}", 422)
        if p not in out:
            out.append(p)
    return sorted(out)


def _target_for(row: dict, mode: str) -> tuple[str, str]:
    biz = (row.get("business_ip") or "").strip()
    mgmt = (row.get("management_ip") or "").strip()
    if mode == "management":
        return mgmt, "管理 IP"
    if biz:
        return biz, "业务私网 IP"
    return mgmt, "管理 IP（未登记业务 IP）"


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address((text or "").strip())
        return True
    except ValueError:
        return False


def _fallback_target(row: dict, mode: str, target: str) -> tuple[str, str] | None:
    """业务私网 IP 无响应时的回退目标：资产另登记了不同的合法管理 IP 才回退。

    典型场景：云主机把公网 IP 登记为管理 IP、VPC 私网 IP 登记为业务 IP，而平台部署在
    VPC 之外，私网 IP 不可达；此时自动改用管理 IP 重试，避免误报「目标无响应」。
    """
    if mode != "business" or not target:
        return None
    mgmt = (row.get("management_ip") or "").strip()
    if not mgmt or mgmt == target or not _valid_ip(mgmt):
        return None
    return mgmt, "管理 IP（业务私网 IP 无响应回退）"


def meta() -> dict:
    pack = appvuln.load_pack()
    info = appvuln.pack_info()
    # NVD 库覆盖的产品中，探测引擎当前真正能自动识别的产品（其余产品仅同步了记录，引擎不会产出对应指纹）
    detectable = [p["product"] for p in info["library_products"] if p["product"] in netprobe.RECOGNIZED_PRODUCTS]
    return {
        **info,
        "library_detectable_products": detectable,
        "library_detectable_count": len(detectable),
        "engine": {
            "name": netprobe.ENGINE_NAME,
            "version": netprobe.ENGINE_VERSION,
            "description": "纯 Python 标准库探测引擎（TCP connect + 服务横幅 + TLS/HTTP 指纹），不依赖 nmap 或第三方包",
        },
        "default_ports": len(netprobe.DEFAULT_PORTS),
        "target_modes": [{"value": k, "label": v} for k, v in TARGET_MODES.items()],
        "limits": {"max_hosts": MAX_HOSTS, "max_ports": MAX_PORTS},
        "library": {**appvuln.library_status(), "sync": appvulnsync.state()},
    }


def _summary(hosts: list[dict]) -> dict:
    by_sev = {k: 0 for k in SEV_RANK}
    findings = 0
    ports_open = 0
    for h in hosts:
        for sev, n in (h.get("counts") or {}).items():
            by_sev[sev] = by_sev.get(sev, 0) + n
        findings += len(h.get("findings") or [])
        ports_open += len(h.get("open_ports") or [])
    return {
        "hosts": len(hosts),
        "hosts_failed": sum(1 for h in hosts if not h.get("ok")),
        "hosts_no_response": sum(1 for h in hosts if h.get("ok") and not h.get("reachable")),
        "hosts_with_findings": sum(1 for h in hosts if h.get("findings")),
        "findings": findings,
        "by_severity": by_sev,
        "ports_open": ports_open,
    }


def scan(asset_ids, user: dict, target_mode=None, ports=None, deep=None) -> dict:
    require(user, "order.write", "应用漏洞扫描")
    clean = _clean_ids(asset_ids)
    mode = "business" if target_mode is None else target_mode
    if not isinstance(mode, str) or mode not in TARGET_MODES:
        raise ApiError(E_PARAM, "target_mode 仅支持 business（业务私网 IP）或 management（管理 IP）", 422)
    if deep is None:
        deep = False
    if not isinstance(deep, bool):
        raise ApiError(E_PARAM, "deep 必须是布尔值", 422)
    port_list = _clean_ports(ports)
    pack = appvuln.load_pack()
    appdb = appvuln.load_library()
    lib_meta = {
        "available": bool(appdb),
        "generated_at": (appdb or {}).get("generated_at") or "",
        "record_count": sum(len(v) for v in (appdb or {}).get("records", {}).values() if isinstance(v, list)),
    }

    def _scan_one(aid: str) -> dict:
        try:
            row = assets_svc.raw_asset(aid)
        except ApiError as exc:
            return {"asset_id": aid, "hostname": aid, "management_ip": "", "business_ip": "",
                    "target_ip": "", "target_source": "", "os_label": "", "environment": "",
                    "environment_label": "", "ok": False, "error": exc.message, "reachable": False,
                    "all_filtered": False, "open_ports": [], "findings": [], "counts": appvuln.count_severity([]),
                    "probe": {"ports_scanned": len(port_list), "states": {"open": 0, "closed": 0, "filtered": 0},
                              "duration_ms": 0}}
        target, source = _target_for(row, mode)
        base = {
            "asset_id": row["id"], "hostname": row["hostname"],
            "management_ip": row["management_ip"], "business_ip": row.get("business_ip") or "",
            "target_ip": target, "target_source": source,
            "os_label": f"{row['os_name']} {row['os_version']}".strip(),
            "environment": row["environment"],
            "environment_label": policy.ENV_LABEL.get(row["environment"], row["environment"]),
        }
        if not target:
            return {**base, "ok": False, "error": "资产没有可用的目标 IP", "reachable": False, "all_filtered": False,
                    "open_ports": [], "findings": [], "counts": appvuln.count_severity([]),
                    "probe": {"ports_scanned": len(port_list), "states": {"open": 0, "closed": 0, "filtered": 0},
                              "duration_ms": 0}}
        if not _valid_ip(target):
            return {**base, "ok": False, "error": f"目标地址不是合法 IP：{target}", "reachable": False,
                    "all_filtered": False, "open_ports": [], "findings": [],
                    "counts": appvuln.count_severity([]),
                    "probe": {"ports_scanned": len(port_list), "states": {"open": 0, "closed": 0, "filtered": 0},
                              "duration_ms": 0}}
        try:
            probe = netprobe.probe_host(target, ports=port_list, deep=deep)
        except Exception as exc:  # noqa: BLE001 - 单台失败隔离
            return {**base, "ok": False, "error": f"探测失败：{exc}", "reachable": False, "all_filtered": False,
                    "open_ports": [], "findings": [], "counts": appvuln.count_severity([]),
                    "probe": {"ports_scanned": len(port_list), "states": {"open": 0, "closed": 0, "filtered": 0},
                              "duration_ms": 0}}
        extra: dict = {}
        # 业务私网 IP 完全无响应时，若另登记了不同的管理 IP，自动回退重试一次。
        # 成功则改用管理 IP 的结果并标注来源；仍无响应则保留业务 IP 结果并记录已尝试的回退地址。
        if mode == "business" and not probe.get("reachable"):
            fb = _fallback_target(row, mode, target)
            if fb:
                fb_target, fb_source = fb
                try:
                    probe_mgmt = netprobe.probe_host(fb_target, ports=port_list, deep=deep)
                except Exception:  # noqa: BLE001 - 回退失败保留原业务 IP 结果
                    probe_mgmt = None
                if probe_mgmt is not None and probe_mgmt.get("reachable"):
                    extra["fallback_from"] = target
                    extra["fallback_from_source"] = source
                    target, source = fb_target, fb_source
                    probe = probe_mgmt
                    base = {**base, "target_ip": target, "target_source": source}
                else:
                    extra["fallback_tried_ip"] = fb_target
        findings = appvuln.evaluate_probe(probe, pack, appdb)
        return {
            **base, "ok": True, "error": None,
            "reachable": probe.get("reachable", False),
            "all_filtered": probe.get("all_filtered", False),
            "open_ports": probe.get("open_ports") or [],
            "findings": findings,
            "counts": appvuln.count_severity(findings),
            "probe": {
                "ports_scanned": probe.get("ports_scanned", 0),
                "states": probe.get("states") or {},
                "duration_ms": probe.get("duration_ms", 0),
                "engine": probe.get("engine") or "",
            },
            **extra,
        }

    # 多主机并发（每台内部已是多线程端口探测；主机并发度限制为 2 避免端口探测线程过量）
    if len(clean) == 1:
        hosts = [_scan_one(clean[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(2, len(clean))) as pool:
            hosts = list(pool.map(_scan_one, clean))

    summary = _summary(hosts)
    scan_id = db.next_id("ASCAN")
    payload = {
        "id": scan_id,
        "created_at": db.utcnow(),
        "created_by": user["username"],
        "engine": f"{netprobe.ENGINE_NAME}/{netprobe.ENGINE_VERSION}",
        "target_mode": mode,
        "target_mode_label": TARGET_MODES[mode],
        "profile": {
            "name": "深度探测" if deep else "标准探测",
            "ports": len(port_list),
            "custom_ports": ports is not None,
            "deep": deep,
        },
        "rule_version": pack.get("version") or "",
        "library": lib_meta,
        "summary": summary,
        "hosts": hosts,
    }
    db.insert("app_scans", {"id": scan_id, "created_by": user["username"],
                            "created_at": payload["created_at"],
                            "payload": json.dumps(payload, ensure_ascii=False)})
    audit.audit(user["username"], "appscan.scan", scan_id,
                detail={"hosts": len(hosts), "findings": summary["findings"],
                        "by_severity": summary["by_severity"], "ports_open": summary["ports_open"],
                        "target_mode": mode, "ports": len(port_list)})
    return payload


def start_sync(user: dict) -> dict:
    """后台同步应用漏洞库（NVD API 2.0）；仅管理员可用。"""
    require(user, "system.admin", "同步应用漏洞库")
    try:
        return appvulnsync.start_async(user)
    except RuntimeError as exc:
        raise ApiError(E_PARAM, str(exc), 409)


def list_scans(limit: int = 20) -> list[dict]:
    rows = db.query("SELECT * FROM app_scans ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (max(1, min(int(limit), 100)),))
    out = []
    for row in rows:
        payload = db.dec(row["payload"], {}) or {}
        out.append({
            "id": row["id"], "created_by": row["created_by"], "created_at": row["created_at"],
            "summary": payload.get("summary") or {},
            "rule_version": payload.get("rule_version") or "",
            "target_mode": payload.get("target_mode") or "",
            "target_mode_label": payload.get("target_mode_label") or "",
        })
    return out


def get_scan(scan_id: str) -> dict:
    row = db.query_one("SELECT * FROM app_scans WHERE id=?", (scan_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "应用漏洞扫描记录不存在", 404)
    return db.dec(row["payload"], {}) or {}
