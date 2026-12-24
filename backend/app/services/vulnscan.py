"""轻量漏洞扫描：发行版安全通告版本比对 + 高危监听端口暴露检查。

数据来源（两层，均离线读取，扫描本身不联网）：
1. 同步库 `CHSM_VAR_DIR/vuln/vuln-db.jsonl.gz`（由 vulnsync 从 OSV / Ubuntu OVAL 生成）：
   按「发行版 + 版本 + 包名 + 修复版本」比对，修复版本来自各发行版官方通告，
   能规避上游版本区间在回移植补丁上的误报。存在同步库时，内置基础规则不参与 CVE 比对。
2. 内置基础规则库 `rules/vulnerability/vuln-db.json`：少量常见组件的上游版本区间与高危端口规则（端口规则始终生效）。

边界：
- 扫描只读：采集已安装包版本、内核、监听端口，不修改主机；不做 PoC 探测、不扫 Web 漏洞；
- 不对内核、服务指纹单独做 CVE 匹配；
- 同步库只收录官方已给出修复版本的条目；同步库未收录的 RPM 发行版（如 CTyunOS、麒麟）改读
  目标机仓库自带的安全通告（dnf updateinfo，只读），仍无法获取时仅做端口检查并明确标注。
"""

from __future__ import annotations

import gzip
import json
import pathlib
import re
import threading

from ..core import config, db
from ..core.auth import require
from ..core.errors import ApiError, E_INTERNAL, E_NOT_FOUND, E_PARAM
from ..executors.base import get_executor
from . import advisory_text, assets as assets_svc
from . import policy, vulnsync, vulnver

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
MAX_HOSTS = 50

_DB_FILE = config.RULES_DIR / "vulnerability" / "vuln-db.json"
_CACHE: dict = {"mtime": None, "data": None}
_SYNC_CACHE: dict = {"key": None, "data": None}
_META_CACHE: dict = {"key": None, "meta": None}
_SYNC_LOCK = threading.Lock()
_SYNC_FILE = "vuln-db.jsonl.gz"

_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:p(\d+))?")


def parse_version(text: str) -> tuple[int, int, int, int] | None:
    """把版本串归一化为 (major, minor, patch, p-level) 便于比较。

    仅用于内置基础规则（上游版本区间）；发行版同步库改用 vulnver 的 dpkg/rpm/apk 精确比较。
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


def synced_db_path() -> pathlib.Path:
    return config.VAR_DIR / "vuln" / _SYNC_FILE


def _read_synced_meta(path: pathlib.Path, st) -> dict:
    """只读取同步库 gzip 首行元数据（毫秒级），不构建全量比对索引。"""
    key = (str(path), st.st_mtime_ns, st.st_size)
    if _META_CACHE["key"] == key:
        return _META_CACHE["meta"]
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            meta = json.loads(fh.readline())
    except (OSError, ValueError, EOFError) as exc:
        raise ApiError(E_INTERNAL, f"同步漏洞库读取失败：{exc}", 500,
                       hint="可在漏洞扫描页重新同步，或删除该文件退回内置基础规则库")
    if not isinstance(meta, dict) or meta.get("format") != vulnsync.FORMAT:
        raise ApiError(E_INTERNAL, "同步漏洞库格式不匹配", 500,
                       hint="请在漏洞扫描页重新同步漏洞库")
    _META_CACHE.update({"key": key, "meta": meta})
    return meta


def load_synced_meta() -> dict:
    """读取同步库元数据（供页面展示，不触发 24MB 级索引构建）。"""
    path = synced_db_path()
    try:
        st = path.stat()
    except OSError:
        return {"meta": None, "path": None, "size": 0}
    return {"meta": _read_synced_meta(path, st), "path": str(path), "size": st.st_size}


def load_synced_db() -> dict:
    """读取同步库并建立 (发行版, 版本, 包名) → 通告行 的内存索引；不存在时返回空库。"""
    path = synced_db_path()
    try:
        st = path.stat()
    except OSError:
        return {"meta": None, "index": {}, "path": None}
    key = (str(path), st.st_mtime_ns, st.st_size)
    if _SYNC_CACHE["key"] == key:
        return _SYNC_CACHE["data"]
    with _SYNC_LOCK:
        if _SYNC_CACHE["key"] == key:
            return _SYNC_CACHE["data"]
        index: dict = {}
        meta: dict = {}
        try:
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                meta = json.loads(fh.readline())
                if not isinstance(meta, dict) or meta.get("format") != vulnsync.FORMAT:
                    raise ValueError("格式标识不匹配")
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(r, list) or len(r) < 9:
                        continue
                    distro, rel, pkg, fixed, adv, sev_code, title, cves, ref = r[:9]
                    sev = vulnsync.SEV_FROM_CODE.get(sev_code, "medium")
                    index.setdefault((distro, rel, pkg), []).append((fixed, adv, sev, title, cves, ref))
        except (OSError, ValueError, EOFError) as exc:
            raise ApiError(E_INTERNAL, f"同步漏洞库读取失败：{exc}", 500,
                           hint="可在漏洞扫描页重新同步，或删除该文件退回内置基础规则库")
        data = {"meta": meta, "index": index, "path": str(path)}
        _META_CACHE.update({"key": key, "meta": meta})
        _SYNC_CACHE.update({"key": key, "data": data})
        return data


def warm_synced_db() -> None:
    """后台预热同步库索引（启动后调用），避免首次扫描/加载时现读 24MB 级文件。"""
    try:
        if synced_db_path().is_file():
            load_synced_db()
    except Exception:  # noqa: BLE001 - 预热失败不影响服务启动，后续按需仍会重试并报错
        pass


def _host_scope(facts: dict, synced_meta: dict | None) -> str:
    osr = facts.get("os_release") or {}
    oid = (osr.get("id") or "").strip().lower()
    distro, rel, pkg_sys = vulnver.host_target(oid, osr.get("version_id") or "", osr.get("version") or "")
    if facts.get("native_advisory_ok"):
        label = vulnsync.DISTRO_LABEL.get(oid, oid or "未知发行版")
        base = f"{label} {osr.get('version_id') or ''}".strip()
        return f"{base} · 发行版仓库安全通告（{facts.get('native_advisory_source') or 'dnf updateinfo'}）"
    if not synced_meta:
        return "内置基础规则库（未同步发行版漏洞库）"
    risk = vulnver.centos_stream_risk(osr, distro)
    if not distro or not rel:
        base = f"{osr.get('id') or '未知发行版'} {osr.get('version_id') or ''}".strip()
        msg = f"{base} · 已同步库未收录，仅检查端口"
        if facts.get("native_advisory_error"):
            msg += f"（{facts['native_advisory_error']}）"
        if risk:
            msg += f"；风险提示：{risk}"
        return msg
    label = vulnsync.DISTRO_LABEL.get(distro, distro)
    base = f"{label} {rel}".strip()
    if not vulnver.synced_release_supported(distro, rel, synced_meta):
        msg = f"{base} · 已同步库未收录，仅检查端口"
        supported = vulnver.SUPPORTED_SERIES.get(distro)
        if supported:
            msg += f"（当前同步库仅覆盖 {label} {' / '.join(supported)}）"
        if facts.get("native_advisory_error"):
            msg += f"（{facts.get('native_advisory_error')}）"
        if risk:
            msg += f"；风险提示：{risk}"
        return msg
    scope = f"{base} · 发行版修复版本库（{pkg_sys}）"
    if risk:
        scope += f"；风险提示：{risk}"
    return scope


def db_info() -> dict:
    data = load_vuln_db()
    synced = load_synced_meta()
    smeta = synced.get("meta")
    state = vulnsync.sync_state()
    size_bytes = synced.get("size") or 0
    return {
        "mode": "synced" if smeta else "builtin",
        "version": (smeta or {}).get("db_version") or data.get("version") or "unknown",
        "updated_at": (smeta or {}).get("built_at") or data.get("updated_at") or "",
        "notes": (smeta or {}).get("notes") or data.get("notes") or "",
        "builtin_version": data.get("version") or "",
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
        "synced": None if not smeta else {
            "present": True,
            "db_version": smeta.get("db_version") or "",
            "built_at": smeta.get("built_at") or "",
            "records": smeta.get("records") or 0,
            "size_bytes": size_bytes,
            "distros": smeta.get("distros") or {},
            "sources": smeta.get("sources") or {},
            "notes": smeta.get("notes") or "",
        },
        "sync": {
            "running": bool(state.get("running")),
            "ok": state.get("ok"),
            "message": state.get("message") or "",
            "progress": state.get("progress") or "",
            "started_at": state.get("started_at") or "",
            "finished_at": state.get("finished_at") or "",
        },
    }


def match_entry(entry: dict, packages: dict[str, str]) -> dict | None:
    """检查某个内置 CVE 特征是否命中已安装包；命中返回 {package, version}。"""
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


def evaluate_synced(facts: dict, synced: dict) -> list[dict]:
    """用发行版同步库比对一台主机的事实，返回 CVE 命中项。"""
    index = synced.get("index") or {}
    if not index:
        return []
    osr = facts.get("os_release") or {}
    distro, rel, default_sys = vulnver.host_target(osr.get("id"), osr.get("version_id"), osr.get("version") or "")
    if not distro or not rel:
        return []
    if not vulnver.synced_release_supported(distro, rel, synced.get("meta") or {}):
        return []
    syn_rel = vulnver.synced_release_key(distro, rel)
    pkg_sys = facts.get("pkg_system") or default_sys
    packages = facts.get("packages") or {}
    pkg_src = facts.get("pkg_source") or {}
    distro_label = vulnsync.DISTRO_LABEL.get(distro, distro)
    risk_note = vulnver.centos_stream_risk(osr, distro)
    hits: dict[str, tuple] = {}
    for name, ver in packages.items():
        src = pkg_src.get(name) or []
        lookups = [(name, ver)]
        if len(src) >= 1 and src[0] and src[0] != name:
            sver = src[1] if len(src) > 1 and src[1] else ver
            lookups.append((src[0], sver))
        for lname, lver in lookups:
            rows = index.get((distro, syn_rel, lname))
            if not rows:
                continue
            for fixed, adv, sev, title, cves, ref in rows:
                if not fixed or vulnver.compare_version(pkg_sys, lver, fixed) >= 0:
                    continue
                for cve in str(cves or "").split(","):
                    cve = cve.strip()
                    if not cve:
                        continue
                    cand = (fixed, adv, sev, title, ref, name, ver)
                    prev = hits.get(cve)
                    if prev is None:
                        hits[cve] = cand
                        continue
                    better_sev = SEV_RANK.get(sev, 0) > SEV_RANK.get(prev[2], 0)
                    same_sev_lower_fix = (
                        SEV_RANK.get(sev, 0) == SEV_RANK.get(prev[2], 0)
                        and vulnver.compare_version(pkg_sys, fixed, prev[0]) < 0
                    )
                    if better_sev or same_sev_lower_fix:
                        hits[cve] = cand
    out: list[dict] = []
    for cve, (fixed, adv, sev, title, ref, name, ver) in hits.items():
        out.append({
            "kind": "cve",
            "id": cve,
            "title": title or adv,
            "severity": sev,
            "severity_label": SEV_LABEL.get(sev, sev),
            "component": f"{name} {ver}",
            "package": name,
            "version": ver,
            "fixed": fixed,
            "advice": f"升级 {name} 到 {fixed} 或更高版本（使用发行版包管理器更新并重启相关服务）",
            "confidence": "高",
            "note": f"依据 {distro_label} {rel} 官方安全通告 {adv} 的修复版本比对；{pkg_sys} 版本语义；"
                    "模块流 / ESM 等定制通道请结合复核。"
                    + (f" 风险提示：{risk_note}。" if risk_note else ""),
            "ref": ref or "",
            "evidence": f"已安装 {name} {ver}，低于修复版本 {fixed}",
        })
    return out


def evaluate_native(facts: dict, distro_label: str = "") -> list[dict]:
    """用目标机仓库安全通告（dnf updateinfo）生成命中项。

    面向同步库未收录的 RPM 发行版（如 CTyunOS）：修复版本与严重级来自发行版自己的仓库通告，
    不跨发行版套用上游数据。按 (CVE, 包名) 去重：同一 CVE 出现在多个通告时保留更高严重级或更高修复版本；
    没有 CVE 编号的通告以通告号作为 id。
    """
    installed = facts.get("packages") or {}
    source = facts.get("native_advisory_source") or "dnf updateinfo"
    label = distro_label or ((facts.get("os_release") or {}).get("id") or "发行版")
    hits: dict[tuple[str, str], dict] = {}
    for adv in facts.get("native_advisories") or []:
        adv_id = (adv.get("id") or "").strip()
        sev = adv.get("severity") or "medium"
        if sev not in SEV_RANK:
            sev = "medium"
        adv_title = advisory_text.clean_advisory_text(adv.get("title") or "", limit=120)
        desc = advisory_text.clean_advisory_text(adv.get("description") or "", limit=400)
        short = desc if len(desc) <= 150 else desc[:147].rstrip() + "…"
        title = short or adv_title or adv_id
        ids = [c for c in (adv.get("cves") or []) if c] or ([adv_id] if adv_id else [])
        for row in adv.get("packages") or []:
            name = row.get("package") or ""
            fixed = row.get("version") or ""
            if not name:
                continue
            ver = installed.get(name) or ""
            for fid in ids:
                cand = {
                    "kind": "cve",
                    "id": fid,
                    "title": title,
                    "severity": sev,
                    "severity_label": SEV_LABEL.get(sev, sev),
                    "component": f"{name} {ver}".strip(),
                    "package": name,
                    "version": ver,
                    "fixed": fixed,
                    "advice": f"升级 {name} 到 {fixed} 或更高版本（使用发行版包管理器更新并重启相关服务）",
                    "confidence": "高",
                    "note": f"依据 {label} 官方安全通告 {adv_id}（{source}）；rpm 版本语义。"
                            + (f" {desc[:200]}" if desc else ""),
                    "ref": "",
                    "evidence": f"已安装 {name} {ver}，低于修复版本 {fixed}（通告 {adv_id}）".strip(),
                    "advisory": adv_id,
                }
                key = (fid, name)
                prev = hits.get(key)
                if prev is None:
                    hits[key] = cand
                    continue
                better_sev = SEV_RANK.get(sev, 0) > SEV_RANK.get(prev["severity"], 0)
                higher_fix = (
                    SEV_RANK.get(sev, 0) == SEV_RANK.get(prev["severity"], 0)
                    and fixed and prev.get("fixed")
                    and vulnver.compare_version("rpm", fixed, prev["fixed"]) > 0
                )
                if better_sev or higher_fix:
                    hits[key] = cand
    return list(hits.values())


def evaluate_facts(facts: dict, vuln_db: dict, synced: dict | None = None) -> list[dict]:
    """用一台主机的事实（packages/kernel/ports）匹配漏洞库，返回风险项列表。

    传入带索引的 synced（同步库）时，CVE 比对走发行版修复版本，内置基础规则不再参与；
    高危端口规则始终来自内置规则。
    """
    findings: list[dict] = []
    have_synced = bool(synced and synced.get("index"))
    if have_synced:
        findings.extend(evaluate_synced(facts, synced or {}))
    else:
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

    osr = facts.get("os_release") or {}
    os_id = (osr.get("id") or "").strip().lower()
    findings.extend(evaluate_native(facts, vulnsync.DISTRO_LABEL.get(os_id, osr.get("id") or "")))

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
    synced = load_synced_db()
    smeta = synced.get("meta")
    ex = get_executor()
    hosts_out: list[dict] = []
    for aid in clean:
        try:
            row = assets_svc.raw_asset(aid)
        except ApiError as exc:
            hosts_out.append({"asset_id": aid, "hostname": aid, "management_ip": "", "os_label": "",
                              "os_family": "", "environment": "", "environment_label": "",
                              "ok": False, "error": exc.message, "findings": [], "scope": "",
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
            hosts_out.append({**base, "ok": False, "error": facts["error"], "findings": [], "scope": "",
                              "counts": _counts([]), "facts": {}})
            continue
        scope = _host_scope(facts, smeta)
        findings = evaluate_facts(facts, vuln_db, synced)
        exposed = [p for p in (facts.get("ports") or []) if p.get("exposed")]
        hosts_out.append({
            **base, "ok": True, "error": None, "findings": findings, "counts": _counts(findings),
            "scope": scope,
            "facts": {
                "package_count": len(facts.get("packages") or {}),
                "kernel": facts.get("kernel") or "",
                "listening_exposed": exposed[:20],
                "listening_total": len(facts.get("ports") or []),
                "pkg_system": facts.get("pkg_system") or "",
                "distro": (facts.get("os_release") or {}).get("id") or "",
                "distro_version": (facts.get("os_release") or {}).get("version_id") or "",
                "advisory_source": (facts.get("native_advisory_source") or "") if facts.get("native_advisory_ok") else "",
                "advisory_count": len(facts.get("native_advisories") or []),
            },
        })
        db.update("assets", "id", aid, {"status": "online", "status_detail": "", "updated_at": db.utcnow()})

    total_findings = sum(len(h["findings"]) for h in hosts_out)
    by_sev = {k: 0 for k in SEV_RANK}
    for h in hosts_out:
        for sev, n in h["counts"].items():
            by_sev[sev] = by_sev.get(sev, 0) + n
    scan_id = db.next_id("VSCAN")
    db_version = (smeta or {}).get("db_version") or vuln_db.get("version") or "unknown"
    payload = {
        "id": scan_id,
        "created_at": db.utcnow(),
        "created_by": user["username"],
        "executor": ex.name,
        "simulated": ex.simulated,
        "db_version": db_version,
        "db": {
            "version": db_version,
            "updated_at": (smeta or {}).get("built_at") or vuln_db.get("updated_at") or "",
            "notes": (smeta or {}).get("notes") or vuln_db.get("notes") or "",
            "mode": "synced" if smeta else "builtin",
            "records": (smeta or {}).get("records") or 0,
        },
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
                detail={"hosts": len(hosts_out), "findings": total_findings, "by_severity": by_sev,
                        "db_mode": payload["db"]["mode"]})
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


def _sanitize_scan_payload(payload: dict) -> dict:
    """读取历史扫描结果时清洗仓库通告文本（旧版本直接截断过列表字面量，展示会像乱码）。"""
    if not isinstance(payload, dict):
        return payload
    for host in payload.get("hosts") or []:
        if not isinstance(host, dict):
            continue
        for f in host.get("findings") or []:
            if not isinstance(f, dict) or not f.get("advisory"):
                continue
            if f.get("title"):
                clean_title = advisory_text.clean_advisory_text(f["title"], limit=150)
                # 旧记录只存了截断后的转发邮件头时，清洗后可能为空或只剩标题碎片：退回通告级说明
                f["title"] = (clean_title if len(clean_title) >= 20
                              else f"安全通告 {f.get('advisory') or ''} 的修复项（详见发行版安全公告）".strip())
            note = f.get("note") or ""
            if note:
                head, sep, tail = note.partition("rpm 版本语义。")
                if sep:
                    f["note"] = (head + sep + " " + advisory_text.clean_advisory_text(tail, limit=200)).strip()
                else:
                    f["note"] = advisory_text.clean_advisory_text(note, limit=400)
    return payload


def get_scan(scan_id: str) -> dict:
    row = db.query_one("SELECT * FROM vuln_scans WHERE id=?", (scan_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "扫描记录不存在", 404)
    return _sanitize_scan_payload(db.dec(row["payload"], {}) or {})


def start_sync(user: dict) -> dict:
    require(user, "system.admin", "同步漏洞库")
    try:
        state = vulnsync.start_async(user)
    except RuntimeError as exc:
        raise ApiError(E_PARAM, str(exc), 409)
    return state
