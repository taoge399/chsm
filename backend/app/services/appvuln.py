"""应用漏洞规则：服务指纹版本匹配 + 暴露面/未授权/配置弱项判定。

规则包 `rules/appvuln/app-vuln.json` 数据外置，可随规则包更新：
- rules：产品 + 版本区间（gte/lt）匹配已知 CVE；
- risky_ports：已知不应暴露到非受信网络的端口；
- unauth_rules：可匿名读取的关键服务（Redis / Memcached / Docker API / Elasticsearch）。

所有命中项都是「疑似」：版本来自服务横幅或响应头，可能被隐藏、伪造或回移植补丁；
不包含登录后验证与漏洞利用验证。
"""

from __future__ import annotations

import json
import pathlib
import re

from ..core import config
from ..core.errors import ApiError, E_INTERNAL

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEV_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}

_PACK_FILE = config.RULES_DIR / "appvuln" / "app-vuln.json"
_CACHE: dict = {"mtime": None, "data": None}

_VER_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:p(\d+))?")


def load_pack() -> dict:
    path = pathlib.Path(_PACK_FILE)
    if not path.is_file():
        raise ApiError(E_INTERNAL, f"应用漏洞规则包缺失：{path.name}", 500,
                       hint="请确认 rules/appvuln/app-vuln.json 随发布包一同部署")
    try:
        mtime = path.stat().st_mtime
    except OSError as exc:
        raise ApiError(E_INTERNAL, f"应用漏洞规则包无法读取：{exc}", 500)
    if _CACHE["data"] is None or _CACHE["mtime"] != mtime:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ApiError(E_INTERNAL, f"应用漏洞规则包解析失败：{exc}", 500)
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or not isinstance(data.get("risky_ports"), list):
            raise ApiError(E_INTERNAL, "应用漏洞规则包格式不正确（缺少 rules / risky_ports 数组）", 500)
        _CACHE.update({"mtime": mtime, "data": data})
    return _CACHE["data"]


def pack_info() -> dict:
    pack = load_pack()
    return {
        "version": pack.get("version") or "",
        "updated_at": pack.get("updated_at") or "",
        "notes": pack.get("notes") or "",
        "rule_count": len(pack.get("rules") or []),
        "risky_port_count": len(pack.get("risky_ports") or []),
        "unauth_count": len(pack.get("unauth_rules") or []),
        "products": sorted({r.get("product") for r in pack.get("rules") or [] if r.get("product")}),
        "rules": [
            {"id": r.get("id"), "product": r.get("product"), "product_label": r.get("product_label"),
             "title": r.get("title"), "severity": r.get("severity")}
            for r in pack.get("rules") or []
        ],
    }


def parse_product_version(text: str) -> tuple[int, int, int, int] | None:
    """把服务版本串归一化为 (major, minor, patch, p-level)。

    支持 `8.8p1`、`2.4.49`、`1.20.0` 等常见形态；带发行版后缀（如 `8.0.32-24`）时取数字前缀。
    """
    s = str(text or "").strip()
    if not s:
        return None
    m = _VER_RE.match(s)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2], int(m.group(2) or 0))


def version_matches(version: str, rule: dict) -> bool:
    key = parse_product_version(version)
    if key is None:
        return False
    gte = parse_product_version(rule.get("gte")) if rule.get("gte") else None
    lt = parse_product_version(rule.get("lt")) if rule.get("lt") else None
    if rule.get("gte") and gte is None:
        return False
    if rule.get("lt") and lt is None:
        return False
    if gte is not None and key < gte:
        return False
    if lt is not None and key >= lt:
        return False
    return bool(gte is not None or lt is not None)


def match_rules(port: dict, pack: dict) -> list[dict]:
    """按端口服务指纹匹配版本漏洞规则。"""
    product = (port.get("product") or "").strip().lower()
    version = (port.get("version") or "").strip()
    if not product or not version:
        return []
    out = []
    for rule in pack.get("rules") or []:
        if (rule.get("product") or "").strip().lower() != product:
            continue
        if not version_matches(version, rule):
            continue
        out.append(rule)
    return out


def _sev(value: str) -> str:
    return value if value in SEV_RANK else "medium"


def _finding(kind: str, fid: str, title: str, severity: str, *, port: dict, component: str,
             fixed: str = "", advice: str = "", confidence: str = "中", note: str = "", ref: str = "",
             evidence: str = "") -> dict:
    sev = _sev(severity)
    return {
        "kind": kind,
        "id": fid,
        "title": title,
        "severity": sev,
        "severity_label": SEV_LABEL.get(sev, sev),
        "component": component,
        "port": port.get("port") if port else 0,
        "proto": (port or {}).get("proto") or "tcp",
        "service": (port or {}).get("service") or "",
        "service_label": (port or {}).get("service_label") or "",
        "product": (port or {}).get("product") or "",
        "product_label": (port or {}).get("product_label") or "",
        "version": (port or {}).get("version") or "",
        "fixed": fixed,
        "advice": advice,
        "confidence": confidence,
        "note": note,
        "ref": ref,
        "evidence": evidence,
    }


def _component(port: dict, target: str) -> str:
    label = port.get("product_label") or port.get("service_label") or "服务"
    ver = f" {port.get('version')}" if port.get("version") else ""
    return f"{label}{ver} @ {target}:{port.get('port')}/{port.get('proto') or 'tcp'}"


def evaluate_port(port: dict, pack: dict, target: str) -> list[dict]:
    """对单个已识别端口给出风险项。"""
    findings: list[dict] = []
    pno = port.get("port")
    comp = _component(port, target)
    svc = port.get("service") or ""
    product = (port.get("product") or "").lower()
    risk_ports = {int(r["port"]): r for r in (pack.get("risky_ports") or []) if str(r.get("port", "")).isdigit()}

    # 1) 高危端口暴露
    rp = risk_ports.get(int(pno)) if isinstance(pno, int) else None
    if rp:
        findings.append(_finding(
            "exposure", f"APP-EXPOSE-{pno}", rp.get("title") or f"高危端口暴露（{pno}/tcp）",
            rp.get("severity") or "high", port=port, component=comp,
            fixed=rp.get("advice") or "关闭该端口或限制为仅内网可达",
            advice=rp.get("advice") or "",
            confidence="高" if port.get("evidence") else "中",
            note="依据对目标地址的 TCP 探测结果；实际可达范围以网络边界（安全组/防火墙）为准。",
            evidence=port.get("evidence") or f"端口 {pno}/tcp 开放",
        ))

    # 2) 未授权访问
    if port.get("unauth"):
        for rule in pack.get("unauth_rules") or []:
            if (rule.get("service") or "") != svc:
                continue
            findings.append(_finding(
                "exposure", rule.get("id") or f"APP-UNAUTH-{svc}", rule.get("title") or "服务未授权访问",
                rule.get("severity") or "high", port=port, component=comp,
                fixed=rule.get("advice") or "启用认证并限制来源地址",
                advice=rule.get("advice") or "",
                confidence="高",
                note="通过只读协议命令探测到服务可匿名返回信息；未执行任何写入或利用操作。",
                evidence=port.get("evidence") or "",
            ))

    # 3) 版本漏洞
    for rule in match_rules(port, pack):
        label = rule.get("product_label") or port.get("product_label") or svc
        ver = port.get("version") or ""
        findings.append(_finding(
            "appcve", rule.get("id") or "", rule.get("title") or "", rule.get("severity") or "medium",
            port=port, component=comp,
            fixed=rule.get("fixed") or "",
            advice=rule.get("advice") or "",
            confidence=rule.get("confidence") or "中",
            note=rule.get("note") or "",
            ref=rule.get("ref") or "",
            evidence=f"服务指纹识别为 {label} {ver}，落入该漏洞受影响的版本范围（版本来自服务横幅/响应头）",
        ))

    # 4) TLS 配置弱项
    tls = port.get("tls") or {}
    if tls:
        legacy = tls.get("legacy") or {}
        weak = [name for key, name in (("tls1_0", "TLS 1.0"), ("tls1_1", "TLS 1.1")) if legacy.get(key)]
        if weak:
            findings.append(_finding(
                "config", f"APPCFG-TLS-LEGACY-{pno}", f"TLS 旧协议仍可用（{' / '.join(weak)}）",
                "medium", port=port, component=comp,
                fixed="在服务端禁用 TLS 1.0/1.1，仅保留 TLS 1.2 / TLS 1.3",
                advice="更新 TLS 配置（如 nginx ssl_protocols TLSv1.2 TLSv1.3）并复核客户端兼容性。",
                confidence="中",
                note="通过分别发起 TLS 1.0 / TLS 1.1 握手判断服务端是否接受；结果受客户端协议栈能力影响。",
                evidence=f"服务端接受 {' / '.join(weak)} 握手（当前协商 {tls.get('version') or '—'}）",
            ))
        cert = tls.get("cert") or {}
        if cert.get("expired"):
            findings.append(_finding(
                "config", f"APPCFG-CERT-EXPIRED-{pno}", "TLS 证书已过期",
                "high", port=port, component=comp,
                fixed="更换为有效期内的受信证书并配置到期提醒",
                advice="更新证书链并重启服务，确认中间证书完整。",
                confidence="高",
                note="依据 TLS 握手返回的证书 notAfter 与当前时间比较。",
                evidence=f"证书主题：{cert.get('subject') or '—'}；到期时间：{cert.get('not_after') or '—'}",
            ))
        elif isinstance(cert.get("days_left"), int) and 0 <= cert["days_left"] <= 30:
            findings.append(_finding(
                "config", f"APPCFG-CERT-EXPIRING-{pno}", f"TLS 证书即将到期（剩余 {cert['days_left']} 天）",
                "medium", port=port, component=comp,
                fixed="尽快续签并替换证书",
                advice="在到期前完成证书续签与部署，避免业务中断。",
                confidence="高",
                note="依据 TLS 握手返回的证书 notAfter 与当前时间比较（阈值 30 天）。",
                evidence=f"证书主题：{cert.get('subject') or '—'}；到期时间：{cert.get('not_after') or '—'}",
            ))
        if cert.get("self_signed"):
            findings.append(_finding(
                "config", f"APPCFG-CERT-SELF-{pno}", "TLS 使用自签名证书",
                "low", port=port, component=comp,
                fixed="换用受信任 CA 签发的证书",
                advice="对外服务应使用受信 CA 证书；内部服务可使用内部 CA 并纳入信任链。",
                confidence="中",
                note="证书主题与签发者一致时判定为自签名（主题/签发者可被构造，需人工确认）。",
                evidence=f"证书主题与签发者相同：{cert.get('subject') or '—'}",
            ))

    # 5) HTTP 安全响应头
    http = port.get("http") or {}
    missing = http.get("headers_missing") or []
    if missing:
        findings.append(_finding(
            "config", f"APPCFG-HTTP-HEADERS-{pno}", f"HTTP 响应缺少 {len(missing)} 项常见安全响应头",
            "low", port=port, component=comp,
            fixed="按业务需要补充安全响应头：" + "、".join(missing),
            advice="在反向代理或应用层增加缺失的安全响应头（如 CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、HSTS）。",
            confidence="中",
            note="依据 HTTP 响应头检查；部分响应头需结合页面是否可被嵌入、是否仅 HTTPS 等场景判断。",
            evidence=f"HTTP {http.get('status')}，缺少：{'、'.join(missing)}",
        ))

    # 去重（同 id + 端口 + 类型）
    seen: set[tuple] = set()
    uniq: list[dict] = []
    for f in findings:
        key = (f["kind"], f["id"], f.get("port"))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    return uniq


def evaluate_probe(probe: dict, pack: dict) -> list[dict]:
    """汇总一台主机的探测结果，返回风险项（按严重级、类型、编号排序）。"""
    target = probe.get("target") or ""
    findings: list[dict] = []
    for port in probe.get("open_ports") or []:
        findings.extend(evaluate_port(port, pack, target))
    findings.sort(key=lambda f: (-SEV_RANK.get(f.get("severity"), 0), f.get("kind") or "", f.get("id") or "",
                                 f.get("port") or 0))
    return findings


def count_severity(findings: list[dict]) -> dict:
    counts = {k: 0 for k in SEV_RANK}
    for f in findings:
        sev = f.get("severity") or "medium"
        counts[sev] = counts.get(sev, 0) + 1
    return counts
