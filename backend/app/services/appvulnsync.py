"""应用漏洞库同步：从 NVD API 2.0 拉取常见对外服务的 CVE（含 CPE 版本区间）。

数据源：NIST NVD API 2.0（https://nvd.nist.gov/），只读公开接口、无需密钥；
无密钥时限速 5 次/30 秒，请求间隔固定节流，一次全量同步（57 个产品 / 61 个 CPE）实测约 8~9 分钟（514.7 s）。

产物：CHSM_VAR_DIR/appvuln/app-vuln-db.json.gz
{
  "format": "chsm-appvulndb", "version": 1, "generated_at": "...", "source": "NVD API 2.0",
  "products": {"openssh": {"label": "OpenSSH", "cpes": ["openbsd:openssh"], "cves": 123, "total": 147}},
  "records":  {"openssh": [{"id": "CVE-...", "s": "high", "c": 8.1, "t": "描述",
                             "f": "10.3", "r": [["", true, "10.3", false]], "pub": "2026-04-02"}]}
}

匹配语义（r 为条件 OR 列表，每项是 [lo, lo_inc, hi, hi_inc]，空串表示该侧无界）：
- 只取 configurations 中目标产品（application CPE，vendor:product）的 vulnerable cpeMatch 版本条件；
- 丢弃无界区间：criteria 版本为 `*` / `-` 且没有 versionStart* / versionEnd* 时不贡献区间
  （不能当作「全版本命中」，否则 openssh `*` 之类历史条目会误伤所有新版本），整条 CVE 无其它有效区间则不收录；
- 平台限定配置保守跳过：目标产品与 OS / 硬件（o / h 等非 application CPE）通过 AND 组合
  （配置 operator=AND 且存在平台节点，或节点 operator=AND 内同时含目标产品与平台条件）；
  节点 / 配置 operator=OR 时平台条件只是并列的可选匹配项，不构成平台限定，不误杀；
- 含其它应用产品 AND 条件、或多目标产品节点的配置同样保守跳过；
- 不处理发行版回移植补丁，命中结果是「疑似」，需结合系统漏洞扫描与发行版公告复核。
"""

from __future__ import annotations

import gzip
import json
import os
import pathlib
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from ..core import config
from . import appvuln

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FORMAT = "chsm-appvulndb"
FORMAT_VERSION = 1
NVD_PAGE_SIZE = 2000
NVD_MIN_INTERVAL = 6.1  # 无 API key 限速 5 次/30 秒，留出余量
MAX_PAGES = 10

SEV_RANK = appvuln.SEV_RANK
_CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def library_dir() -> pathlib.Path:
    return pathlib.Path(config.VAR_DIR) / "appvuln"


# ---------------------------------------------------------------- NVD 请求（节流 + 重试）

_THROTTLE_LOCK = threading.Lock()
_LAST_CALL = [0.0]


def _throttle() -> None:
    with _THROTTLE_LOCK:
        wait = NVD_MIN_INTERVAL - (time.time() - _LAST_CALL[0])
        if wait > 0:
            time.sleep(wait)
        _LAST_CALL[0] = time.time()


def _nvd_url(cpe_key: str, start_index: int = 0) -> str:
    qs = urllib.parse.urlencode({
        "virtualMatchString": f"cpe:2.3:a:{cpe_key}",
        "resultsPerPage": NVD_PAGE_SIZE,
        "startIndex": start_index,
    })
    return f"{NVD_API}?{qs}"


def _fetch_json(url: str) -> dict:
    """请求 NVD API 2.0 并解析 JSON；对限流/服务端错误做退避重试。"""
    last: Exception | None = None
    for attempt in range(3):
        _throttle()
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "chsm-appvuln/1.0", "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code in (403, 429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(10 * (attempt + 1))
                continue
            raise RuntimeError(f"NVD 返回 HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last = exc
            if attempt < 2:
                time.sleep(8 * (attempt + 1))
                continue
            raise RuntimeError(f"NVD 请求失败：{exc}") from exc
    raise RuntimeError(f"NVD 请求失败：{last}")


def _load_vulns(fetch, cpe_key: str) -> list:
    """按 startIndex 分页拉取某 CPE 前缀下的全部 CVE 条目。"""
    items: list = []
    start = 0
    for _ in range(MAX_PAGES):
        payload = fetch(_nvd_url(cpe_key, start))
        if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            raise ValueError("NVD 返回格式异常（缺少 vulnerabilities）")
        page = payload["vulnerabilities"]
        items.extend(page)
        total = int(payload.get("totalResults") or 0)
        start += len(page)
        if not page or start >= total:
            break
    return items


# ---------------------------------------------------------------- NVD 解析

def _score_of(cve: dict) -> tuple[str, float]:
    """取 NVD metrics 中最高 CVSS 分数的严重级与分值。"""
    best_score, best_sev = 0.0, ""
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in _CVSS_KEYS:
        for item in metrics.get(key) or []:
            if not isinstance(item, dict):
                continue
            cd = item.get("cvssData") if isinstance(item.get("cvssData"), dict) else {}
            score = cd.get("baseScore")
            if not isinstance(score, (int, float)):
                continue
            sev = str(cd.get("baseSeverity") or item.get("baseSeverity") or "").strip().lower()
            if score > best_score or (score == best_score and not best_sev and sev):
                best_score = float(score)
                best_sev = sev
    if best_sev not in SEV_RANK:
        if best_score >= 9.0:
            best_sev = "critical"
        elif best_score >= 7.0:
            best_sev = "high"
        elif best_score >= 4.0:
            best_sev = "medium"
        elif best_score > 0:
            best_sev = "low"
        else:
            best_sev = "medium"
    return best_sev, round(best_score, 1)


def _description(cve: dict) -> str:
    descs = cve.get("descriptions") if isinstance(cve.get("descriptions"), list) else []
    fallback = ""
    for d in descs:
        if not isinstance(d, dict):
            continue
        val = str(d.get("value") or "").strip()
        if not val:
            continue
        if str(d.get("lang") or "").lower().startswith("en"):
            return " ".join(val.split())
        fallback = fallback or val
    return " ".join(fallback.split())


def _range_from_match(m: dict) -> list | None:
    """把 NVD cpeMatch 转为 [lo, lo_inc, hi, hi_inc]；无法解析或为无界区间时返回 None（跳过）。

    criteria 版本为 `*` / `-`（未限定 / NA）且未给出 versionStart* / versionEnd* 时，
    表示 NVD 没有给出可判定的版本边界，不能当作「全版本命中」，直接丢弃。
    """
    parts = str(m.get("criteria") or "").split(":")
    if len(parts) < 6:
        return None
    version = parts[5]
    update = parts[6] if len(parts) > 6 else "*"
    if version not in ("", "*", "-"):
        v = version
        if update not in ("", "*", "-") and not v.lower().endswith(update.lower()):
            v = v + update
        if appvuln.version_key(v) is None:
            return None
        return [v, True, v, True]
    lo, lo_exc = m.get("versionStartIncluding") or "", m.get("versionStartExcluding") or ""
    hi, hi_exc = m.get("versionEndIncluding") or "", m.get("versionEndExcluding") or ""
    out_lo, out_loi = ("", True)
    if lo_exc:
        out_lo, out_loi = str(lo_exc), False
    elif lo:
        out_lo, out_loi = str(lo), True
    out_hi, out_hii = ("", True)
    if hi_exc:
        out_hi, out_hii = str(hi_exc), False
    elif hi:
        out_hi, out_hii = str(hi), True
    if not out_lo and not out_hi:
        # `*` / `-` 且无起止版本：无界区间，不收录
        return None
    if out_lo and appvuln.version_key(out_lo) is None:
        return None
    if out_hi and appvuln.version_key(out_hi) is None:
        return None
    return [out_lo, out_loi, out_hi, out_hii]


def _suggest_fixed(ranges: list) -> str:
    """从区间上界推导上游修复版本提示（忽略无上界的区间与精确版本区间）。"""
    best = None
    for r in ranges:
        lo, lo_inc, hi, hi_inc = r
        if not hi:
            continue
        if lo == hi and lo_inc and hi_inc:
            continue
        k = appvuln.version_key(hi)
        if k is None:
            continue
        if best is None or k > best[0]:
            best = (k, hi)
    return best[1] if best else ""


def _merge_record(acc: dict, rec: dict) -> None:
    cur = acc.get(rec["id"])
    if cur is None:
        acc[rec["id"]] = rec
        return
    have = {tuple(r) for r in cur.get("r") or []}
    for r in rec.get("r") or []:
        if tuple(r) not in have:
            cur["r"].append(r)
            have.add(tuple(r))
    if (SEV_RANK.get(rec.get("s") or "", 0), rec.get("c") or 0) > (SEV_RANK.get(cur.get("s") or "", 0), cur.get("c") or 0):
        cur["s"], cur["c"] = rec.get("s"), rec.get("c")
    if not cur.get("t") and rec.get("t"):
        cur["t"] = rec.get("t")
    cur["f"] = _suggest_fixed(cur.get("r") or [])


def parse_nvd_records(vulns: list, cpes: list[str]) -> dict:
    """解析 NVD vulnerabilities 数组，返回 {CVE 编号: 记录}。

    按 NVD 的 operator 语义取舍（configurations 之间是 OR；config 内 nodes 由 cfg.operator
    组合，缺省 OR；node 内 cpeMatch 由 node.operator 组合，缺省 OR）：
    - 只有目标产品（application CPE，vendor:product 在 cpes 内）的 vulnerable cpeMatch 贡献版本区间；
    - 平台限定（AND）：cfg.operator=AND 且存在含 OS / 硬件等非 application cpeMatch 的节点，
      或某个 node.operator=AND 内同时含目标产品与平台 / 其它应用条件 → 保守跳过该配置；
    - 其它应用 AND：非目标应用产品的 vulnerable cpeMatch 与目标产品通过 AND 组合 → 保守跳过；
    - OR 组合下平台 / 其它应用节点只是并列的可选匹配项，不构成平台限定，不误杀目标产品区间；
    - 无界区间（`*` / `-` 且无起止版本）由 _range_from_match 丢弃；整条 CVE 无有效区间则不收录。
    """
    cpe_set = {str(c).strip().lower() for c in cpes if str(c).strip()}
    acc: dict = {}
    for item in vulns or []:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cid = str(cve.get("id") or "").strip()
        if not cid:
            continue
        if str(cve.get("vulnStatus") or "").strip().lower() == "rejected":
            continue
        ranges: list = []
        for cfg in cve.get("configurations") or []:
            if not isinstance(cfg, dict):
                continue
            cfg_and = str(cfg.get("operator") or "OR").strip().upper() == "AND"
            node_ranges: list = []
            other_app = False      # 含其它应用产品 vulnerable cpeMatch 的节点
            platform_node = False  # 含 OS / 硬件等非 application cpeMatch 的节点
            blocked_node = False   # 节点内 AND：目标产品与平台 / 其它应用需同时满足
            for node in cfg.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                node_and = str(node.get("operator") or "OR").strip().upper() == "AND"
                tr: list = []
                has_other = False
                has_platform = False
                for m in node.get("cpeMatch") or []:
                    if not isinstance(m, dict):
                        continue
                    parts = str(m.get("criteria") or "").split(":")
                    if len(parts) < 5:
                        continue
                    kind, vendor, prod = parts[2].lower(), parts[3].lower(), parts[4].lower()
                    if kind != "a":
                        # OS / 硬件等平台条件：vulnerable 真假都只作为平台限定信号，不贡献版本区间
                        has_platform = True
                        continue
                    if not m.get("vulnerable"):
                        continue
                    if f"{vendor}:{prod}" in cpe_set:
                        rng = _range_from_match(m)
                        if rng:
                            tr.append(rng)
                    else:
                        has_other = True
                if node_and and (has_platform or has_other):
                    # 同一节点内 AND：目标产品与平台 / 其它应用同时成立才算命中，保守跳过
                    blocked_node = True
                    continue
                if tr:
                    node_ranges.append(tr)
                elif has_other:
                    other_app = True
                elif has_platform:
                    platform_node = True
            if cfg_and:
                # AND 配置：目标产品节点与平台 / 其它应用节点 / 节点内 AND 同时成立才算命中 → 保守跳过
                if blocked_node or platform_node or other_app or len(node_ranges) != 1:
                    continue
            else:
                # OR 配置：平台节点只是并列可选匹配项，不构成平台限定；其它应用节点、多目标节点沿用既有保守策略
                if blocked_node or other_app or len(node_ranges) != 1:
                    continue
            ranges.extend(node_ranges[0])
        if not ranges:
            continue
        uniq: list = []
        seen: set = set()
        for r in ranges:
            k = tuple(r)
            if k in seen:
                continue
            seen.add(k)
            uniq.append(r)
        sev, score = _score_of(cve)
        rec = {
            "id": cid, "s": sev, "c": score,
            "t": _description(cve)[:160] or f"{cid}（详见 NVD 记录）",
            "f": _suggest_fixed(uniq),
            "r": uniq,
            "pub": str(cve.get("published") or "")[:10],
        }
        _merge_record(acc, rec)
    return acc


# ---------------------------------------------------------------- 同步主流程

def sync(products=None, progress=None, out_dir=None, fetch=None) -> dict:
    """同步应用漏洞库并写入数据目录；全部失败时保留原有库不变。

    products 为空表示同步规则包 library_products 中的全部产品；传入产品列表时仅更新这些产品，
    其余已有产品记录保留；选中的产品若本次同步失败，同样保留其旧库记录。
    """
    pack = appvuln.load_pack()
    all_products = [
        p for p in (pack.get("library_products") or [])
        if isinstance(p, dict) and p.get("product") and isinstance(p.get("cpes"), list) and p.get("cpes")
    ]
    if not all_products:
        raise RuntimeError("规则包未定义 library_products（应用漏洞库产品映射）")
    if products:
        wanted = {str(x).strip().lower() for x in products if str(x).strip()}
        chosen = [p for p in all_products if str(p["product"]).lower() in wanted]
        if not chosen:
            raise ValueError(f"未知产品：{'、'.join(sorted(wanted))}")
    else:
        chosen = all_products

    out_dir = pathlib.Path(out_dir or library_dir())
    out_dir.mkdir(parents=True, exist_ok=True)
    fetch = fetch or _fetch_json
    say = progress or (lambda _m: None)

    records_by_product: dict = {}
    products_meta: dict = {}
    failed: dict = {}
    for p in chosen:
        prod = str(p["product"]).lower()
        label = str(p.get("label") or prod)
        acc: dict = {}
        total_seen = 0
        errs: list = []
        ok_any = False
        for cpe in p["cpes"]:
            say(f"同步 {label}（cpe:2.3:a:{cpe}）…")
            try:
                vulns = _load_vulns(fetch, cpe)
            except Exception as exc:  # noqa: BLE001 - 单 CPE 失败隔离
                errs.append(f"{cpe}: {str(exc)[:120]}")
                say(f"{label}（{cpe}）失败：{str(exc)[:80]}")
                continue
            ok_any = True
            total_seen += len(vulns)
            for rec in parse_nvd_records(vulns, [cpe]).values():
                _merge_record(acc, rec)
        if ok_any:
            recs = sorted(acc.values(), key=lambda r: (-SEV_RANK.get(r.get("s") or "medium", 0), r.get("id") or ""))
            records_by_product[prod] = recs
            products_meta[prod] = {"label": label, "cpes": list(p["cpes"]), "cves": len(recs), "total": total_seen}
            if errs:
                products_meta[prod]["errors"] = errs
            say(f"{label} 完成：{len(recs)} 条 CVE（NVD 原始 {total_seen} 条）")
        else:
            failed[prod] = "; ".join(errs)[:200] or "未知错误"
            say(f"{label} 同步失败：{failed[prod]}")

    if not records_by_product:
        raise RuntimeError("所有产品同步失败，保留原有应用漏洞库不变")

    final_records = dict(records_by_product)
    final_meta = dict(products_meta)
    if products:
        existing = appvuln.load_library() or {}
        old_records = existing.get("records") or {}
        old_meta = existing.get("products") or {}
        for prod, recs in old_records.items():
            # 未选中的产品原样保留；选中的产品若本次同步失败（未进入 final_records）也保留旧记录，避免增量同步丢数据
            if prod in final_records or not isinstance(recs, list):
                continue
            final_records[prod] = recs
            final_meta[prod] = old_meta.get(prod) or {"label": prod, "cves": len(recs)}

    db = {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": "NVD API 2.0（https://nvd.nist.gov/）",
        "note": "CPE 上游版本区间匹配，未考虑发行版回移植补丁；命中项为疑似，需结合发行版公告复核。",
        "products": final_meta,
        "records": final_records,
    }
    out_path = out_dir / "app-vuln-db.json.gz"
    tmp_path = out_dir / "app-vuln-db.json.gz.tmp"
    with gzip.open(tmp_path, "wt", encoding="utf-8") as fh:
        json.dump(db, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp_path, out_path)
    return {
        "ok": True,
        "generated_at": db["generated_at"],
        "product_count": len(final_records),
        "record_count": sum(len(v) for v in final_records.values() if isinstance(v, list)),
        "products": {prod: len(v) for prod, v in final_records.items() if isinstance(v, list)},
        "failed": failed,
        "size_bytes": out_path.stat().st_size,
        "db_version": db["generated_at"],
    }


# ---------------------------------------------------------------- 后台同步状态

_STATE_LOCK = threading.Lock()
_STATE = {"running": False, "started_at": "", "finished_at": "", "ok": None,
          "message": "", "progress": "", "meta": None}


def state() -> dict:
    with _STATE_LOCK:
        return dict(_STATE)


def start_async(user: dict | None = None, products=None) -> dict:
    with _STATE_LOCK:
        if _STATE["running"]:
            raise RuntimeError("应用漏洞库同步正在进行中，请稍候")
        _STATE.update(running=True, ok=None, message="", progress="准备同步应用漏洞库 …",
                      started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      finished_at="", meta=None)
    username = (user or {}).get("username") or "system"

    def _run() -> None:
        def prog(msg: str) -> None:
            with _STATE_LOCK:
                _STATE["progress"] = msg

        ok = False
        message = ""
        meta = None
        try:
            meta = sync(products=products, progress=prog)
            ok = True
            message = f"同步完成：{meta['product_count']} 个产品、{meta['record_count']} 条 CVE"
            if meta.get("failed"):
                message += f"（{len(meta['failed'])} 个产品失败）"
        except Exception as exc:  # noqa: BLE001
            message = f"同步失败：{exc}"
        with _STATE_LOCK:
            _STATE.update(running=False, ok=ok, message=message, meta=meta,
                          finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), progress="")
        try:
            from ..core import audit
            audit.audit(username, "appscan.sync", (meta or {}).get("db_version") or "",
                        detail={"ok": ok, "message": message[:200],
                                "records": (meta or {}).get("record_count", 0),
                                "products": (meta or {}).get("product_count", 0)})
        except Exception:  # noqa: BLE001 - 审计失败不影响同步结果
            pass

    threading.Thread(target=_run, name="appvuln-sync", daemon=True).start()
    return state()
