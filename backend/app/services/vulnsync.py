"""漏洞库同步：把公开安全通告归一化为本地紧凑离线库（零第三方依赖）。

数据源（均为公开只读接口，按需下载，不随软件分发，保持软件本体小巧）：
- OSV.dev 打包数据 all.zip：Debian / Alpine / Rocky Linux / AlmaLinux / Red Hat /
  openEuler / openSUSE；
- Canonical Ubuntu OVAL（每个发行系列一个 .xml.bz2）。

产物（默认位于 CHSM_VAR_DIR/vuln/）：
- vuln-db.jsonl.gz：首行是元数据 JSON，其后每行一条"通告 × 包 × 修复版本"记录：
  [发行版, 版本, 包名, 修复版本, 通告号, 严重级(c/h/m/l), 标题, 涉及CVE(逗号分隔), 链接]
- 下载的原始文件转换完立即删除，不占磁盘。

体积控制：只留匹配必需字段；同一通告的多个 CVE 合并进一行，避免 CVE×包 笛卡尔积；
整库 gzip 压缩。同步失败的数据源不影响其它源；全部失败则不覆盖旧库。
"""

from __future__ import annotations

import gzip
import json
import os
import pathlib
import re
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from xml.etree import ElementTree as ET

from ..core import config
from . import vulnver

FORMAT = "chsm-vulndb"
FORMAT_VERSION = 2

SEV_CODE = {"critical": "c", "high": "h", "medium": "m", "low": "l"}
SEV_FROM_CODE = {v: k for k, v in SEV_CODE.items()}
SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
OSV_SOURCES = {
    "debian": {"label": "Debian", "ecosystem": "Debian", "distro": "debian", "pkg_system": "dpkg"},
    "alpine": {"label": "Alpine", "ecosystem": "Alpine", "distro": "alpine", "pkg_system": "apk"},
    "rocky": {"label": "Rocky Linux", "ecosystem": "Rocky Linux", "distro": "rocky", "pkg_system": "rpm"},
    "almalinux": {"label": "AlmaLinux", "ecosystem": "AlmaLinux", "distro": "almalinux", "pkg_system": "rpm"},
    "rhel": {"label": "Red Hat", "ecosystem": "Red Hat", "distro": "rhel", "pkg_system": "rpm"},
    "openeuler": {"label": "openEuler", "ecosystem": "openEuler", "distro": "openeuler", "pkg_system": "rpm"},
    "opensuse": {"label": "openSUSE", "ecosystem": "openSUSE", "distro": "opensuse", "pkg_system": "rpm"},
}

UBUNTU_OVAL_URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{series}.cve.oval.xml.bz2"
UBUNTU_SERIES = [("focal", "20.04"), ("jammy", "22.04"), ("noble", "24.04"), ("resolute", "26.04")]

DISTRO_LABEL = {
    "debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "rocky": "Rocky Linux",
    "almalinux": "AlmaLinux", "rhel": "RHEL/CentOS", "openeuler": "openEuler", "opensuse": "openSUSE",
    "ctyunos": "CTyunOS",
}
DISTRO_PKG_SYSTEM = {
    "debian": "dpkg", "ubuntu": "dpkg", "alpine": "apk",
    "rocky": "rpm", "almalinux": "rpm", "rhel": "rpm", "openeuler": "rpm", "opensuse": "rpm",
}

_DEBIAN_CODENAMES = {"bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14"}
_SEV_PREFIX = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def norm_release(distro: str, raw: str) -> str:
    """把数据源里的版本标识归一化为与主机 /etc/os-release 一致的短串。"""
    s = str(raw or "").strip()
    if not s:
        return ""
    if distro in ("rocky", "almalinux"):
        m = re.match(r"^(\d+)", s)
        return m.group(1) if m else ""
    if distro == "rhel":
        # OSV 生态形如 "Red Hat:enterprise_linux:8::baseos"；其它子产品（eus/elsa 等）不混入
        m = re.match(r"^enterprise_linux:(\d+)", s)
        return m.group(1) if m else ""
    if distro == "openeuler":
        # 形如 "22.03-LTS-SP3" / "24.03-LTS"：保留服务包级别，避免跨 SP 混用修复版本
        m = re.match(r"^(\d+\.\d+)", s)
        if not m:
            return ""
        base = m.group(1)
        sp = re.search(r"-SP(\d+)", s)
        return f"{base}-SP{sp.group(1)}" if sp else base
    if distro == "opensuse":
        if not s.startswith("Leap") or "Micro" in s or "Tumbleweed" in s:
            return ""
        m = re.search(r"(\d+(?:\.\d+)?)", s)
        return m.group(1) if m else ""
    if distro == "alpine":
        s = s[1:] if s.lower().startswith("v") else s
        m = re.match(r"^(\d+\.\d+)", s)
        return m.group(1) if m else ""
    if distro == "debian":
        if s.lower() in _DEBIAN_CODENAMES:
            return _DEBIAN_CODENAMES[s.lower()]
        m = re.match(r"^(\d+)", s)
        return m.group(1) if m else ""
    if distro == "ubuntu":
        m = re.match(r"^(\d+\.\d+)", s)
        return m.group(1) if m else ""
    return s


# ------------------------------------------------------------------ OSV 转换


def _osv_severity(doc: dict) -> str:
    summ = (doc.get("summary") or "").strip()
    m = re.match(r"^(Critical|Important|Moderate|Low)\s*:", summ, re.I)
    if m:
        return _SEV_PREFIX[m.group(1).lower()]
    for item in doc.get("severity") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("type") or "").upper().startswith("CVSS_V3"):
            score = vulnver.cvss3_score(item.get("score") or "")
            sev = vulnver.severity_from_score(score)
            if sev:
                return sev
    dbs = doc.get("database_specific") or {}
    sev = str(dbs.get("severity") or "").strip().lower()
    if sev in SEV_CODE:
        return sev
    return "medium"


def _osv_cves(doc: dict) -> list[str]:
    out: list[str] = []
    for field in ("aliases", "upstream"):
        for item in doc.get(field) or []:
            if isinstance(item, str) and item.upper().startswith("CVE-") and item not in out:
                out.append(item)
    return out


def osv_zip_records(zip_path: pathlib.Path, src: dict, progress=None) -> dict:
    """把一个 OSV all.zip 转成 {(rel, pkg, fixed, adv): (sev, title, ref, cves)}。"""
    distro = src["distro"]
    eco_name = src["ecosystem"]
    rows: dict = {}
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        total = len(names) or 1
        for idx, name in enumerate(names):
            if progress and idx % 2000 == 0:
                progress(f"解析 {src['label']} {idx}/{total} …")
            if not name.endswith(".json"):
                continue
            try:
                doc = json.loads(zf.read(name))
            except (ValueError, KeyError, OSError):
                continue
            if not isinstance(doc, dict):
                continue
            cves = _osv_cves(doc)
            if not cves:
                continue
            sev = _osv_severity(doc)
            title = (doc.get("summary") or "").replace("\n", " ").strip()[:180]
            if not title:
                title = (doc.get("details") or "").replace("\n", " ").strip()[:180]
            adv_id = str(doc.get("id") or "")
            ref = f"https://osv.dev/vulnerability/{urllib.parse.quote(adv_id)}" if adv_id else ""
            cve_txt = ",".join(cves)
            for aff in doc.get("affected") or []:
                if not isinstance(aff, dict):
                    continue
                pkg = aff.get("package") or {}
                eco = str(pkg.get("ecosystem") or "")
                if not eco.startswith(eco_name + ":"):
                    continue
                rel = norm_release(distro, eco[len(eco_name) + 1:])
                if not rel:
                    continue
                pkg_name = str(pkg.get("name") or "").strip()
                if not pkg_name or pkg_name.endswith(("-debuginfo", "-debugsource")):
                    # 调试符号包不参与版本比对，去掉后能显著压缩库体积
                    continue
                fixed = ""
                for rng in aff.get("ranges") or []:
                    for ev in rng.get("events") or []:
                        if isinstance(ev, dict) and ev.get("fixed"):
                            fixed = str(ev["fixed"]).strip()
                if not fixed or fixed == "0":
                    continue
                key = (rel, pkg_name, fixed, adv_id)
                prev = rows.get(key)
                if prev is None:
                    rows[key] = (sev, title, ref, cve_txt)
                else:
                    ps, pt, pr, pc = prev
                    if SEV_RANK.get(sev, 0) > SEV_RANK.get(ps, 0):
                        ps = sev
                    rows[key] = (ps, pt or title, pr or ref, pc)
    return rows


# ------------------------------------------------------------------ Ubuntu OVAL 转换


def _ln(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(el, name: str):
    for c in el:
        if _ln(c.tag) == name:
            return c
    return None


def ubuntu_oval_records(bz2_path: pathlib.Path, series: str, release_hint: str, progress=None) -> dict:
    """解析 Ubuntu CVE OVAL：只收录「已发布修复版本」的定义（evr less than 测试）。

    返回 {(rel, pkg, fixed, cve): (sev, title, ref, cve)}；同一包同一修复版本的多条 CVE
    在写入紧凑库时按 (rel, pkg, fixed) 合并成一行。
    """
    import bz2

    tests: dict[str, dict] = {}
    objs: dict[str, dict] = {}
    vars_: dict[str, list[str]] = {}
    states: dict[str, tuple[str, str]] = {}

    with bz2.open(bz2_path, "rb") as fh:
        for _ev, el in ET.iterparse(fh, events=("end",)):
            t = _ln(el.tag)
            if t == "dpkginfo_test":
                o = _child(el, "object")
                s = _child(el, "state")
                tests[el.get("id") or ""] = {
                    "obj": o.get("object_ref") if o is not None else None,
                    "state": s.get("state_ref") if s is not None else None,
                }
                el.clear()
            elif t == "dpkginfo_object":
                n = _child(el, "name")
                objs[el.get("id") or ""] = {
                    "text": (n.text or "").strip() if n is not None else "",
                    "var": n.get("var_ref") if n is not None else None,
                }
                el.clear()
            elif t == "constant_variable":
                vars_[el.get("id") or ""] = [(v.text or "").strip() for v in el if _ln(v.tag) == "value"]
                el.clear()
            elif t == "dpkginfo_state":
                evr = _child(el, "evr")
                if evr is not None:
                    states[el.get("id") or ""] = ((evr.get("operation") or "").strip(),
                                                  (evr.text or "").strip())
                el.clear()

    rows: dict = {}
    n_done = 0
    rel_re = re.compile(r"on Ubuntu\s+(\d+\.\d+)")
    cve_re = re.compile(r"CVE-\d{4}-\d{4,}")
    sev_map = {"critical": "critical", "high": "high", "medium": "medium",
               "low": "low", "negligible": "low", "unimportant": "low"}

    with bz2.open(bz2_path, "rb") as fh:
        for _ev, el in ET.iterparse(fh, events=("end",)):
            if _ln(el.tag) != "definition":
                continue
            if el.get("class") != "vulnerability":
                el.clear()
                continue
            title_raw = ""
            sev_raw = ""
            desc = ""
            cve = ""
            for c in el.iter():
                lt = _ln(c.tag)
                if lt == "title":
                    title_raw = (c.text or "").strip()
                elif lt == "severity":
                    sev_raw = (c.text or "").strip().lower()
                elif lt == "description":
                    desc = (c.text or "").strip()
                elif lt == "reference" and (c.get("source") or "").upper() == "CVE" and not cve:
                    cve = (c.get("ref_id") or "").strip()
            if not cve:
                m = cve_re.search(title_raw)
                cve = m.group(0) if m else ""
            if not cve:
                el.clear()
                continue
            rel = release_hint
            m = rel_re.search(title_raw)
            if m:
                rel = norm_release("ubuntu", m.group(1)) or release_hint
            sev = sev_map.get(sev_raw, "medium")
            title = (desc or title_raw).replace("\n", " ").strip()[:180]
            ref = f"https://ubuntu.com/security/{cve}"
            for c in el.iter():
                if _ln(c.tag) != "criterion":
                    continue
                t = tests.get(c.get("test_ref") or "")
                if not t or not t.get("state"):
                    continue
                st = states.get(t["state"])
                if not st or not st[1] or "less than" not in st[0]:
                    continue
                fixed = st[1]
                o = objs.get(t["obj"] or "")
                if not o:
                    continue
                names: list[str] = []
                if o["text"]:
                    names.extend(x.strip() for x in o["text"].split(",") if x.strip())
                if not names and o.get("var"):
                    for v in vars_.get(o["var"]) or []:
                        names.extend(x.strip() for x in v.split(",") if x.strip())
                for pkg in names:
                    key = (rel, pkg, fixed, cve)
                    prev = rows.get(key)
                    if prev is None or SEV_RANK.get(sev, 0) > SEV_RANK.get(prev[0], 0):
                        rows[key] = (sev, title, ref, cve)
            el.clear()
            n_done += 1
            if progress and n_done % 2000 == 0:
                progress(f"解析 Ubuntu {release_hint} OVAL：已处理 {n_done} 条定义 …")
    return rows


# ------------------------------------------------------------------ 下载与构建


def _download(url: str, dest: pathlib.Path, say=None, retries: int = 3) -> pathlib.Path:
    """流式下载（失败保留已下部分，用 Range 续传；最多重试 retries 次）。"""
    last_err: Exception | None = None
    for _ in range(retries):
        try:
            have = dest.stat().st_size if dest.exists() else 0
            req = urllib.request.Request(url, headers={"User-Agent": "chsm-vuln-sync/2 (+offline-vuln-db)"})
            if have:
                req.add_header("Range", f"bytes={have}-")
            with urllib.request.urlopen(req, timeout=60) as resp:
                status = getattr(resp, "status", 200)
                mode = "ab" if (have and status == 206) else "wb"
                if mode == "wb":
                    have = 0
                total = int(resp.headers.get("Content-Length") or 0) + have
                done = have
                last_report = 0.0
                with open(dest, mode) as fh:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        fh.write(chunk)
                        done += len(chunk)
                        now = time.time()
                        if say and now - last_report > 1.0:
                            last_report = now
                            mb = done // 1024 // 1024
                            say(f"下载中 {mb} MB" + (f" / {total // 1024 // 1024} MB" if total else ""))
                if total and dest.stat().st_size < total:
                    raise IOError(f"下载不完整（{dest.stat().st_size}/{total} 字节）")
            return dest
        except Exception as exc:  # noqa: BLE001 - 网络异常统一重试
            last_err = exc
            time.sleep(1.5)
    raise RuntimeError(f"下载失败：{last_err}")


def _write_db(store: dict, src_meta: dict, out_path: pathlib.Path) -> dict:
    """把内存记录写成 gzip 紧凑库（原子替换），返回元数据。"""
    built_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    distros: dict[str, set] = {}
    for (distro, rel, _pkg, _fixed, _adv) in store:
        distros.setdefault(distro, set()).add(rel)
    meta = {
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "built_at": built_at,
        "db_version": "v" + time.strftime("%Y.%m.%d", time.gmtime()),
        "records": len(store),
        "distros": {k: sorted(v) for k, v in sorted(distros.items())},
        "sources": src_meta,
        "notes": "按各发行版官方安全通告的修复版本比对（只收录已给出修复版本的条目）；"
                 "不依赖上游版本区间，规避回移植补丁误报。",
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(out_path.name + ".part")
    with open(tmp, "wb") as fh:
        with gzip.GzipFile(fileobj=fh, mode="wb", mtime=0, compresslevel=9) as gz:
            gz.write((json.dumps(meta, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
            for key in sorted(store):
                distro, rel, pkg, fixed, adv = key
                sev, title, ref, cves = store[key]
                row = [distro, rel, pkg, fixed, adv, SEV_CODE.get(sev, "m"), title, cves, ref]
                gz.write((json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    os.replace(tmp, out_path)
    return meta


def _merge_rows(store: dict, distro: str, rows: dict) -> int:
    """把某数据源的行并入全局库。rows 键：
    OSV:   (rel, pkg, fixed, adv)  → (sev, title, ref, cve_txt)
    OVAL:  (rel, pkg, fixed, cve)  → (sev, title, ref, cve)
    OVAL 行在合并时按 (rel, pkg, fixed) 归并多个 CVE，减少行数。
    """
    before = len(store)
    for key, val in rows.items():
        rel, pkg, fixed, ident = key
        if ident.startswith("CVE-"):
            adv, cve = "CVE", ident
        else:
            adv, cve = ident, ""
        sev, title, ref, cves = val
        cve_txt = cves or cve
        skey = (distro, rel, pkg, fixed, adv)
        cur = store.get(skey)
        if cur is None:
            store[skey] = [sev, title, ref, cve_txt]
        else:
            if SEV_RANK.get(sev, 0) > SEV_RANK.get(cur[0], 0):
                cur[0] = sev
            if cve_txt:
                have = set(cur[3].split(",")) if cur[3] else set()
                for one in cve_txt.split(","):
                    if one and one not in have:
                        have.add(one)
                cur[3] = ",".join(sorted(have))
            cur[1] = cur[1] or title
            cur[2] = cur[2] or ref
    return len(store) - before


def sync(sources=None, progress=None, out_dir=None, local_dir=None) -> dict:
    """同步指定源并生成紧凑库。sources 取值：OSV_SOURCES 的键 + 'ubuntu'。

    local_dir 非空时优先使用该目录下的原始文件（离线/内网镜像场景），缺失的才联网下载。
    """
    out_dir = pathlib.Path(out_dir or (config.VAR_DIR / "vuln"))
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = out_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    local = pathlib.Path(local_dir) if local_dir else None
    chosen = list(sources) if sources else (list(OSV_SOURCES) + ["ubuntu"])
    say = progress or (lambda _m: None)

    def _obtain(fname: str, url: str) -> tuple[pathlib.Path, bool]:
        if local is not None and (local / fname).is_file():
            say(f"使用本地文件 {fname}")
            return local / fname, True
        return _download(url, tmp_dir / fname, say), False

    store: dict = {}
    src_meta: dict = {}
    for key in chosen:
        try:
            if key == "ubuntu":
                added = 0
                parts = 0
                for series, ver in UBUNTU_SERIES:
                    say(f"处理 Ubuntu OVAL（{ver} {series}）…")
                    path, is_local = _obtain(f"ubuntu-{series}.oval.xml.bz2",
                                             UBUNTU_OVAL_URL.format(series=series))
                    try:
                        part = ubuntu_oval_records(path, series, ver, progress=progress)
                    finally:
                        if not is_local:
                            path.unlink(missing_ok=True)
                    if part:
                        parts += 1
                    added += _merge_rows(store, "ubuntu", part)
                    say(f"Ubuntu {ver} 完成：{len(part)} 条")
                src_meta[key] = {"ok": parts > 0, "label": "Ubuntu OVAL",
                                 "records": added, "series": parts}
                say(f"Ubuntu 完成：{added} 条")
            elif key in OSV_SOURCES:
                src = OSV_SOURCES[key]
                url = OSV_BASE.format(eco=urllib.parse.quote(src["ecosystem"]))
                say(f"处理 {src['label']} 漏洞数据 …")
                path, is_local = _obtain(f"{key}.all.zip", url)
                try:
                    rows = osv_zip_records(path, src, progress=progress)
                finally:
                    if not is_local:
                        path.unlink(missing_ok=True)
                added = _merge_rows(store, src["distro"], rows)
                src_meta[key] = {"ok": True, "label": src["label"], "records": added}
                say(f"{src['label']} 完成：{added} 条")
            else:
                raise ValueError(f"未知数据源：{key}")
        except Exception as exc:  # noqa: BLE001 - 单个源失败隔离
            src_meta[key] = {"ok": False, "label": key, "records": 0, "error": str(exc)[:300]}
            say(f"数据源 {key} 失败：{exc}")

    if not any(v.get("ok") for v in src_meta.values()):
        raise RuntimeError("所有数据源同步失败，保留原有漏洞库不变")
    out_path = out_dir / "vuln-db.jsonl.gz"
    meta = _write_db(store, src_meta, out_path)
    meta["file"] = out_path.name
    meta["size_bytes"] = out_path.stat().st_size
    return meta


# ------------------------------------------------------------------ 后台同步状态


_STATE_LOCK = threading.Lock()
_STATE = {"running": False, "started_at": "", "finished_at": "", "ok": None,
          "message": "", "progress": "", "meta": None}


def sync_state() -> dict:
    with _STATE_LOCK:
        return dict(_STATE)


def start_async(user: dict | None = None, sources=None) -> dict:
    with _STATE_LOCK:
        if _STATE["running"]:
            raise RuntimeError("漏洞库同步正在进行中，请稍候")
        _STATE.update(running=True, ok=None, message="", progress="准备同步 …",
                      started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      finished_at="", meta=None)
    username = (user or {}).get("username") or "system"

    def _run():
        def prog(msg: str):
            with _STATE_LOCK:
                _STATE["progress"] = msg

        ok = False
        message = ""
        meta = None
        try:
            meta = sync(progress=prog)
            ok = True
            message = f"同步完成：{meta['records']} 条记录，覆盖 {len(meta['distros'])} 个发行版"
        except Exception as exc:  # noqa: BLE001
            message = f"同步失败：{exc}"
        with _STATE_LOCK:
            _STATE.update(running=False, ok=ok, message=message, meta=meta,
                          finished_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                          progress="")
        try:
            from ..core import audit
            audit.audit(username, "vuln.sync", (meta or {}).get("db_version") or "",
                        detail={"ok": ok, "message": message[:200],
                                "records": (meta or {}).get("records", 0)})
        except Exception:  # noqa: BLE001 - 审计失败不影响同步结果
            pass

    threading.Thread(target=_run, name="vuln-sync", daemon=True).start()
    return sync_state()
