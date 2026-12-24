"""漏洞扫描用的版本比较与 CVSS 计算（纯函数，无第三方依赖）。

- dpkg / rpm 两套发行版版本语义不同，不能用同一套"数字元组"比较：
  dpkg 有 `~`（排在任何之前）、epoch、修订号；rpm 有 `~`、`^` 与分段字母/数字交替比较。
- cvss3_score：把 OSV 通告里的 CVSS v3 向量换算成基础分，用来给没有文字定级的源定严重级。
"""

from __future__ import annotations

import re

# ------------------------------------------------------------------ dpkg


def _dpkg_split(version: str) -> tuple[int, str, str]:
    s = str(version or "").strip()
    epoch = 0
    m = re.match(r"^(\d+):(.*)$", s)
    if m:
        epoch = int(m.group(1))
        s = m.group(2)
    if "-" in s:
        upstream, revision = s.rsplit("-", 1)
    else:
        upstream, revision = s, ""
    return epoch, upstream, revision


def _dpkg_order(ch: str) -> int:
    """dpkg 的字符排序权重：`~` 最小，其次结束符/数字，再字母，最后其它符号。"""
    if ch == "~":
        return -1
    if not ch:
        return 0
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _dpkg_order(a[i] if i < la else "")
            bc = _dpkg_order(b[j] if j < lb else "")
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and j < lb and a[i].isdigit() and b[j].isdigit():
            if first_diff == 0:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def compare_dpkg(a: str, b: str) -> int:
    """按 Debian/dpkg 规则比较两个版本串，返回 -1 / 0 / 1。"""
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _verrevcmp(ua, ub)
    if c:
        return c
    c = _verrevcmp(ra, rb)
    return 0 if c == 0 else (-1 if c < 0 else 1)


# ------------------------------------------------------------------ rpm


def _rpm_split(evr: str) -> tuple[int, str, str]:
    s = str(evr or "").strip()
    epoch = 0
    m = re.match(r"^(\d+):(.*)$", s)
    if m:
        epoch = int(m.group(1))
        s = m.group(2)
    if "-" in s:
        version, release = s.rsplit("-", 1)
    else:
        version, release = s, ""
    return epoch, version, release


def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < lb and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        # `~` 排在任何字符（包括串结束）之前
        if (i < la and a[i] == "~") or (j < lb and b[j] == "~"):
            if not (i < la and a[i] == "~"):
                return 1
            if not (j < lb and b[j] == "~"):
                return -1
            i += 1
            j += 1
            continue
        # `^` 排在串结束之后、其它字符之前
        if (i < la and a[i] == "^") or (j < lb and b[j] == "^"):
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if i >= la or j >= lb:
            break
        if a[i].isdigit():
            if not b[j].isdigit():
                return 1
            si = i
            while i < la and a[i].isdigit():
                i += 1
            sj = j
            while j < lb and b[j].isdigit():
                j += 1
            na = a[si:i].lstrip("0") or "0"
            nb = b[sj:j].lstrip("0") or "0"
            if len(na) != len(nb):
                return 1 if len(na) > len(nb) else -1
            if na != nb:
                return 1 if na > nb else -1
        else:
            if b[j].isdigit():
                return -1
            si = i
            while i < la and a[i].isalpha():
                i += 1
            sj = j
            while j < lb and b[j].isalpha():
                j += 1
            sa, sb = a[si:i], b[sj:j]
            if sa != sb:
                return 1 if sa > sb else -1
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def compare_rpm(a: str, b: str) -> int:
    """按 rpm(EVR) 规则比较两个版本串，返回 -1 / 0 / 1。"""
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _rpmvercmp(va, vb)
    if c:
        return -1 if c < 0 else 1
    c = _rpmvercmp(ra, rb)
    return 0 if c == 0 else (-1 if c < 0 else 1)


# ------------------------------------------------------------------ apk（Alpine）

_APK_SUFFIX_RANK = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0,
                    "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
_APK_SUFFIX_RE = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)(\d*)")


def _apk_split(version: str) -> tuple[str, int, list[tuple[int, int]]]:
    s = str(version or "").strip()
    rev = 0
    m = re.search(r"-r(\d+)$", s)
    if m:
        rev = int(m.group(1))
        s = s[: m.start()]
    suffixes = [(rank, int(num) if num else 0)
                for name, num in _APK_SUFFIX_RE.findall(s)
                for rank in (_APK_SUFFIX_RANK[name],)]
    main = _APK_SUFFIX_RE.split(s)[0].split("_", 1)[0]
    return main, rev, suffixes


def compare_apk(a: str, b: str) -> int:
    """近似 apk 版本语义：主体段用 rpm 风格比较，`_alpha/_rc/_p` 等后缀按级别比较。"""
    ma, ra, sa = _apk_split(a)
    mb, rb, sb = _apk_split(b)
    c = _rpmvercmp(ma, mb)
    if c:
        return -1 if c < 0 else 1
    n = max(len(sa), len(sb))
    for i in range(n):
        xa = sa[i] if i < len(sa) else (0, 0)
        xb = sb[i] if i < len(sb) else (0, 0)
        if xa != xb:
            return -1 if xa < xb else 1
    if ra != rb:
        return -1 if ra < rb else 1
    return 0


def compare_version(pkg_system: str, a: str, b: str) -> int:
    """pkg_system: 'dpkg' / 'rpm' / 'apk'；未知体系按 dpkg 处理。"""
    if pkg_system == "rpm":
        return compare_rpm(a, b)
    if pkg_system == "apk":
        return compare_apk(a, b)
    return compare_dpkg(a, b)


# ------------------------------------------------------------------ CVSS v3


_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    n = int(round(x * 100000))
    if n % 10000 == 0:
        return n / 100000.0
    return (n // 10000 + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS v3.0 / v3.1 向量串 → 基础分（0.0-10.0）；无法解析返回 None。"""
    if not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if not parts or not parts[0].upper().startswith("CVSS:3"):
        return None
    m: dict[str, str] = {}
    for p in parts[1:]:
        if ":" in p:
            k, v = p.split(":", 1)
            m[k.upper()] = v.upper()
    try:
        scope_changed = m["S"] == "C"
        av = _CVSS_AV[m["AV"]]
        ac = _CVSS_AC[m["AC"]]
        pr = (_CVSS_PR_C if scope_changed else _CVSS_PR_U)[m["PR"]]
        ui = _CVSS_UI[m["UI"]]
        c = _CVSS_CIA[m["C"]]
        i = _CVSS_CIA[m["I"]]
        a = _CVSS_CIA[m["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploit = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        raw = min(1.08 * (impact + exploit), 10.0)
    else:
        raw = min(impact + exploit, 10.0)
    return _roundup(raw)


def severity_from_score(score: float | None) -> str:
    if score is None:
        return ""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "low"


# ------------------------------------------------------------------ os-release


def parse_os_release(text: str) -> dict:
    """解析 /etc/os-release，返回 id / version_id / version_codename / pretty_name。"""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"').strip("'")
        out[k.strip()] = v
    return {
        "id": (out.get("ID") or "").strip().lower(),
        "name": (out.get("NAME") or "").strip(),
        "version": (out.get("VERSION") or "").strip(),
        "version_id": (out.get("VERSION_ID") or "").strip(),
        "version_codename": (out.get("VERSION_CODENAME") or "").strip().lower(),
        "pretty_name": (out.get("PRETTY_NAME") or "").strip(),
    }


# 同步库实际覆盖的 series 白名单：Ubuntu OVAL 只同步 focal/jammy/noble/resolute
# （20.04/22.04/24.04/26.04），Ubuntu 16.04/18.04 未收录，不能显示为「发行版修复版本库」，
# 必须降级为「已同步库未收录」。其余发行版以同步库元数据 distros 清单为准。
SUPPORTED_SERIES = {
    "ubuntu": ("20.04", "22.04", "24.04", "26.04"),
}

# CentOS / CentOS Stream 在 host_target 中映射到 rhel 同步库；CentOS Stream 的包版本与
# 模块流可能与 RHEL 官方修复版本存在差异，存在误报/漏报风险。这里只在展示/报告层标注风险，
# 不改变 host_target 的映射行为（P1-4）。
CENTOS_STREAM_RISK_NOTE = (
    "CentOS Stream 当前套用 RHEL 同步数据，包版本与模块流可能与 RHEL 存在差异，"
    "存在误报或漏报风险，请结合目标机 dnf updateinfo 与发行版公告复核"
)


def synced_release_key(distro: str | None, rel: str) -> str:
    """把主机 os-release 的 VERSION_ID 归一到同步库实际使用的 series 键（仅用于同步库匹配）。

    - Alpine / Ubuntu 取「主.次」版本：3.19.1 → 3.19、24.04.1 → 24.04；
    - Debian 取主版本：12.7 → 12；
    - 其它发行版原样返回（rhel/rocky/almalinux 的 series 本身即主版本，openeuler 为 22.03 或 22.03-SP3）。
    不改变 host_target 的映射结果（host_target 仍返回原始版本串）。
    """
    s = str(rel or "").strip()
    d = (distro or "").strip().lower()
    if d in ("alpine", "ubuntu"):
        m = re.match(r"^(\d+\.\d+)", s)
        return m.group(1) if m else s
    if d == "debian":
        m = re.match(r"^(\d+)", s)
        return m.group(1) if m else s
    return s


def synced_release_supported(distro: str | None, rel: str, meta: dict | None = None) -> bool:
    """判断 (同步库发行版键, 版本) 是否在已同步数据覆盖范围内。

    - 先把版本归一到同步库 series 键（见 synced_release_key：Alpine 3.19.1 → 3.19 等）；
    - 有静态 series 白名单的发行版（当前仅 Ubuntu）先过白名单；
    - 同步库元数据带 distros 清单时，还要求该 series 实际出现在清单中。
    """
    if not distro or not rel:
        return False
    key = synced_release_key(distro, rel)
    if not key:
        return False
    allowed = SUPPORTED_SERIES.get(distro)
    if allowed is not None and key not in allowed:
        return False
    if isinstance(meta, dict):
        if isinstance(meta.get("meta"), dict):
            meta = meta["meta"]
        distros = meta.get("distros")
        if isinstance(distros, dict):
            if distro not in distros or key not in (distros.get(distro) or []):
                return False
    return True


def centos_stream_risk(os_release: dict | None, distro: str | None = None) -> str:
    """主机若为 CentOS Stream 且映射到 RHEL 同步库，返回误报/漏报风险提示，否则返回空串。"""
    osr = os_release or {}
    oid = (osr.get("id") or "").strip().lower()
    if distro == "rhel" and oid == "centos":
        markers = " ".join(str(osr.get(k) or "")
                           for k in ("name", "pretty_name", "version", "version_id")).lower()
        if "stream" in markers:
            return CENTOS_STREAM_RISK_NOTE
    return ""


def host_target(os_id: str, version_id: str, version: str = "") -> tuple[str | None, str, str]:
    """把主机 /etc/os-release 的 ID / VERSION_ID 映射为 (同步库发行版键, 版本, 包体系)。

    未收录的发行版（如麒麟、CTyunOS、Alibaba Cloud Linux）返回 None，同步库不做匹配；
    其中 RPM 系发行版由 ssh.collect_scan_facts 读取目标机仓库安全通告（dnf updateinfo）补充比对。
    """
    oid = (os_id or "").strip().lower()
    ver = (version_id or "").strip()
    if oid in ("debian", "ubuntu"):
        return oid, ver, "dpkg"
    if oid == "alpine":
        return "alpine", ver, "apk"
    if oid in ("rocky", "almalinux"):
        return oid, ver.split(".")[0] if ver else "", "rpm"
    if oid in ("rhel", "centos", "oracle", "ol"):
        return "rhel", ver.split(".")[0] if ver else "", "rpm"
    if oid == "openeuler":
        m = re.match(r"^(\d+\.\d+)", ver)
        base = m.group(1) if m else ver
        sp = re.search(r"SP(\d+)", version or "")
        return "openeuler", (f"{base}-SP{sp.group(1)}" if sp and base else base), "rpm"
    if oid in ("opensuse-leap", "opensuse", "sles", "sled", "opensuse-tumbleweed"):
        m = re.match(r"^(\d+(?:\.\d+)?)", ver)
        return "opensuse", (m.group(1) if m else ver), "rpm"
    # CTyunOS 为 RPM 系（dnf/rpm），不能按 dpkg 处理；实际包体系以目标机采集结果为准，这里只做缺省回退
    return None, ver, ("dpkg" if oid in ("kylin", "uos", "deepin") else "rpm")
