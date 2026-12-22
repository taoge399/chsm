"""规则引擎：规则包加载、校验、判定与命令构建。

这是 v1.0 与原型最大的区别之一。原型把检查结果写在蓝图的 variants 里，
"当前值"由 crc32 生成——那是演示，不是引擎。正式版里：

- 规则是独立对象，带版本（规则包版本），与蓝图解耦（蓝图只引用规则编号）；
- 每条规则声明 check（怎么读）与 remediate（怎么改、什么风险、能否回滚）；
- 读/改都只能通过白名单执行器种类（kind/action），禁止在规则里写 Shell 字符串；
- 规则包加载时做 schema 校验 + 危险字符检查，不合格的包整包拒绝，不做"跳过坏的"
  （否则一条坏规则会被静默忽略，合规率虚高）。

判定语义按 kind 区分：文件权限比数值、挂载选项比集合、其余按大小写不敏感等值。
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..core import db
from ..core.errors import ApiError, E_PARAM

SEVERITIES = {"low", "medium", "high", "critical"}
# 修复模式：
#   auto      自动执行
#   confirm   需人工确认后执行
#   manual    只能人工处理（平台不代劳）
#   forbidden 禁止平台执行
#   check     只检查（无 remediate 时注入的默认值，必须在校验白名单里，
#             否则"校验通过的包入库后再校验"会必然失败）
MODES = {"auto", "confirm", "manual", "forbidden", "check"}
ROLLBACK_KINDS = {"auto", "manual", "none"}

# 检查器白名单：kind -> 状态键前缀
CHECK_KINDS: dict[str, str] = {
    "sshd_config": "sshd",
    "sysctl": "sysctl",
    "file_permission": "perm",
    "service_state": "svc",
    "account_check": "acct",
    "package_state": "pkg",
    "firewall_state": "fw",
    "mount_option": "mnt",
    "timezone": "sys",
    "advisory": "adv",
    "config_value": "cfg",
    "kernel_module": "mod",
    "pam_policy": "pam",
    "file_lines": "lines",
    "listening_port": "port",
    "log_service": "log",
    # 云侧只读检查（天翼云 OpenAPI）：不入目标机执行任何命令，由执行器按资产关联的云主机读取
    "cloud_vpc_subnet": "cloudvpc",
    "cloud_security_group": "cloudsg",
}

# 修复动作白名单：action -> 允许的 check.kind
REMEDIATE_ACTIONS: dict[str, set[str]] = {
    "set_sshd": {"sshd_config"},
    "set_sysctl": {"sysctl"},
    "set_file_mode": {"file_permission"},
    "disable_service": {"service_state"},
    "enable_service": {"service_state", "log_service"},
    "install_packages": {"package_state"},
    "enable_firewall": {"firewall_state"},
    "set_mount_option": {"mount_option"},
    "set_timezone": {"timezone"},
    "set_config": {"config_value"},
    "disable_module": {"kernel_module"},
    "set_pam_policy": {"pam_policy"},
    "append_lines": {"file_lines"},
    "disable_port_service": {"listening_port"},
}

# 比较运算：
#   eq/ne      等值 / 不等
#   le/ge/lt/gt 数值比较（口令有效期、SSH 超时等「不超过 N」类要求）
#   in/not_in  取值属于 / 不属于候选集合（逗号分隔）
#   no_more    仅 file_permission：实际权限位不得多于期望位（640 允许 600、不允许 644）
OPS = {"eq", "ne", "le", "ge", "lt", "gt", "in", "not_in", "no_more"}

_DANGEROUS = re.compile(r"[;&|`$<>\n\r\\]")


def state_key(rule: dict) -> str:
    check = rule["check"]
    kind = check["kind"]
    if kind in ("config_value", "pam_policy"):
        # 同一文件可能有多个受检参数/模块：状态键必须带上参数名或模块名，否则互相覆盖
        return f"{CHECK_KINDS[kind]}:{check['key']}:{check.get('param', '')}"
    return f"{CHECK_KINDS[kind]}:{check['key']}"


# ------------------------------------------------------------------ 加载与校验

def _pack_dir(version: str):
    from ..core import config

    return config.RULES_DIR / "packs" / version


def validate_pack(pack: dict) -> list[str]:
    """返回错误列表；空列表代表通过。任何错误都导致整包不可用。"""
    errs: list[str] = []
    version = pack.get("pack_version")
    if not version:
        errs.append("缺少 pack_version")
    if pack.get("schema_version") != 1:
        errs.append("schema_version 必须为 1")
    rules = pack.get("rules")
    if not isinstance(rules, list) or not rules:
        errs.append("rules 必须是非空数组")
        return errs

    # 标准目录：standards=[{id,name,short?}]，规则里的 standards 只能引用已声明的 id
    catalog_ids: set[str] = set()
    standards = pack.get("standards")
    if standards is not None:
        if not isinstance(standards, list) or not standards:
            errs.append("standards 必须是非空数组")
        else:
            for idx, std in enumerate(standards):
                if not isinstance(std, dict) or not std.get("id") or not std.get("name"):
                    errs.append(f"standards[{idx}] 缺少 id 或 name")
                    continue
                sid = str(std["id"])
                if sid in catalog_ids:
                    errs.append(f"standards 中 id 重复：{sid}")
                catalog_ids.add(sid)

    seen: set[str] = set()
    for idx, rule in enumerate(rules):
        where = f"rules[{idx}]"
        code = rule.get("code")
        if not code:
            errs.append(f"{where} 缺少 code")
            continue
        where = f"{code}"
        if code in seen:
            errs.append(f"{where} 规则编号重复")
        seen.add(code)
        for field in ("name", "category", "severity", "check"):
            if not rule.get(field):
                errs.append(f"{where} 缺少 {field}")
        if rule.get("severity") not in SEVERITIES:
            errs.append(f"{where} severity 非法")
        if not isinstance(rule.get("applies_to"), list) or not rule.get("applies_to"):
            errs.append(f"{where} applies_to 必须是非空数组")

        refs = rule.get("standards")
        if refs is not None:
            if not isinstance(refs, list) or not refs:
                errs.append(f"{where} standards 必须是非空数组")
            else:
                for ref in refs:
                    if not isinstance(ref, str) or not ref.strip():
                        errs.append(f"{where} standards 含非法条目")
                        continue
                    sid = ref.split("#", 1)[0].strip()
                    if catalog_ids and sid not in catalog_ids:
                        errs.append(f"{where} 引用了未声明的标准：{sid}")

        check = rule.get("check") or {}
        kind = check.get("kind")
        if kind not in CHECK_KINDS:
            errs.append(f"{where} 未知检查器 {kind!r}（未注册的检查器一律拒绝）")
            continue
        if not check.get("key"):
            errs.append(f"{where} check.key 必填")
        if "expect" not in check:
            errs.append(f"{where} check.expect 必填")
        op = check.get("op", "eq")
        if op not in OPS:
            errs.append(f"{where} check.op 非法：{op!r}")
        if op == "no_more" and kind != "file_permission":
            errs.append(f"{where} check.op=no_more 只适用于 file_permission")
        if kind in ("config_value", "pam_policy") and not check.get("param"):
            errs.append(f"{where} 检查器 {kind} 必须提供 check.param")
        if kind == "file_lines" and not check.get("required"):
            errs.append(f"{where} file_lines 检查器必须提供 check.required")
        # 只有会进入远端命令参数的字段才做 Shell 元字符检查；
        # expect 仅用于本地比较（如口令哈希前缀、取值集合），可含 $ 等字符。
        for field in ("key", "param"):
            value = str(check.get(field, ""))
            if _DANGEROUS.search(value):
                errs.append(f"{where} check.{field} 含 Shell 元字符，拒绝加载")

        rem = rule.get("remediate")
        if rem:
            action = rem.get("action")
            if action is None and rem.get("mode") in ("forbidden", "manual", "check"):
                # 不允许自动执行的项目本来就没有可下发的指令：forbidden=禁止改动、
                # manual=必须人工处理、check=只检查。声明了动作反而是隐患。
                pass
            elif action not in REMEDIATE_ACTIONS:
                errs.append(f"{where} 未知修复动作 {action!r}")
            elif kind not in REMEDIATE_ACTIONS[action]:
                errs.append(f"{where} 修复动作 {action} 与检查器 {kind} 不匹配")
            if rem.get("mode") not in MODES:
                errs.append(f"{where} remediate.mode 必须是 {sorted(MODES)} 之一")
            if rem.get("rollback") not in ROLLBACK_KINDS:
                errs.append(f"{where} remediate.rollback 必须是 {sorted(ROLLBACK_KINDS)} 之一")
            if rem.get("mode") in ("auto", "confirm") and "value" not in rem and action not in (
                "install_packages", "disable_module"
            ):
                errs.append(f"{where} 可自动执行的修复必须给出 value")
            if rem.get("sep") is not None and rem.get("sep") not in ("space", "equals"):
                errs.append(f"{where} remediate.sep 只能是 space 或 equals")
            # note 是给人看的说明文字，不会进入远端命令，不做 Shell 元字符限制；
            # 真正会下发的只有 value（key/param 已在上面检查）。
            if _DANGEROUS.search(str(rem.get("value", ""))):
                errs.append(f"{where} remediate.value 含 Shell 元字符，拒绝加载")
            if rem.get("mode") == "forbidden" and rem.get("rollback") == "auto":
                errs.append(f"{where} 禁止自动执行的项目不应声明可自动回滚")
        else:
            rule["remediate"] = {"mode": "check", "rollback": "none", "requires_restart": False}
    return errs


# 规则包文件缓存：每次 dashboard / 主机详情 / 蓝图查询都重新解析全部规则包并
# 逐行 ON CONFLICT UPDATE 是纯浪费；按 (文件名, mtime, size) 签名缓存，文件变动
# 或 reload-rules（force=True）时才重新校验与落库。
_PACK_CACHE: dict[str, object] = {"sig": None, "raw": [], "good": []}


def _pack_sig() -> tuple:
    from ..core import config

    root = config.RULES_DIR / "packs"
    if not root.is_dir():
        return ()
    sig = []
    for d in sorted(root.iterdir()):
        f = d / "rules.json"
        if d.is_dir() and f.is_file():
            st = f.stat()
            sig.append((d.name, st.st_mtime_ns, st.st_size))
    return tuple(sig)


def _load_raw_packs() -> list[dict]:
    from ..core import config

    packs = []
    root = config.RULES_DIR / "packs"
    if not root.is_dir():
        return packs
    for d in sorted(root.iterdir()):
        f = d / "rules.json"
        if not d.is_dir() or not f.is_file():
            continue
        raw = f.read_bytes()
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(E_PARAM, f"规则包 {d.name} 不是合法 JSON：{exc}", 500,
                           hint="请检查 rules/packs 下的规则包文件")
        data["_checksum"] = hashlib.sha256(raw).hexdigest()
        data["_path"] = str(f)
        packs.append(data)
    return packs


def load_pack_files(force: bool = False) -> list[dict]:
    sig = _pack_sig()
    if not force and _PACK_CACHE.get("sig") == sig and _PACK_CACHE.get("raw"):
        return list(_PACK_CACHE["raw"])  # type: ignore[arg-type]
    raw = _load_raw_packs()
    _PACK_CACHE.update({"raw": raw, "sig": sig, "good": None, "bad": []})
    return list(raw)


def _validated_packs(force: bool = False) -> tuple[list[dict], list[tuple[str, list[str]]]]:
    raw = load_pack_files(force=force)
    good = _PACK_CACHE.get("good")
    if not force and good is not None and _PACK_CACHE.get("sig") == _pack_sig():
        return good, list(_PACK_CACHE.get("bad") or [])  # type: ignore[return-value]
    out: list[dict] = []
    bad: list[tuple[str, list[str]]] = []
    for pack in raw:
        errs = validate_pack(pack)
        if errs:
            bad.append((str(pack.get("pack_version") or "?"), errs))
            continue
        out.append(pack)
    _PACK_CACHE["good"] = out
    _PACK_CACHE["bad"] = bad
    return out, bad


def sync_packs(force: bool = False) -> list[dict]:
    """把磁盘上的规则包校验后写入数据库（含规则快照），返回可用规则包。

    文件未变化且已落库时不重复写库；force=True（reload-rules）强制重写。
    """
    raw, bad = _validated_packs(force=force)
    if bad or force or not _pack_cache_synced():
        for version, errs in bad:
            db.set_setting(f"rules_pack_error:{version}", "; ".join(errs))
        for pack in raw:
            db.set_setting(f"rules_pack_error:{pack['pack_version']}", "")
            existing = db.query_one("SELECT checksum FROM rule_packs WHERE version=?", (pack["pack_version"],))
            # 旧版本/旧校验和留下的、已不在当前包里的快照行必须清掉，避免删减规则后接口仍返回旧规则。
            codes = [r["code"] for r in pack["rules"]]
            if codes:
                marks = ",".join("?" for _ in codes)
                db.execute(
                    f"DELETE FROM rule_pack_rules WHERE pack_version=? AND code NOT IN ({marks})",
                    (pack["pack_version"], *codes),
                )
            if existing and existing["checksum"] == pack["_checksum"] and not force:
                continue
            if not existing:
                db.insert(
                    "rule_packs",
                    {
                        "version": pack["pack_version"],
                        "checksum": pack["_checksum"],
                        "loaded_at": db.utcnow(),
                        "active": 1,
                    },
                )
            else:
                db.execute("UPDATE rule_packs SET checksum=?, loaded_at=? WHERE version=?",
                           (pack["_checksum"], db.utcnow(), pack["pack_version"]))
            for rule in pack["rules"]:
                db.execute(
                    "INSERT INTO rule_pack_rules (pack_version, code, payload) VALUES (?,?,?) "
                    "ON CONFLICT(pack_version, code) DO UPDATE SET payload=excluded.payload",
                    (pack["pack_version"], rule["code"], json.dumps(rule, ensure_ascii=False)),
                )
        _mark_pack_synced()
    return [{k: v for k, v in pack.items() if not k.startswith("_")} | {"checksum": pack["_checksum"]} for pack in raw]


def _pack_cache_synced() -> bool:
    from ..core import config  # noqa: F401

    return bool(_PACK_CACHE.get("synced_sig") == _pack_sig())


def _mark_pack_synced() -> None:
    _PACK_CACHE["synced_sig"] = _pack_sig()


def active_pack() -> dict:
    """始终使用磁盘上最新版本的规则包，并把当前生效版本记到 settings 供排查。

    旧实现优先沿用 settings 里记录的历史版本，导致新增规则包后老库不会自动切换；
    规则包没有「回滚钉住」入口（activate-rules 已移除），这里统一以最新版本为准。
    历史规则包仍保留在 rules/packs 与数据库快照中，供旧订单与报告按原版本展开。
    """
    packs = {p["pack_version"]: p for p in sync_packs()}
    if not packs:
        raise ApiError(E_PARAM, "没有可用的规则包", 500, hint="请检查 rules/packs 目录与规则包文件")
    version = sorted(packs)[-1]
    if db.setting("active_rules_pack") != version:
        db.set_setting("active_rules_pack", version)
    return packs[version]


def pack_catalog(pack_version: str) -> dict[str, dict]:
    """某规则包声明的标准目录（id -> {id,name,short}）。"""
    for pack in load_pack_files():
        if pack.get("pack_version") == pack_version:
            return {str(s["id"]): s for s in (pack.get("standards") or []) if isinstance(s, dict) and s.get("id")}
    return {}


def format_standards(refs: list[str] | None, catalog: dict[str, dict]) -> list[str]:
    """把规则里的标准引用（id 或 id#条款）格式化成短标签，供界面与报告展示。"""
    out: list[str] = []
    for ref in refs or []:
        sid, _, clause = str(ref).partition("#")
        std = catalog.get(sid)
        name = (std or {}).get("short") or (std or {}).get("name") or sid
        out.append(f"{name} {clause}".strip() if clause else name)
    return out


def pack_rules(pack_version: str) -> list[dict]:
    rows = db.query("SELECT payload FROM rule_pack_rules WHERE pack_version=? ORDER BY rowid", (pack_version,))
    return [db.dec(r["payload"], {}) for r in rows]


def rules_for(pack_version: str, asset: dict) -> list[dict]:
    return [r for r in pack_rules(pack_version) if asset["os_family"] in r.get("applies_to", [])]


# ------------------------------------------------------------------ 判定

def _norm(value: Any) -> str:
    return str(value if value is not None else "").strip().lower()


def _num(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def compare(kind: str, value: str, expect: str, op: str = "eq") -> bool:
    v, e = _norm(value), _norm(expect)
    op = (op or "eq").lower()
    # 受检文件不存在（如未安装 cron 时的 /etc/crontab）：没有可加固对象，
    # 按"不适用"视为合规，不能判不合规再去 chmod 一个不存在的文件。
    if kind == "file_permission" and v == "missing":
        return True
    if kind in ("cloud_vpc_subnet", "cloud_security_group"):
        # 云侧检查值形如 "<判定头>|<给人看的明细>"：not-cloud 表示未关联云主机（不适用，视为通过）
        head = v.split("|", 1)[0].strip()
        if head == "not-cloud":
            return True
        if kind == "cloud_security_group":
            return head == e
        a, b = _num(head), _num(e)
        if a is None or b is None:
            return False
        return {"le": a <= b, "ge": a >= b, "lt": a < b, "gt": a > b, "eq": a == b}.get(op, a == b)
    if op == "ne":
        return v != e
    if op in ("le", "ge", "lt", "gt"):
        a, b = _num(v), _num(e)
        if a is None or b is None:
            return False
        return {"le": a <= b, "ge": a >= b, "lt": a < b, "gt": a > b}[op]
    if op in ("in", "not_in"):
        options = {x.strip() for x in e.split(",") if x.strip()}
        return (v in options) if op == "in" else (v not in options)
    if kind == "file_permission" and op == "no_more":
        try:
            return (int(v, 8) & ~int(e, 8)) == 0
        except ValueError:
            return False
    if kind == "mount_option":
        have = {x.strip() for x in v.split(",") if x.strip()}
        want = {x.strip() for x in e.split(",") if x.strip()}
        return want.issubset(have)
    if kind == "file_permission":
        try:
            return int(v, 8) == int(e, 8)
        except ValueError:
            return v == e
    if kind == "sshd_config":
        # sshd 的 prohibit-password 语义上等于禁止口令登录，却不等于 PermitRootLogin no
        return v == e
    if kind == "package_state":
        return (v == "installed") if e == "installed" else (v == e)
    if kind == "service_state":
        # 服务根本不存在（not-found）或已被 mask，等价于"不会运行"：
        # 要求"停用"的规则应当算满足，否则每台没装 telnet 的机器都会被判不合规。
        if e == "disabled" and v in ("not-found", "masked"):
            return True
        return v == e
    if kind == "kernel_module":
        if e in ("absent", "none"):
            return v in ("none", "absent", "")
        return v == e
    if kind == "pam_policy":
        # PAM 模块参数按「要求项全部具备」判定：顺序无关，缺任一参数即不合规
        want = {x for x in e.split() if x}
        have = {x for x in v.split() if x}
        return want.issubset(have) if want else True
    return v == e


def display_current(rule: dict, value: str) -> str:
    check = rule["check"]
    tpl = check.get("display") or "{key} = {value}"
    shown = value or "未知"
    # 云侧检查的 value 带判定头（如 "1|vpc-d ..."），界面/报告只展示竖线后的明细
    if check.get("kind") in ("cloud_vpc_subnet", "cloud_security_group") and "|" in str(shown):
        shown = str(shown).split("|", 1)[1]
    return tpl.format(key=check.get("key", ""), value=shown, expect=check.get("expect", ""))


def display_target(rule: dict) -> str:
    check = rule["check"]
    tpl = check.get("target_display") or check.get("display") or "{key} = {value}"
    return tpl.format(key=check.get("key", ""), value=check.get("expect", ""), expect=check.get("expect", ""))


# missing-dir：配置文件与其所在目录都不存在（如未装 auditd 时的 /etc/audit/auditd.conf），
# 不能靠新建文件假装"已配置"，按未知处理、只提示不自动修复。
UNKNOWN_VALUES = {"unknown", "unset", "", "missing-dir"}


def evaluate(rule: dict, value: str) -> dict:
    check = rule["check"]
    kind = check["kind"]
    op = check.get("op", "eq")
    # 拿不到结论就说"未知"，不要说"不合规"：advisory 型检查（如内核安全更新）
    # 在没有漏洞库/权威数据源时本来就无法判定，报成不合规等于编造结论。
    raw = (value or "").strip().lower()
    # config_value / pam_policy 读到 unset：文件存在但参数/模块行没配（被注释或缺行），是确定状态
    # （如 RHEL/CentOS 默认 pwquality.conf 全被注释、PAM 未启用 pwquality），
    # 应判不合规并允许补写，不能当成读取失败。
    unknown_hit = raw in UNKNOWN_VALUES and not (kind in ("config_value", "pam_policy") and raw == "unset")
    inconclusive = kind == "advisory" or unknown_hit
    compliant = False if inconclusive else compare(kind, value, check["expect"], op)
    return {
        "code": rule["code"],
        "name": rule["name"],
        "category": rule["category"],
        "category_label": rule.get("category_label", rule["category"]),
        "severity": rule["severity"],
        "status": "unknown" if inconclusive else ("compliant" if compliant else "noncompliant"),
        "current": display_current(rule, value),
        "target": display_target(rule),
        "value": value,
        "expect": check["expect"],
        "op": op,
        "mode": rule.get("remediate", {}).get("mode", "check"),
        "requires_restart": bool(rule.get("remediate", {}).get("requires_restart")),
        "rollback": rule.get("remediate", {}).get("rollback", "none"),
        "note": rule.get("remediate", {}).get("note") or rule.get("rationale", ""),
        "standards": rule.get("standards") or [],
        "rationale": rule.get("rationale") or "",
    }


def initial_value(rule: dict, asset: dict) -> str:
    """仿真环境初始化：按资产画像稳定生成"当前值"。

    同一台主机 + 同一条规则永远得到同一结果（便于复扫对比），
    且修复写回后再次读取能读到新值——这是"修复-复验"闭环成立的前提。
    """
    if str(rule.get("check", {}).get("kind", "")).startswith("cloud_"):
        # 仿真环境没有云主机/云凭据：按「未关联云主机（不适用）」初始化，不伪造云上合规结论
        return "not-cloud|仿真模式未关联天翼云主机，不适用"
    sim = rule.get("sim") or {}
    good = str(sim.get("good", rule["check"]["expect"]))
    bad = sim.get("bad") or (["__bad__"] if good != "unknown" else ["unknown"])
    weight = int(sim.get("weight", 35))
    ratio = {"clean": 0.15, "typical": weight / 100.0, "drift": 0.75}.get(asset.get("sim_profile", "typical"), 0.35)
    seed = f"{asset['id']}:{rule['code']}:{good}".encode("utf-8")
    pick = int.from_bytes(hashlib.sha256(seed).digest()[:4], "big") % 100
    if pick >= ratio * 100:
        return good
    idx = int.from_bytes(hashlib.sha256(seed + b"bad").digest()[:2], "big") % len(bad)
    value = str(bad[idx]).replace("{expect}", str(rule["check"]["expect"]))
    return value
