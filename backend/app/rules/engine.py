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
}

# 修复动作白名单：action -> 允许的 check.kind
REMEDIATE_ACTIONS: dict[str, set[str]] = {
    "set_sshd": {"sshd_config"},
    "set_sysctl": {"sysctl"},
    "set_file_mode": {"file_permission"},
    "disable_service": {"service_state"},
    "enable_service": {"service_state"},
    "install_packages": {"package_state"},
    "enable_firewall": {"firewall_state"},
    "set_mount_option": {"mount_option"},
    "set_timezone": {"timezone"},
}

_DANGEROUS = re.compile(r"[;&|`$<>\n\r\\]")


def state_key(rule: dict) -> str:
    kind = rule["check"]["kind"]
    return f"{CHECK_KINDS[kind]}:{rule['check']['key']}"


# ------------------------------------------------------------------ 加载与校验

def _pack_dir(version: str):
    from ..core import config

    return config.RULES_DIR / "packs" / version


def load_pack_files() -> list[dict]:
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

        check = rule.get("check") or {}
        kind = check.get("kind")
        if kind not in CHECK_KINDS:
            errs.append(f"{where} 未知检查器 {kind!r}（未注册的检查器一律拒绝）")
            continue
        if not check.get("key"):
            errs.append(f"{where} check.key 必填")
        if "expect" not in check:
            errs.append(f"{where} check.expect 必填")
        for field in ("key", "expect"):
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
            if rem.get("mode") in ("auto", "confirm") and "value" not in rem and action != "install_packages":
                errs.append(f"{where} 可自动执行的修复必须给出 value")
            for field in ("value", "note"):
                if _DANGEROUS.search(str(rem.get(field, ""))):
                    errs.append(f"{where} remediate.{field} 含 Shell 元字符，拒绝加载")
            if rem.get("mode") == "forbidden" and rem.get("rollback") == "auto":
                errs.append(f"{where} 禁止自动执行的项目不应声明可自动回滚")
        else:
            rule["remediate"] = {"mode": "check", "rollback": "none", "requires_restart": False}
    return errs


def sync_packs() -> list[dict]:
    """把磁盘上的规则包校验后写入数据库（含规则快照），返回可用规则包。"""
    good: list[dict] = []
    for pack in load_pack_files():
        errs = validate_pack(pack)
        if errs:
            db.set_setting(f"rules_pack_error:{pack.get('pack_version', '?')}", "; ".join(errs))
            continue
        db.set_setting(f"rules_pack_error:{pack['pack_version']}", "")
        if not db.query_one("SELECT version FROM rule_packs WHERE version=?", (pack["pack_version"],)):
            db.insert(
                "rule_packs",
                {
                    "version": pack["pack_version"],
                    "checksum": pack["_checksum"],
                    "loaded_at": db.utcnow(),
                    "active": 1,
                },
            )
        for rule in pack["rules"]:
            db.execute(
                "INSERT INTO rule_pack_rules (pack_version, code, payload) VALUES (?,?,?) "
                "ON CONFLICT(pack_version, code) DO UPDATE SET payload=excluded.payload",
                (pack["pack_version"], rule["code"], json.dumps(rule, ensure_ascii=False)),
            )
        good.append({k: v for k, v in pack.items() if not k.startswith("_")} | {"checksum": pack["_checksum"]})
    return good


def active_pack() -> dict:
    chosen = db.setting("active_rules_pack")
    packs = {p["pack_version"]: p for p in sync_packs()}
    if not packs:
        raise ApiError(E_PARAM, "没有可用的规则包", 500, hint="请检查 rules/packs 目录与规则包文件")
    if chosen and chosen in packs:
        return packs[chosen]
    version = sorted(packs)[-1]
    db.set_setting("active_rules_pack", version)
    return packs[version]


def pack_rules(pack_version: str) -> list[dict]:
    rows = db.query("SELECT payload FROM rule_pack_rules WHERE pack_version=? ORDER BY rowid", (pack_version,))
    return [db.dec(r["payload"], {}) for r in rows]


def rules_for(pack_version: str, asset: dict) -> list[dict]:
    return [r for r in pack_rules(pack_version) if asset["os_family"] in r.get("applies_to", [])]


# ------------------------------------------------------------------ 判定

def _norm(value: Any) -> str:
    return str(value if value is not None else "").strip().lower()


def compare(kind: str, value: str, expect: str) -> bool:
    v, e = _norm(value), _norm(expect)
    if kind == "mount_option":
        have = {x.strip() for x in v.split(",") if x.strip()}
        want = {x.strip() for x in e.split(",") if x.strip()}
        return want.issubset(have)
    if kind == "file_permission":
        try:
            return int(v) == int(e)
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
    return v == e


def display_current(rule: dict, value: str) -> str:
    check = rule["check"]
    tpl = check.get("display") or "{key} = {value}"
    return tpl.format(key=check.get("key", ""), value=value or "未知", expect=check.get("expect", ""))


def display_target(rule: dict) -> str:
    check = rule["check"]
    tpl = check.get("target_display") or check.get("display") or "{key} = {value}"
    return tpl.format(key=check.get("key", ""), value=check.get("expect", ""), expect=check.get("expect", ""))


UNKNOWN_VALUES = {"unknown", "unset", ""}


def evaluate(rule: dict, value: str) -> dict:
    kind = rule["check"]["kind"]
    # 拿不到结论就说"未知"，不要说"不合规"：advisory 型检查（如内核安全更新）
    # 在没有漏洞库/权威数据源时本来就无法判定，报成不合规等于编造结论。
    inconclusive = kind == "advisory" or (value or "").strip().lower() in UNKNOWN_VALUES
    compliant = False if inconclusive else compare(kind, value, rule["check"]["expect"])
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
        "expect": rule["check"]["expect"],
        "mode": rule.get("remediate", {}).get("mode", "check"),
        "requires_restart": bool(rule.get("remediate", {}).get("requires_restart")),
        "rollback": rule.get("remediate", {}).get("rollback", "none"),
        "note": rule.get("remediate", {}).get("note") or rule.get("rationale", ""),
    }


def initial_value(rule: dict, asset: dict) -> str:
    """仿真环境初始化：按资产画像稳定生成"当前值"。

    同一台主机 + 同一条规则永远得到同一结果（便于复扫对比），
    且修复写回后再次读取能读到新值——这是"修复-复验"闭环成立的前提。
    """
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
