"""蓝图：把"标准交付应该做成什么样"表达成规则编号 + 覆盖项。

v2 起蓝图不再内嵌检查逻辑（v1 的 variants 已删除）：蓝图只引用规则编号，
规则的检查/修复由规则包定义。这样同一套规则可以被多套蓝图复用，
也不会出现"蓝图说 644、规则说 600"这种自相矛盾。
"""

from __future__ import annotations

import json
from typing import Any

from ..core import config, db
from ..core.errors import ApiError, E_NOT_FOUND, E_PARAM
from ..rules import engine

_CACHE: dict[str, dict] = {}


def _norm(value: str) -> str:
    return value.replace("-", "_")


def _load_files() -> dict[str, dict]:
    raw: dict[str, dict] = {}
    root = config.RULES_DIR / "blueprints"
    if not root.is_dir():
        return raw
    for path in sorted(root.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ApiError(E_PARAM, f"蓝图文件 {path.name} 无法解析：{exc}", 500)
        raw[_norm(data["blueprint_id"])] = data
    return raw


def load_all() -> list[dict]:
    raw = _load_files()
    resolved: dict[str, dict] = {}

    def resolve(key: str, stack: tuple[str, ...] = ()) -> dict:
        if key in resolved:
            return resolved[key]
        if key in stack:
            raise ApiError(E_PARAM, f"蓝图存在循环继承：{' -> '.join(stack + (key,))}", 500)
        if key not in raw:
            raise ApiError(E_NOT_FOUND, f"蓝图不存在：{key}", 404)
        bp = raw[key]
        codes: list[str] = []
        overrides: dict[str, dict] = {}
        pack = bp.get("rules_pack")
        if bp.get("extends"):
            parent = resolve(_norm(bp["extends"]), stack + (key,))
            codes.extend(parent["rule_codes"])
            overrides.update(parent.get("overrides") or {})
            pack = pack or parent.get("rules_pack")
        codes.extend(bp.get("rule_codes") or [])
        overrides.update(bp.get("overrides") or {})
        merged = {
            **bp,
            "rule_codes": list(dict.fromkeys(codes)),
            "overrides": overrides,
            "rules_pack": pack,
        }
        merged.pop("extends", None)
        resolved[key] = merged
        return merged

    return [resolve(k) for k in raw]


def cached_all() -> list[dict]:
    global _CACHE
    if not _CACHE:
        _CACHE = {bp["blueprint_id"]: bp for bp in load_all()}
    return list(_CACHE.values())


def invalidate() -> None:
    global _CACHE
    _CACHE = {}


def get(blueprint_id: str) -> dict:
    for bp in cached_all():
        if bp["blueprint_id"] == blueprint_id:
            return bp
    raise ApiError(E_NOT_FOUND, f"蓝图不存在：{blueprint_id}", 404, hint="请刷新页面后重新选择蓝图")


def supports(bp: dict, asset: dict) -> bool:
    return asset.get("os_family") in (bp.get("applies_to") or [])


PROVIDER_BLUEPRINTS = {
    "aliyun": "bp-aliyun-linux",
    "huawei": "bp-huawei-linux",
    "ctyun": "bp-ctyun-linux",
    "tencent": "bp-tencent-cvm",
}


def recommend(asset: dict) -> str:
    """按兼容性、云厂商与环境给出默认蓝图，一线人员只需要确认。"""
    if asset.get("compat") != "verified":
        return "bp-check-linux"
    vendor_bp = PROVIDER_BLUEPRINTS.get(asset.get("provider") or "")
    if vendor_bp and any(bp["blueprint_id"] == vendor_bp for bp in cached_all()):
        return vendor_bp
    if asset.get("environment") in ("production", "staging"):
        return "bp-hardened-linux"
    return "bp-std-linux"


def resolve_rules(bp: dict, pack_version: str | None = None) -> list[dict]:
    """把蓝图展开成规则对象列表（含覆盖项），并校验规则编号存在。"""
    version = pack_version or bp.get("rules_pack") or engine.active_pack()["pack_version"]
    available = {r["code"]: r for r in engine.pack_rules(version)}
    if not available:
        raise ApiError(E_PARAM, f"规则包 {version} 没有任何规则", 500)
    out: list[dict] = []
    missing: list[str] = []
    for code in bp["rule_codes"]:
        rule = available.get(code)
        if not rule:
            missing.append(code)
            continue
        override = (bp.get("overrides") or {}).get(code) or {}
        if override:
            rule = {**rule, "remediate": {**(rule.get("remediate") or {}), **override}}
        if bp.get("check_only"):
            rule = {**rule, "remediate": {**(rule.get("remediate") or {}), "mode": "check"}}
        out.append(rule)
    if missing:
        raise ApiError(E_PARAM, f"蓝图引用了规则包 {version} 中不存在的规则：{', '.join(missing)}", 500,
                       hint="请检查蓝图与规则包版本是否匹配")
    return out


def public_bp(bp: dict) -> dict[str, Any]:
    try:
        rules = resolve_rules(bp)
        rule_meta = [
            {"code": r["code"], "name": r["name"], "severity": r["severity"],
             "mode": (r.get("remediate") or {}).get("mode", "check")}
            for r in rules
        ]
        error = None
    except ApiError as exc:
        rule_meta, error = [], exc.message
    pack_version = bp.get("rules_pack") or ""
    catalog = engine.pack_catalog(pack_version) if pack_version and error is None else {}
    aligned = []
    for ref in bp.get("aligned_standards") or []:
        sid, _, clause = str(ref).partition("#")
        std = catalog.get(sid)
        name = (std or {}).get("short") or (std or {}).get("name") or sid
        aligned.append({"id": sid, "name": name, "full": (std or {}).get("name") or sid, "clause": clause})
    return {
        "blueprint_id": bp["blueprint_id"],
        "name": bp["name"],
        "version": bp["version"],
        "tier": bp.get("tier", "standard"),
        "summary": bp.get("summary", ""),
        "applies_to": bp.get("applies_to", []),
        "rules_pack": bp.get("rules_pack"),
        "provider": bp.get("provider"),
        "aligned_standards": aligned,
        "standards_catalog": [{"id": s["id"], "name": s.get("name"), "short": s.get("short") or s.get("name")}
                              for s in catalog.values()],
        "check_only": bool(bp.get("check_only")),
        "rule_count": len(bp["rule_codes"]),
        "rules": rule_meta,
        "error": error,
    }


def rule_pack_status() -> dict:
    pack = engine.active_pack()
    rows = db.query("SELECT * FROM rule_packs ORDER BY loaded_at DESC")
    errs = {
        row["key"].split(":", 1)[1]: row["value"]
        for row in db.query("SELECT key, value FROM settings WHERE key LIKE 'rules_pack_error:%' AND value != ''")
    }
    return {
        "active": pack["pack_version"],
        "checksum": pack["checksum"],
        "rule_count": len(pack.get("rules") or []),
        "packs": [
            {"version": r["version"], "checksum": r["checksum"], "loaded_at": r["loaded_at"]} for r in rows
        ],
        "errors": errs,
    }
