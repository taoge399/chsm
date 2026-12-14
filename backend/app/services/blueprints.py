"""蓝图加载与解析。

蓝图是版本化对象（docs/03 §2）：交付单会冻结 blueprint_id + version，
因此这里只读加载，不做运行时热改；`extends` 在加载期展开，保证冻结快照
就是最终生效项集合。
"""

from __future__ import annotations

import json
import pathlib
import zlib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[3]
BP_DIR = ROOT / "rules" / "blueprints"

_CACHE: dict[str, dict] = {}


def _norm(key: str) -> str:
    return key.replace("-", "_")


def load_all() -> list[dict]:
    """返回已展开 extends 的蓝图列表（保持文件顺序）。"""
    raw: dict[str, dict] = {}
    order: list[str] = []
    for path in sorted(BP_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        key = _norm(data["blueprint_id"])
        raw[key] = data
        order.append(key)

    resolved: dict[str, dict] = {}

    def resolve(key: str, stack: tuple[str, ...] = ()) -> dict:
        if key in resolved:
            return resolved[key]
        if key in stack:
            raise ValueError(f"蓝图循环继承: {' -> '.join(stack + (key,))}")
        bp = raw[key]
        items: list[dict] = []
        parent_pack = None
        if bp.get("extends"):
            parent_key = _norm(bp["extends"])
            if parent_key not in raw:
                raise ValueError(f"蓝图 {bp['blueprint_id']} 继承了不存在的 {bp['extends']}")
            parent = resolve(parent_key, stack + (key,))
            items.extend(dict(i) for i in parent["items"])
            parent_pack = parent.get("rules_pack")
        items.extend(dict(i) for i in bp.get("items", []))
        if bp.get("check_only"):
            items = [{**i, "action": "check"} for i in items]
        merged = {**bp, "items": items, "rules_pack": bp.get("rules_pack") or parent_pack}
        merged.pop("extends", None)
        resolved[key] = merged
        return merged

    return [resolve(k) for k in order]


def cached_all() -> list[dict]:
    global _CACHE
    if not _CACHE:
        _CACHE = {bp["blueprint_id"]: bp for bp in load_all()}
    return list(_CACHE.values())


def get(blueprint_id: str) -> dict:
    for bp in cached_all():
        if bp["blueprint_id"] == blueprint_id:
            return bp
    raise KeyError(blueprint_id)


def recommend(asset: dict) -> str:
    """按环境与兼容性推荐蓝图，用户只需确认。"""
    if asset.get("compat") != "verified":
        return "bp-check-linux"
    if asset.get("environment") in ("production", "staging"):
        return "bp-hardened-linux"
    return "bp-std-linux"


def supports(bp: dict, asset: dict) -> bool:
    return asset.get("os_family") in bp.get("applies_to", [])


def current_value(item: dict, asset: dict) -> dict:
    """稳定复现"当前值"：同一主机同一规则每次结果一致，便于复扫对比。"""
    variants = item.get("variants") or [{"current": "未知", "compliant": False}]
    if item["code"] in asset.get("forced_issues", []):
        return variants[0]
    idx = zlib.crc32(f"{asset['id']}:{item['code']}".encode()) % len(variants)
    return variants[idx]


def public_bp(bp: dict) -> dict[str, Any]:
    return {
        "blueprint_id": bp["blueprint_id"],
        "name": bp["name"],
        "version": bp["version"],
        "tier": bp["tier"],
        "summary": bp["summary"],
        "applies_to": bp["applies_to"],
        "rules_pack": bp["rules_pack"],
        "check_only": bool(bp.get("check_only")),
        "item_count": len(bp["items"]),
    }
