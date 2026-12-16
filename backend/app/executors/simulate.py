"""仿真执行器：不连接任何主机，但"状态是真的"。

它把每台主机的配置状态存在 host_states 表里：预检查读它、修复改它、复验再读它。
所以"修复 → 复验通过"是真实的状态迁移，而不是写死一个结论。

用途明确：演示、回归测试、UI 演练。界面与自检会一直标明"仿真模式"，
不允许在客户现场把它当成真实执行（docs/07 §1 有边界说明）。
"""

from __future__ import annotations

import hashlib

from ..core import db
from ..rules import engine
from .base import ActionResult, Executor, Probe, StateRead


def state_rows(asset_id: str) -> dict[str, str]:
    rows = db.query("SELECT state_key, value FROM host_states WHERE asset_id=?", (asset_id,))
    return {r["state_key"]: r["value"] for r in rows}


def set_state(asset_id: str, key: str, value: str) -> None:
    db.execute(
        "INSERT INTO host_states (asset_id, state_key, value, updated_at) VALUES (?,?,?,?) "
        "ON CONFLICT(asset_id, state_key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        (asset_id, key, value, db.utcnow()),
    )


def ensure_states(asset: dict, rules: list[dict]) -> dict[str, str]:
    """为缺失的状态键生成稳定初值（幂等）。"""
    have = state_rows(asset["id"])
    missing = [(engine.state_key(r), engine.initial_value(r, asset)) for r in rules if engine.state_key(r) not in have]
    for key, value in missing:
        set_state(asset["id"], key, value)
        have[key] = value
    return have


def reset_states(asset: dict, rules: list[dict]) -> None:
    db.execute("DELETE FROM host_states WHERE asset_id=?", (asset["id"],))
    ensure_states(asset, rules)


class SimulateExecutor(Executor):
    name = "simulate"
    simulated = True

    def probe(self, asset: dict) -> Probe:
        if asset.get("status") == "offline":
            return Probe(False, "主机不可达：连接超时（仿真）", fingerprint=None)
        return Probe(
            True,
            f"仿真连通：{asset['os_name']} {asset['os_version']} ({asset['arch']})",
            os_hint=f"{asset['os_family']}/{asset['os_version']}",
            fingerprint=hashlib.sha256(asset["id"].encode()).hexdigest()[:32],
        )

    def read_states(self, asset: dict, rules: list[dict]) -> StateRead:
        values = ensure_states(asset, rules)
        return StateRead({engine.state_key(r): values.get(engine.state_key(r), "") for r in rules})

    def snapshot(self, asset: dict) -> dict:
        return {"asset_id": asset["id"], "states": state_rows(asset["id"]), "at": db.utcnow()}

    def apply(self, asset: dict, rule: dict, current: str) -> ActionResult:
        key = engine.state_key(rule)
        check = rule["check"]
        op = check.get("op", "eq")
        target = str(check["expect"])
        # 修复后的值必须真的满足本规则的判定：`op=in` 的 expect 是候选集合
        # （如 "INFO,VERBOSE"），直接写入集合字符串反而判为不合规。
        if not engine.compare(check["kind"], target, check["expect"], op):
            rem = rule.get("remediate") or {}
            cand = str(rem.get("value") or "")
            if cand and engine.compare(check["kind"], cand, check["expect"], op):
                target = cand
            elif op in ("in", "not_in"):
                target = check["expect"].split(",")[0].strip()
        set_state(asset["id"], key, target)
        return ActionResult(
            True,
            f"已写入 {key} = {target}（变更前 {current or '未知'}）",
            before=current,
            after=target,
            output=f"simulated write {key}={target}",
            rollback_ref=f"snapshot:{asset['id']}:{key}",
        )

    def validate(self, asset: dict, rule: dict) -> ActionResult:
        if rule["check"]["kind"] == "sshd_config":
            return ActionResult(True, "sshd -t 语法校验通过（仿真）", output="syntax OK")
        return ActionResult(True, "变更后校验通过（仿真）")

    def rollback(self, asset: dict, rule: dict, before: str, ref: str | None) -> ActionResult:
        key = engine.state_key(rule)
        set_state(asset["id"], key, before or "unknown")
        return ActionResult(True, f"已按快照恢复 {key} = {before or '未知'}（仿真）", after=before)
