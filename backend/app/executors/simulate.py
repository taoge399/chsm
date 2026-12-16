"""仿真执行器：不连接任何主机，但"状态是真的"。

它把每台主机的配置状态存在 host_states 表里：预检查读它、修复改它、复验再读它。
所以"修复 → 复验通过"是真实的状态迁移，而不是写死一个结论。

用途明确：演示、回归测试、UI 演练。界面与自检会一直标明"仿真模式"，
不允许在客户现场把它当成真实执行（docs/07 §1 有边界说明）。
"""

from __future__ import annotations

import hashlib
import time

from ..core import db
from ..rules import engine
from .base import ActionResult, Executor, Probe, ScriptResult, StateRead, truncate_output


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

    # ---------- 自定义脚本 / 漏洞扫描采集（仿真） ----------

    def run_script(self, asset: dict, *, content: str, shell: str, args: list[str],
                   timeout: int) -> ScriptResult:
        if asset.get("status") == "offline":
            return ScriptResult(False, 255, "", "主机不可达（仿真）", 0)
        started = time.time()
        time.sleep(0.2)
        arg_text = " ".join(args) if args else "（无）"
        out = (f"[仿真] 在 {asset['hostname']}（{asset['os_name']} {asset['os_version']}）上执行脚本\n"
               f"[仿真] 解释器={shell} 参数={arg_text} 脚本大小={len(content)} 字节\n"
               f"[仿真] 执行完成（仿真通道未连接真实主机，不会改动目标机）")
        return ScriptResult(True, 0, truncate_output(out), "执行成功（仿真）",
                            int((time.time() - started) * 1000))

    def collect_scan_facts(self, asset: dict) -> dict:
        if asset.get("status") == "offline":
            return {"error": "主机不可达（仿真）"}
        return _sim_scan_facts(asset)


# ------------------------------------------------------------------ 漏洞扫描仿真事实
# 仿真的"已安装软件版本 + 监听端口"按发行版给一套稳定样例，让演示与回归能覆盖
# 命中与不命中两类情况；真实主机走 SSHExecutor.collect_scan_facts 实采。

_SIM_OS_PACKAGES = {
    "ubuntu": {
        "openssh-server": "1:8.9p1-3ubuntu0.10", "sudo": "1.9.9-1ubuntu2",
        "policykit-1": "0.105-33", "xz-utils": "5.2.5-2ubuntu1",
    },
    "rocky": {
        "openssh": "8.7p1-38.el9", "sudo": "1.9.5p2-1.el9",
        "polkit": "0.117-11.el9", "xz": "5.2.6-1.el9",
    },
    "openeuler": {
        "openssh": "9.3p1-2.oe2403", "sudo": "1.9.15p5-1.oe2403",
        "polkit": "122-1.oe2403", "xz": "5.4.2-1.oe2403",
    },
    "alibaba": {
        "openssh": "8.0p1-12.0.1.al8", "sudo": "1.9.5p2-1.al8",
        "polkit": "0.115-15.al8", "xz": "5.2.4-3.al8",
    },
    "kylin": {
        "openssh": "8.2p1-16.ky10", "sudo": "1.9.5p2-1.ky10",
        "polkit": "0.113-1.ky10", "xz": "5.2.4-1.ky10",
    },
    "centos": {
        "openssh": "7.4p1-23.el7", "sudo": "1.8.23-10.el7",
        "polkit": "0.112-26.el7", "xz": "5.2.2-1.el7",
    },
    "debian": {
        "openssh-server": "1:9.2p1-2+deb12u3", "sudo": "1.9.13p3-1",
        "polkitd": "122-3", "xz-utils": "5.4.1-0.2",
    },
}

_SIM_PORTS_BY_HOST = {
    "ctyun-prod-01": [("tcp", "0.0.0.0", 6379)],
    "hw-prod-01": [("tcp", "127.0.0.1", 6379)],
    "ali-prod-01": [("tcp", "0.0.0.0", 9200)],
    "tx-test-01": [("tcp", "0.0.0.0", 3306)],
    "idc-db-01": [("tcp", "0.0.0.0", 5432), ("tcp", "127.0.0.1", 6379)],
    "idc-app-01": [("tcp", "0.0.0.0", 23), ("tcp", "0.0.0.0", 11211)],
    "vmware-web-01": [("tcp", "0.0.0.0", 445)],
}


def _sim_scan_facts(asset: dict) -> dict:
    name = f"{asset.get('os_name', '')} {asset.get('os_version', '')}".lower()
    pkgs: dict[str, str] = {}
    for key, versions in _SIM_OS_PACKAGES.items():
        if key in name:
            pkgs = dict(versions)
            break
    if not pkgs:
        pkgs = {"openssh": "9.6p1-1", "sudo": "1.9.15p5-1", "xz": "5.4.6-1"}
    ports = [{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "exposed": True}]
    for proto, addr, port in _SIM_PORTS_BY_HOST.get(asset.get("hostname", ""), []):
        exposed = addr in ("0.0.0.0", "::", "*")
        ports.append({"proto": proto, "addr": addr, "port": port, "exposed": exposed})
    return {"packages": pkgs, "kernel": "5.15.0-sim", "ports": ports}
