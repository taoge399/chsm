"""版本清单。

原型阶段：platform 版本硬编码为 0.1.0-prototype，且 applied_patches 为空。
自检页会如实显示"无 patch 记录 / 未接入介质仓库"，不伪装成可升级状态。
正式实现由签名 tag 派生（docs/03 §2），不允许手写。
"""

from __future__ import annotations

PLATFORM_VERSION = "0.1.0-prototype"
PLATFORM_CHANNEL = "prototype"
BUILD = {
    "git_branch": "feat/prototype-v0",
    "build_mode": "source",
}
OBJECTS = {
    "platform": PLATFORM_VERSION,
    "rules-pack": "2026.12.1",
    "blueprint": "1.0.0",
    "compat-matrix": "2026.11.0",
    "agent": "未接入",
    "offline-media": "未构建",
}

GATES = [
    {"id": "api-contract", "name": "API 契约测试", "status": "planned"},
    {"id": "patch-contract", "name": "补丁契约校验", "status": "planned"},
    {"id": "upgrade-matrix", "name": "升级回归矩阵", "status": "planned"},
    {"id": "rollback-drill", "name": "回滚演练", "status": "planned"},
    {"id": "guardrail-bypass", "name": "护栏绕过用例", "status": "partial"},
    {"id": "compat-matrix", "name": "多发行版实测", "status": "not_run"},
]
