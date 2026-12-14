"""环境策略：一份表决定"这个环境默认能不能写"。

生产默认只读不是前端开关，而是在这里定义、由规划器和执行器共同强制的规则。
新环境类型的策略必须显式声明，未声明的环境一律按生产处理（fail-safe）。
"""

from __future__ import annotations

ENV_LABEL = {
    "production": "生产环境",
    "staging": "预生产",
    "test": "测试环境",
    "delivery": "初始交付",
}

ENV_ORDER = {"test": 1, "delivery": 2, "staging": 3, "production": 4}

ENV_POLICY: dict[str, dict] = {
    "production": {
        "readonly_default": True,
        "requires_approval": True,
        "requires_window": True,
        "max_concurrency": 2,
        "gray_batch": 1,
        "note": "默认只读：只做采集与检查；任何修复都要计划 + 审批 + 维护窗口。",
    },
    "staging": {
        "readonly_default": False,
        "requires_approval": True,
        "requires_window": False,
        "max_concurrency": 3,
        "gray_batch": 1,
        "note": "预生产可写，但需审批；建议先灰度 1 台。",
    },
    "test": {
        "readonly_default": False,
        "requires_approval": False,
        "requires_window": False,
        "max_concurrency": 5,
        "gray_batch": 5,
        "note": "测试环境免审批，但仍记录审计与快照。",
    },
    "delivery": {
        "readonly_default": False,
        "requires_approval": True,
        "requires_window": False,
        "max_concurrency": 5,
        "gray_batch": 2,
        "note": "初始交付按标准蓝图执行，需交付负责人审批。",
    },
}

PROVIDER_LABEL = {
    "ctyun": "天翼云",
    "idc": "IDC",
    "aliyun": "阿里云",
    "aws": "AWS",
    "vmware": "VMware",
    "kvm": "KVM",
    "other": "其他",
}


def policy_for(environment: str) -> dict:
    base = ENV_POLICY.get(environment) or ENV_POLICY["production"]
    return {**base, "environment": environment, "label": ENV_LABEL.get(environment, environment)}


def rank(environment: str) -> int:
    return ENV_ORDER.get(environment, 9)
