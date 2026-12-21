"""环境策略：每个环境的执行并发与灰度上限。

内部版已去掉审批与维护窗口；生产环境仍保持逐台执行，避免一次改动面过大。
未声明的环境一律按生产处理（fail-safe）。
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
        "max_concurrency": 1,
        "gray_batch": 1,
        "note": "生产环境：逐台执行，单台失败即回滚，不影响其他主机。",
    },
    "staging": {
        "max_concurrency": 3,
        "gray_batch": 1,
        "note": "预生产：逐台灰度执行。",
    },
    "test": {
        "max_concurrency": 5,
        "gray_batch": 5,
        "note": "测试环境：可并发执行。",
    },
    "delivery": {
        "max_concurrency": 5,
        "gray_batch": 2,
        "note": "初始交付：按标准蓝图执行。",
    },
}

# 资产 provider 字段现表示「部署形态」（历史列名保留，避免破坏 API 与已存数据）。
DEPLOY_LABEL = {
    "public_cloud": "公有云",
    "private_cloud": "私有云",
    "idc": "IDC 机房",
    "virtualization": "虚拟化平台",
    "other": "其他",
}

# 旧版取值（云厂商名/虚拟化产品名）在导入或升级时归并为部署形态。
DEPLOY_ALIASES = {
    "aliyun": "public_cloud",
    "huawei": "public_cloud",
    "ctyun": "public_cloud",
    "tencent": "public_cloud",
    "aws": "public_cloud",
    "vmware": "virtualization",
    "kvm": "virtualization",
}


def policy_for(environment: str) -> dict:
    base = ENV_POLICY.get(environment) or ENV_POLICY["production"]
    return {**base, "environment": environment, "label": ENV_LABEL.get(environment, environment)}


def rank(environment: str) -> int:
    return ENV_ORDER.get(environment, 9)
