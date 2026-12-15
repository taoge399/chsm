"""执行器接口。

平台与"怎么连到主机"解耦：仿真执行器用于演示与回归，SSH 执行器用于真机。
两者共用同一份规则、同一个结果模型，因此"换个执行器"不会改变业务语义。

约定：
- 执行器只接受规则对象，不接受任何来自请求的裸命令；
- 所有远程命令都是 argv 列表，由执行器自行做远端转义，平台层永不拼 Shell 字符串；
- 返回值一律带 ok / detail，失败原因必须是人能看懂的一句话（前端直接展示）。
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Probe:
    reachable: bool
    detail: str = ""
    os_hint: str = ""
    fingerprint: str | None = None
    raw: dict = field(default_factory=dict)


@dataclass
class StateRead:
    values: dict[str, str]
    errors: dict[str, str] = field(default_factory=dict)
    raw: dict = field(default_factory=dict)


@dataclass
class ActionResult:
    ok: bool
    detail: str
    before: str | None = None
    after: str | None = None
    output: str = ""
    rollback_ref: str | None = None
    # changed=False 表示本次操作是"合法无操作"（例如服务本来就不存在、无需停用）：
    # 不算失败，但绝不能记入 applied，否则失败回滚时会去"恢复"一个从未做过的变更。
    changed: bool = True


class Executor:
    name = "base"
    simulated = True

    def probe(self, asset: dict) -> Probe:  # pragma: no cover - 接口定义
        raise NotImplementedError

    def read_states(self, asset: dict, rules: list[dict]) -> StateRead:  # pragma: no cover
        raise NotImplementedError

    def apply(self, asset: dict, rule: dict, current: str) -> ActionResult:  # pragma: no cover
        raise NotImplementedError

    def validate(self, asset: dict, rule: dict) -> ActionResult:  # pragma: no cover
        raise NotImplementedError

    def rollback(self, asset: dict, rule: dict, before: str, ref: str | None) -> ActionResult:  # pragma: no cover
        raise NotImplementedError

    def snapshot(self, asset: dict) -> dict:  # pragma: no cover
        raise NotImplementedError


def get_executor() -> Executor:
    from ..core import config

    if config.EXECUTOR == "ssh":
        from .ssh import SSHExecutor

        return SSHExecutor()
    from .simulate import SimulateExecutor

    return SimulateExecutor()
