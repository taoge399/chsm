# ADR 0004：执行器抽象 —— 仿真与 SSH 共用一套接口

- 状态：accepted（V1.0）
- 日期：2026-12-14
- 相关：`docs/07` §2、§7；`backend/app/executors/`

## 背景

平台最危险的部分是"真的去改主机"。同时它最需要被演示、被测试、被验收。
如果只有真实执行器：没有主机就无法演示，无法跑回归，任何改动都要占用真机。
如果只有仿真执行器：交付时无法证明能用。

原型阶段吃过一次亏：仿真把"主机当前值"放在内存里，"修复 → 复验"复验读的还是初始值，
于是"复验通过"是假的——这种假绿灯比没有功能更危险。

## 决策

定义窄接口 `Executor`，仿真与 SSH 两个实现都遵守它：

```python
class Executor:
    name: str
    simulated: bool
    def probe(asset) -> Probe                      # 能不能连上、指纹是什么
    def read_states(asset, rules) -> StateRead     # 读出每条规则对应的当前值
    def snapshot(asset) -> dict                    # 改动前留底
    def apply(asset, rule, current) -> ActionResult
    def validate(asset, rule) -> ActionResult      # 改完再读一遍，以读为准
    def rollback(asset, log) -> ActionResult
```

关键约束：

1. **接口只认 `(asset, rule)`**，不认识订单、审批、计划——执行器不知道也不该知道谁批准了它；
2. **`SimulateExecutor` 把状态写进 `host_states` 表**，不是内存字典。所以"修复→复验"是真实的状态迁移，
   回归测试能真的验证闭环；
3. **`SSHExecutor` 不自己实现协议**，调用系统 `ssh`，argv + `shlex.quote`，`StrictHostKeyChecking=yes`
   且按资产独立 `known_hosts`。加密算法策略、代理跳转继承现网既有配置，不在平台里另造一套；
4. **所有写操作前必须备份**（远端 `/var/backups/chsm/`、本地 `var/backups/`），回滚按备份还原；
5. **改造配置文件是文本级、可审计的**：`sshd_set` 只替换最后一条生效项并注释重复项，保留注释与排版，
   让客户能 review diff；`sysctl_set_line` 先归一再去重（`net.ipv4.x = 1` 与 `net/ipv4/x=1` 都算同一个键）。

## 理由

- 演示、回归、验收、真实下发共用一条代码路径，避免"演示版"和"生产版"分叉；
- 仿真证明了**流程与护栏**，SSH 证明了**文本改写与远端编排**，两者失败模式不同，可以分别定位；
- 接口窄到可以在单测里直接调 `sshd_set("...", "PermitRootLogin", "no")`，不必起服务、不必连主机。

## 后果

正面：

- `tests/api_flow.py` 60 项断言全在仿真执行器上跑，CI 无需任何主机；
- `tests/test_units.py` 直接测 SSH 执行的纯函数（文本改写、输出解析），把最容易改坏现网的部分单独锁住；
- 报告里可以如实写"仿真模式，结论仅证明流程"——因为它确实是同一个接口的不同实现。

负面：

- **SSH 执行器未做真机联调**。文本改写逻辑有单测，但"这些命令在麒麟 V10 / openEuler 24.03 上是否
  都返回可解析的输出"没有实机证据。首次进场必须逐条核对 `task_steps`（`docs/08` §4）；
- 仿真与真实的行为差异（尤其"未知值"的表示）需要持续对齐，否则回归通过不代表真实可用；
- 两套实现意味着修 bug 可能要修两处：接口窄是唯一的缓解手段，保持它窄。

## 明确不做

- 不实现 Agent 模式（`agent/` 目录留空）：V1.0 只做无代理 SSH；Agent 涉及协议、升级、存活，
  是 V1.1 的独立决策，不在这里夹带；
- 不在执行器里做"智能修复"：遇到不认识的状态一律返回失败并说明，不猜。
