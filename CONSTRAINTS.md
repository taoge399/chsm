# Constraints — 项目质量门槛（内部精简版）

Last reviewed: 2026-12-15（`slim` 分支：去掉补丁体系与审批后同步）

> 状态说明（诚实标注）：内部精简版不再有补丁契约门禁。原第 7~9 条（补丁契约 / 升级回归 / 回滚演练）
> 随补丁体系一并移除；第 1~6 条依赖外部工具链（tsc/mypy/ruff/gitleaks/osv-scanner/semgrep），
> 本仓库坚持零第三方依赖，未引入，全部未生效。
>
> 当前真正可复跑的下限是两套回归：`python tests/test_units.py`（47 项纯函数断言）
> 与 `python tests/api_flow.py`（35 项端到端断言，自起临时服务跑完整主流程），
> 外加 `python scripts/chsmctl.py doctor`（10 项现场自检）。有数字却没有可复跑命令 = 愿望，不是约束。

## Floor（始终强制，无需额外工具）

- 不新增抑制注释：`@ts-ignore`、`eslint-disable`、`# noqa`、`# type: ignore`，除非在例外表中登记。
- 不留未实现桩：`NotImplementedError`、空 `catch`、`TODO` 占位当作完成。
- 不跳过或删除测试，除非提交信息写明理由。
- 源码与版本库不得出现机密：私钥、AK/SK、口令、`.env`、授权文件。
- 不降低本文件里的门槛来让某次变更通过；门槛变更必须单独提交并在评审中可见。

## 带数字的维度（规划中，当前均未生效）

| # | 维度 | 规则 | 检查方式（规划） | 状态 |
|---|---|---|---|---|
| 1 | 类型 | 零类型错误 | `tsc --noEmit` / `mypy .` | 未引入（零依赖） |
| 2 | Lint | 零错误 | `eslint .` / `ruff check .` | 未引入（零依赖） |
| 3 | 机密 | 无泄漏 | `gitleaks dir . --redact --no-banner` | 未引入（人工评审） |
| 4 | 变更行覆盖率 | ≥ 80% | `pytest --cov` + diff 求交 | 未引入 |
| 5 | 依赖漏洞 | 无 high 及以上 | `osv-scanner scan source -r .` | 不适用（无第三方依赖） |
| 6 | 代码安全 | 无 high 及以上 | `semgrep scan --config p/default` | 未引入 |

> 行 1~6 的取舍见 `docs/adr/0002`（零第三方依赖）。内部自用工具，不把未生效的门禁写成已生效。

## Measured, not enforced

| 指标 | 今天 | 方向 | 判据来源 |
|---|---|---|---|
| 可运行断言数 | **82 项**（单测 47 + 端到端 35） | 必须上升，不得下降 | `python tests/test_units.py`、`python tests/api_flow.py` |
| 现场自检项数 | 10 项 | 不得下降 | `python scripts/chsmctl.py doctor` |
| 已生效外部门禁数 | 0 / 6 | 不承诺 | — |
| 前端导航数 | 5（安全总览 / 主机管理 / 体检与修复 / 安全报告 / 系统设置） | 保持精简 | `frontend/assets/app.js` |

## 已知不满足项（写在这里避免被当成"已完成"）

| 缺口 | 现状 | 影响 |
|---|---|---|
| 静态检查无工具链 | 零第三方依赖策略下未引入 tsc/mypy/ruff/gitleaks/osv-scanner/semgrep | 依赖人工评审；`docs/adr/0002` 记录取舍 |
| SSH 执行器仅验证过三个系统族的五台次主机 | 已在 Ubuntu 26.04（OpenSSH 10.2）、Ubuntu 22.04（OpenSSH 8.9）、CentOS Linux 8（OpenSSH 8.0/systemd 239）、CTyunOS 4 25.07、openEuler 22.03 LTS-SP3（OpenSSH 8.8/SELinux Disabled）实机跑通体检→下发→复验→失败回滚；`apt-get` 装包已实测，麒麟 V10 / CentOS 7、`dnf` 装包、SELinux 开启场景未验证 | 这些发行版首次进场仍须逐机核对 `task_steps`（`docs/08` §4） |
| 审计与任务明细无自动归档 | 表长期增长，保留期未定 | 长期运行需人工归档 |
| `degraded_readonly` 恢复出口未实现 | 仅有备份恢复路径 | 数据库级损坏时只能整体恢复 |
| 历史表残留 | `approvals`、`applied_patches` 表及审批列仍在迁移里，代码不再读写 | 无功能影响，仅为迁移兼容 |

## 例外表

| ID | 规则 | 路径 | 理由 | 负责人 | 到期 |
|---|---|---|---|---|---|
| — | 暂无 | — | — | — | — |

例外必须有负责人和到期日（建议不超过 90 天）。
