# Constraints — 项目质量门槛（内部精简版）

Last reviewed: 2026-12-24（`slim` 分支：去掉补丁体系与审批后同步；定稿回归补齐；漏洞库落地与页面精简；复核修补 NVD 解析 / 增量保留 / 0 命中口径）

> 状态说明（诚实标注）：内部精简版不再有补丁契约门禁。原第 7~9 条（补丁契约 / 升级回归 / 回滚演练）
> 随补丁体系一并移除；第 1~6 条依赖外部工具链（tsc/mypy/ruff/gitleaks/osv-scanner/semgrep），
> 本仓库坚持零第三方依赖，未引入，全部未生效。
>
> 当前真正可复跑的下限是三套回归：`python tests/test_units.py`（449 项纯函数断言）、
> `python tests/api_flow.py`（151 项端到端断言，自起临时服务跑完整主流程）与
> `python tests/regression.py --full`（静态契约/跨文件一致性与文档数字核对，并串跑上面两套），
> 外加 `python scripts/chsmctl.py doctor`（9 项现场自检）。有数字却没有可复跑命令 = 愿望，不是约束。
> 文档里写的断言数由 `tests/regression.py --full` 与实测输出核对，漂移会直接失败。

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
| 可运行断言数 | **600 项**（单测 449 + 端到端 151；静态契约另由 `tests/regression.py` 当场输出） | 必须上升，不得下降 | `python tests/test_units.py`、`python tests/api_flow.py` |
| 静态契约回归 | 63 项（路由/规则包/应用漏洞规则/应用漏洞库映射/蓝图/构建复现/前端/迁移/文档一致性） | 不得下降 | `python tests/regression.py` |
| 现场自检项数 | 9 项 | 不得下降 | `python scripts/chsmctl.py doctor` |
| 已生效外部门禁数 | 0 / 6 | 不承诺 | — |
| 前端导航数 | 5（安全总览 / 主机管理 / 体检与修复 / 安全报告 / 系统设置） | 保持精简 | `frontend/assets/app.js` |

## 已知不满足项（写在这里避免被当成"已完成"）

| 缺口 | 现状 | 影响 |
|---|---|---|
| 静态检查无工具链 | 零第三方依赖策略下未引入 tsc/mypy/ruff/gitleaks/osv-scanner/semgrep | 依赖人工评审；`docs/adr/0002` 记录取舍 |
| SSH 执行器仅在七台次真机上验证过四个系统族 | 已在 Ubuntu 26.04 / 22.04、CentOS Linux 8、CentOS 6.8（OpenSSH 5.3 / SysV / 无 os-release）、CTyunOS 4 25.07、openEuler 22.03、openSUSE Leap 16.0 实机跑通体检→下发→复验→失败回滚；`apt-get` 装包已实测，`dnf` / `zypper` 装包、麒麟 V10 / CentOS 7、SELinux 开启场景未验证 | 这些发行版首次进场仍须逐机核对 `task_steps`（`docs/08` §4） |
| Debian / Ubuntu / SUSE 的 PAM 适配仍待真机验证 | Debian/Ubuntu/SUSE PAM 路径映射与 ACCT-014/015 的 `applies_to` 扩围仍待南昌5节点真机采集验证（规则包 `rp-2026.12.4` 未改，ACCT-014/015 仍只适用于 rhel / openeuler / kylin）。`set_pam_policy` 只完成 RHEL 系 `system-auth` 与存在且适用 sibling `password-auth` 的双文件同步/多文件回滚；直接写回的 PAM 文件可能被托管工具（RHEL 系 `authselect`、Ubuntu `pam-auth-update`、SUSE `pam-config`）覆盖；符号链接 PAM 文件备份已改 `cp -aL`，仅本地逻辑与命令断言、**未真机验证**。三族 L1/L2 准入按 P0-2 白名单：仅 Ubuntu 22.04/26.04、openSUSE Leap 16.0 的 x86_64 为 `verified`，其余 `pending` | 这三族均不执行 ACCT-014/015；`pending` 版本只允许只读体检蓝图（`bp-check-linux`），预检查隔离 |
| openEuler 22.03 白名单按主版本放行过宽 | 真机仅 22.03 LTS-SP3（`docs/09` §9）；SP1/SP2/SP4 的 `VERSION_ID` 同为 22.03 无法区分，均判 `verified` | 这些 SP 版本首次进场须逐机核对 `task_steps` |
| P0-2 存量 `compat='verified'` 由迁移 v14 回填 | 旧 `VERIFIED_FAMILIES` 时代及 v11 迁移（CTyunOS 含 23.01）写入的 verified 资产，不在真机白名单者由迁移 v14 降回 `pending`；只降不升，管理员仍可手工重设（写审计） | 历史已确认的 verified 结论可能被降级，需管理员复核后重设 |
| 审计与任务明细无自动归档 | 表长期增长，保留期未定 | 长期运行需人工归档 |
| `degraded_readonly` 恢复出口未实现 | 仅有备份恢复路径 | 数据库级损坏时只能整体恢复 |
| 历史表残留 | `approvals`、`applied_patches` 表及审批列仍在迁移里，代码不再读写 | 无功能影响，仅为迁移兼容 |

## 例外表

| ID | 规则 | 路径 | 理由 | 负责人 | 到期 |
|---|---|---|---|---|---|
| — | 暂无 | — | — | — | — |

例外必须有负责人和到期日（建议不超过 90 天）。
