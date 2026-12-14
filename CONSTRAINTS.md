# Constraints — 项目质量门槛

Last reviewed: 2026-12-14（V1.0 正式版：存在可运行系统与两套可跑的回归）

> 状态说明（诚实标注）：9 条门禁中**只有第 7 条真正生效**——`python scripts/chsmctl.py patch inspect <补丁目录>`
> 会实际执行补丁契约校验（`breaks_contract`、空 `db_migrations`、`deny_paths`、`from_versions` 精确匹配、
> 逐文件 sha256、验签），不通过即返回非 0 并拒绝安装。第 8、9 条只有**可手工执行**的演练路径
> （`chsmctl patch apply/rollback`、`chsmctl backup/restore`），没有自动化矩阵，因此仍记为规划中。
> 第 1~6 条依赖外部工具链（tsc/mypy/ruff/gitleaks/osv-scanner/semgrep），本仓库未引入，全部未生效。
>
> 两套可运行的回归不是门禁，是**下限**：`python tests/test_units.py`（68 项纯函数断言）
> 与 `python tests/api_flow.py`（60 项端到端断言）。有数字却没有产生判据的命令 = 愿望（aspiration），
> 不是约束；这里的每个数字都对应可复跑的命令。

## Floor（始终强制，无需额外工具）

- 不新增抑制注释：`@ts-ignore`、`eslint-disable`、`# noqa`、`# type: ignore`，除非在例外表中登记。
- 不留未实现桩：`NotImplementedError`、空 `catch`、`TODO` 占位当作完成。
- 不跳过或删除测试，除非提交信息写明理由。
- 源码与版本库不得出现机密：私钥、AK/SK、口令、`.env`、授权文件。
- 不降低本文件里的门槛来让某次变更通过；门槛变更必须单独提交并在评审中可见。

## 带数字的维度（建议阈值，待评审确认）

| # | 维度 | 规则 | 检查方式（规划） | 运行时机 | 理由 |
|---|---|---|---|---|---|
| 1 | 类型 | 前后端零类型错误 | `tsc --noEmit` / `mypy .` | 每次编辑 | 静态错误最便宜 |
| 2 | Lint | 零错误 | `eslint .` / `ruff check .` | 每次编辑 | 统一风格 |
| 3 | 机密 | 无泄漏 | `gitleaks dir . --redact --no-banner` | 每次编辑 + CI | `--redact` 不可省 |
| 4 | 变更行覆盖率 | ≥ 80% | `pytest --cov` / `vitest run --coverage` + diff 求交 | 任务结束 + CI | 只约束新增代码 |
| 5 | 依赖漏洞 | 无 high 及以上 | `osv-scanner scan source -r .` | CI | 外部数据库，非自证 |
| 6 | 代码安全 | 无 high 及以上 | `semgrep scan --config p/default` | CI | 外部规则，非自证 |
| 7 | **补丁契约** ✅ 已生效 | `breaks_contract=false`、空 `db_migrations`、payload 不命中 `deny_paths`、`from_versions` 精确匹配当前版本、逐文件 sha256、未签名默认拒绝 | `python scripts/chsmctl.py patch inspect <dir>`（已实现，返回非 0 即拒绝安装） | 补丁构建 + 安装前 | 防止破坏性变更伪装成补丁 |
| 8 | **升级回归** ⚠️ 仅手工 | 每个 `from_version` 干净环境（含历史数据快照）应用补丁并通过自检/回归 | 手工：`chsmctl patch apply` → `doctor` → `tests/api_flow.py`（矩阵工具未实现） | 每次发版 | 商用升级最低保证 |
| 9 | **回滚演练** ⚠️ 仅手工 | 一次补丁回滚 + 一次备份恢复通过，且审计链续接 | 手工：`chsmctl patch rollback` / `chsmctl restore`（`degraded_readonly` 出口未实现） | 每次发版 | 回滚不能只存在文档里 |

> 行 1~6 的工具本仓库未引入（零第三方依赖的代价，见 `docs/adr/0002`）；行 8~9 缺自动化矩阵与 `degraded_readonly` 出口。
> 当前状态：**1 条生效、2 条仅手工可执行、6 条未生效**。

## Measured, not yet enforced

| 指标 | 今天 | 方向 | 判据来源 |
|---|---|---|---|
| 后端 + 脚本 + 测试代码行数 | 7134 行（不含规则/蓝图 JSON） | 不用于评价进度 | 统计脚本，见 V1.0 提交说明 |
| 前端代码行数 | 1436 行（js/css/html，免构建） | 不用于评价进度 | 同上 |
| **可运行断言数** | **158 项**（单测 98 + 端到端 60） | 必须上升，不得下降 | `python tests/test_units.py`、`python tests/api_flow.py` |
| **已生效门禁数** | **1 / 9**（第 7 条补丁契约） | 必须上升，不得下降 | `python scripts/chsmctl.py patch inspect <dir>` |
| 已装补丁数 | 0（演练记录均已回滚） | 随维护线增长 | `python scripts/chsmctl.py patch list` |
| 发布 tag 数 | 0 | V1.0 正式发布时必须打 annotated tag | `git tag -l` |

## 已知不满足项（不是例外，是缺口，写在这里避免被当成"已完成"）

| 缺口 | 现状 | 影响 |
|---|---|---|
| 第 1~6 条门禁无工具链 | 零第三方依赖策略下未引入 tsc/mypy/ruff/gitleaks/osv-scanner/semgrep | 静态检查与依赖漏洞依赖人工评审；`docs/adr/0002` 记录取舍 |
| SSH 执行器仅验证过一个发行版 | 已在 Ubuntu 26.04 / OpenSSH 10.2 实机跑通体检→下发→复验→失败回滚；麒麟 V10 / openEuler / CentOS 7、`dnf` 装包、SELinux 开启场景未验证 | 这些发行版首次进场仍须逐机核对 `task_steps`（`docs/08` §4） |
| 兼容性结论无证据留痕 | `compat=verified` 只记录结论，不记录验证人/时间/证据 | 审计里有变更记录，但没有验证报告；客户要求时需人工附证 |
| 审计与任务明细无自动归档 | 表长期增长，保留期未定 | 长期运行需人工归档；保留期属 aspiration 项 |
| `degraded_readonly` 恢复出口未实现 | 仅有备份恢复路径 | 数据库级损坏时只能整体恢复，不能降级只读续跑 |

## 明确为 aspiration 的项（未给数值与判据前不得当承诺）

RTO/RPO、备份频率、观察期时长、支持/LTS 窗口、审计与报告保留期、`/api/v2` v1 存活期。这些数值在 `docs/03` §12 被列为**发布阻断门禁**——未确定即禁止相应发布，而不是带病上线。

## 例外表

| ID | 规则 | 路径 | 理由 | 负责人 | 到期 |
|---|---|---|---|---|---|
| — | 暂无 | — | — | — | — |

例外必须有负责人和到期日（建议不超过 90 天）。

## 与其他技能的关系

- `spec-driven-development` 决定"做什么"，`test-driven-development` 证明"能用"，本文件定义"好到可以交付"。
- 至少存在一个**外部**判据（依赖漏洞库、Semgrep 规则、升级回归矩阵），避免全部由本项目自写测试自证。
- 门禁 7~9 需在 `docs/04` §8 的"发布 tag 前置条件"中逐条标为已生效，才允许创建首个签名 tag。
