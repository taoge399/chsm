# Constraints — 项目质量门槛

Last reviewed: 2026-12-14（原型阶段：存在可运行代码与一条可跑的回归）

> 状态说明（诚实标注）：下表 9 条门禁均为**规划中的门禁**，工具链尚未实现。原型阶段新增了一条**可实际运行**的自检：`python tests/smoke_flow.py`（27 项断言，覆盖无审批执行、自审自批、计划二次消费、幂等、维护窗口、单机失败隔离与回滚、急停、审计链完整性）。它属于下表第 7~9 行的**部分覆盖**，不等于门禁已生效。有数字却没有产生判据的命令 = 愿望（aspiration），不是约束。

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
| 7 | **补丁契约** | `breaks_contract=false`、空 `db_migrations`、payload 不命中 `deny_paths`、`from_versions` ⊆ 矩阵通过清单、`built_from_tag` 已签名验证 | `chsm-patch-validate --manifest <path>` | 补丁构建 + CI | 防止破坏性变更伪装成补丁 |
| 8 | **升级回归** | 每个 `from_version` 干净环境（含历史数据快照）应用补丁并通过 `post_checks`/自检/冒烟 | `chsm-upgrade-matrix --run` | 每次发版 | 商用升级最低保证 |
| 9 | **回滚演练** | 一次 `auto_rollback` + 一次 `degraded_readonly` 注入通过，且哈希链续接、密钥可解密 | `chsm-rollback-drill --run` | 每次发版 | 回滚不能只存在文档里 |

> 第 7~9 行的命令名是**规划中的工具标识**，尚未实现。行 1~6 同理，当前仓库无对应工具链。全部 9 行状态 = 规划中。

## Measured, not yet enforced

| 指标 | 今天 | 方向 | 判据来源 |
|---|---|---|---|
| 业务代码行数 | 约 3800 行（原型，不含蓝图 JSON） | 不用于评价进度 | `git ls-files` 统计 |
| **已生效门禁数** | **0 / 9**（另有 1 条可运行的护栏回归） | 必须上升，不得下降 | `python tests/smoke_flow.py`；当前以本表为准 |
| 发布 tag 数 | 0 | 原型阶段为预期值 | `git tag -l` |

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
