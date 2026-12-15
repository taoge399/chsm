# Implementation Plan: CHSM V1.0 商用最小闭环

> 历史文档（V1.0 规划）。`slim` 分支已移除交付单/审批/补丁体系，本文仅存档。

Source spec: `docs/02-prd-v1.1.md`、`docs/03-versioning-and-patching.md`、`spec/capability-map.md`
Status: proposed — 规划产物，**未开始实现**

## Overview

按能力地图的构建顺序，先落地横切基础设施（`patching`、`identity`、`delivery`、`policy`），再以垂直切片打通"离线安装 → 交付单 → 接入体检 → 蓝图 → 审批 → 执行 → 复验 → 客户签字报告"这一条商用闭环，最后用护栏绕过、故障注入、兼容矩阵与升级回归矩阵验收。

## Architecture Decisions

- `patching` 排第二：版本派生、备份点、升级状态机、兼容契约、自定义内容保护是地基，后补会推翻资产与执行代码。
- trunk-based + 签名 tag 派生版本；六类版本对象独立发布；`offline-media` manifest 为唯一组合真相。
- 向导/交付单为唯一主线，专家模块退到二级菜单；安全护栏作为底座而非流程中的一步。
- 生产写操作唯一入口为 `approved_plan_id` 驱动的任务；补丁与升级同样按变更操作规格执行（审批、急停、维护窗口、`request_id`、幂等键）。
- 架构决策状态为 proposed；Phase 0 通过"最小桩契约 + 未注册检查器 fail-closed"解除 `patching` 前置对后续 Phase 的循环依赖（详见 `spec/capability-map.md`）。

## Task List

### Phase 0: 地基与契约（高风险前置）
- [ ] T1 版本派生与补丁 manifest schema/校验器规格
- [ ] T2 升级状态机与 `applied_patches` 数据实体
- [ ] T3 备份/回滚边界与 expand-contract migration 规范
- [ ] T4 CI 骨架、补丁契约校验、升级回归矩阵骨架

### Checkpoint A: 地基
- [ ] 版本从 tag 可派生；PATCH 破坏契约被 CI 拒绝；升级状态机非法转移被拒
- [ ] 评审后再进 Phase 1

### Phase 1: 商用壳与身份
- [ ] T5 离线安装向导 + 首次启用强制安全初始化
- [ ] T6 授权/配额 + 多项目数据隔离
- [ ] T7 认证、RBAC、SoD、凭据保险箱
- [ ] T8 健康自检、一键诊断包、备份恢复

### Checkpoint B: 可安装可运维
- [ ] 干净内网环境 ≤60 分钟可用且无机密泄漏；越权跨项目访问被拒

### Phase 2: 交付向导主链（垂直切片）
- [ ] T9 交付单、状态机、7 步向导编排骨架
- [ ] T10 资产接入纵切（导入/云同步/体检/凭据选择）
- [ ] T11 蓝图库、规则库治理、兼容矩阵
- [ ] T12 环境策略守卫、审批、风险一页纸
- [ ] T13 执行引擎纵切（幂等/快照/灰度/急停/日志）
- [ ] T14 基线检查/修复/自动复验
- [ ] T15 交付报告、客户验收单、审计追踪

### Checkpoint C: 业务闭环
- [ ] UAT-01（5 名未受训人员 ≥4 人独立完成任务）通过
- [ ] 护栏绕过全集（UAT-03 部分）通过

### Phase 3: 商用验收
- [ ] T16 护栏绕过全集 + 故障注入 + 回滚演练
- [ ] T17 多发行版兼容矩阵实测 + 压测方案执行
- [ ] T18 升级/补丁回归矩阵实测、发版演练（含 tag 不可变、hotfix 多维护线回合、密钥门禁）、运维手册

### Checkpoint D: 可发布
- [ ] `CONSTRAINTS.md` 已生效门禁全绿；CHANGELOG 策展完成；回滚计划与监控就绪

## V1.1 队列（不在本计划执行范围）
`cloud-sg` 自动变更、`vuln` 扫描修复、`agent` 长期管理、AnyLink VPN、报告品牌定制、平台主备。

## Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| 升级体系后补导致返工 | 高 | `patching` 前置到 Phase 0，横切契约先定 |
| 现场升级覆盖客户自定义内容 | 高 | 受保护路径 + 三路合并 + 冲突一页纸 + 补丁契约校验 |
| DB migration 不可逆造成"无法回滚" | 高 | expand-contract 分版本 + `point_of_no_return` 二次确认 |
| 补丁伪装成破坏性变更 | 高 | CI 强制 `breaks_contract=false`、空 `db_migrations` |
| 小白化削弱审批护栏 | 高 | 章程不可协商底座 + UAT-03 绕过全集 |
| 天翼云 API / 国产 OS 资料不足 | 中 | 独立适配器 + 兼容矩阵实测，不预设兼容 |
| 离线验签密钥托管未定 | 高 | `docs/03` §12 发布阻断门禁：未登记负责人/流程前禁止 release/patch 发布；不进入发版演练 |

## Open Questions

商用形态、支持周期/LTS 数值、RTO/RPO、审计保留期、等保条款、离线验签公钥分发、一线人员能否自定义蓝图、是否对接客户 ITSM/4A/堡垒机、外部技术事实核实（天翼云 API、Trivy/OpenSCAP、麒麟 V10、发行版生命周期）。

## Parallelization

- 可并行：T5/T6/T7（商用壳内独立切片）、T11 与 T10（规则库与资产接入互不依赖）、文档与测试。
- 必须串行：T1→T2→T3→T4（契约链）、DB migration 相关任务、发版流程。
- 需协调：T13 与 T12 共享任务契约，先定契约再并行。
