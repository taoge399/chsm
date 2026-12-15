# Capability Map: CHSM

> 历史文档（V1.0 规划）。`slim` 分支内部精简版已移除 `patching`、`delivery`（交付单）、审批相关能力，当前结构见 `docs/07`。

Status: proposed — 待评审（Phase 0 门禁）

模块 id 一旦确定不在本迭代内改名；依赖方向单向、无环；接口契约归被依赖方所有。

| Module id | 职责 | 依赖 |
|---|---|---|
| `product-shell` | 安装向导、授权、自检、备份恢复、诊断包、帮助体系 | — |
| `patching` | 版本对象、补丁契约、升级状态机、兼容契约、升级回归矩阵 | `product-shell` |
| `identity` | 认证、RBAC、SoD、凭据/KMS | `product-shell` |
| `delivery` | 交付单、7 步向导编排、状态机、项目/客户隔离 | `identity`, `patching` |
| `asset` | 资产、分组、云账号同步、连通性体检、Agent 注册 | `delivery` |
| `policy` | 蓝图库、规则库、环境策略、审批、维护窗口 | `identity`, `delivery`, `patching` |
| `execution` | 幂等、执行信封、快照/回滚、SSH/Agent 通道、任务日志 | `asset`, `policy` |
| `baseline` | 基线检查/修复/验证 | `execution` |
| `reporting` | 交付报告、审计追踪、待办工作台、通知 | 全部 |
| `cloud-sg` | 天翼云适配器、安全组检查/计划/变更 | `policy`（V1.1） |
| `vuln` | 扫描器集成、漏洞生命周期、修复计划 | `policy`（V1.1） |

**构建顺序**：`product-shell → patching → identity → delivery → asset → policy → execution → baseline → reporting → cloud-sg/vuln`

**为什么 `patching` 排第二**：升级/补丁需要"从 tag 派生版本、备份点、状态机、兼容契约、自定义内容保护"这些地基。若先写资产与执行代码再补升级体系，migration、规则库多版本共存、配置兼容策略会迫使其返工。这与把 `delivery`（向导/状态机）和 `policy`（审批/护栏）前置是同一个道理：**横切基础设施先于业务模块**。

**接口归属**（经对抗复核修正）：契约一律由**被依赖方**定义。`patching` 向 `delivery`/`policy` 提供：版本派生与 tag 命名空间、升级状态机与 `applied_patches`、检查器注册表（`checker_id` + `checker_version` + 期望值 schema）、`deny_paths`/`merge_paths`/`require_manual_paths` 受保护路径契约、`locked_versions`/`media_ref` 组合清单格式。`policy` 只消费该契约，在自身 spec 中声明自定义内容清单的**模式**，不反向定义接口；`identity` 的授权有效性通过注册为 `precheck` 检查器的方式提供，`patching` 不直接依赖 `identity` 实现。

**Phase 0 最小桩契约**（解决 "patching 前置却依赖后续 Phase" 的循环）：T1~T4 只依赖五个稳定标识——检查器注册表接口、受保护路径清单格式、`approved_plan_id` 引用格式、`request_id` 传播格式、组合清单格式。授权/规则库/维护窗口在 Phase 0 以"未注册"桩存在，`precheck` 遇未注册检查器 **fail-closed**；Phase 1/2 用真实实现替换桩，接口不变。依赖方向保持单向无环。

**状态**：本地图与 `docs/adr/0001` 的"版本对象分离"决策均为 proposed。`tasks/plan.md` 按该设计编排任务，但评审若调整决策，计划随之更新。

**新增模块 vs 上一版地图**：新增 `product-shell`、`delivery`（上一版已在 PRD V1.1 提出）与 `patching`（本轮"能升级、打补丁"要求）。
