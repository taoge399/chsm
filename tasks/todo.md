# Task List — CHSM V1.0（规划产物，均未开始）

> 历史文档（V1.0 规划）。`slim` 分支已移除交付单/审批/补丁体系，本文仅存档。

约定：任务按依赖顺序排列，垂直切片优先；每个任务 ≤5 文件；验收与验证步骤不可省。Checkpoint 见 `tasks/plan.md`。

## Phase 0: 地基与契约

- [ ] **T1 版本派生与补丁 manifest schema**
  - Acceptance: 版本只从 `v*` annotated+signed tag 派生；`manifest.json` 覆盖 `docs/03` §4 全部字段（含 `locked_versions`/`media_ref`、`attempt`、`checker_version`、`deny_paths`/`merge_paths`）；`patch` 的 `breaks_contract=false` 且 `db_migrations` 为空；同时定义检查器注册表、受保护路径清单、`approved_plan_id`/`request_id`/组合清单五个最小桩契约
  - Verify: schema 单测（合法/非法 manifest 各 ≥5 例）+ 版本派生命令在干净克隆上输出与 tag 一致
  - Dependencies: 无 | Files: `scripts/`, `deployment/patches/`, `tests/upgrade/` | Scope: M

- [ ] **T2 升级状态机与 `applied_patches`**
  - Acceptance: `docs/03` §5 全部状态与失败分支可实现；状态持久化、可重入；同一 `patch_id` 重放返回既有结果
  - Verify: 非法转移注入全被拒；断电续跑用例；幂等重放用例
  - Dependencies: T1 | Files: `backend/`, `scripts/`, `tests/upgrade/` | Scope: M

- [ ] **T3 备份/回滚边界与 expand-contract 规范**
  - Acceptance: 备份范围与校验点齐全；回滚三类能力标注；`point_of_no_return` 显式；schema N-1 兼容窗口有验证用例
  - Verify: backup_failed 不进入 applying；auto_rollback 与 degraded_readonly 演练；旧代码跑新 schema 用例
  - Dependencies: T2 | Files: `backend/`, `scripts/`, `tests/upgrade/` | Scope: M

- [ ] **T4 CI 骨架、补丁契约校验、升级回归矩阵骨架**
  - Acceptance: `CONSTRAINTS.md` 中补丁契约/升级回归/回滚演练三行有可运行命令；`from_versions` 每个版本有干净环境应用用例
  - Verify: 故意构造破坏契约的补丁 → CI 拒绝；干净控制 → 通过；扫描器错误 → 也判失败
  - Dependencies: T1,T2,T3 | Files: `.github/workflows/` 或等效、`scripts/`, `tests/upgrade/` | Scope: M

### Checkpoint A
- [ ] 版本与 tag 一致、状态机非法转移被拒、补丁契约校验生效；评审后进入 Phase 1

## Phase 1: 商用壳与身份

- [ ] **T5 离线安装向导 + 首次启用强制安全初始化**
  - Acceptance: 内网零外网 ≤60 分钟可用；不编辑配置文件；默认口令/HTTPS/管理员/时区/授权/备份策略未完成时拦截进入主界面
  - Verify: UAT-02 安装演练 + 逐项跳过测试
  - Dependencies: T4 | Files: `deployment/`, `scripts/`, `frontend/` | Scope: M

- [ ] **T6 授权/配额 + 多项目数据隔离**
  - Acceptance: 到期只读降级而非停服；资产/交付单/报告/审计按项目过滤
  - Verify: 越权跨项目 API 与界面访问均被拒；授权过期演练数据不丢
  - Dependencies: T5 | Files: `backend/`, `frontend/` | Scope: M

- [ ] **T7 认证、RBAC、SoD、凭据保险箱**
  - Acceptance: 检查/修复权限拆分；审批人≠创建人；凭据只选不填、不可回看明文、可轮换
  - Verify: G 系列越权用例全集；诊断包无明文凭据扫描
  - Dependencies: T6 | Files: `backend/`, `frontend/`, `tests/` | Scope: M

- [ ] **T8 健康自检、诊断包、备份恢复**
  - Acceptance: 组件/版本/证书/磁盘/队列积压可见；诊断包脱敏；恢复后交付单/报告/审计完整
  - Verify: UAT-09 备份恢复演练；诊断包机密扫描
  - Dependencies: T3,T6 | Files: `backend/`, `scripts/`, `frontend/` | Scope: M

### Checkpoint B
- [ ] 干净内网安装通过、无机密泄漏、跨项目越权被拒

## Phase 2: 交付向导主链

- [ ] **T9 交付单、状态机、7 步向导编排骨架**
  - Acceptance: 交付单为唯一入口；状态机覆盖 C-02；草稿/断点续做/回退/沙盒演练可用
  - Verify: W 系列用例；断网重连后上下文不丢
  - Dependencies: T7,T2 | Files: `backend/`, `frontend/` | Scope: M

- [ ] **T10 资产接入纵切**
  - Acceptance: Excel 拖拽+错误行下载、云同步预览差异且永不删云资源、一键体检对症建议、兼容矩阵内置
  - Verify: D 系列用例（含 5 类错误行、10 类故障原因、矩阵外系统只读）
  - Dependencies: T9 | Files: `backend/`, `frontend/`, `rules/` | Scope: M

- [ ] **T11 蓝图库、规则库治理、兼容矩阵**
  - Acceptance: 官方 3 档蓝图按 OS 推荐；规则 YAML schema 校验+签名+版本/灰度；初始化模板与基线规则单一事实来源
  - Verify: 恶意 YAML 加载期被拒；初始化后基线复扫无矛盾结果
  - Dependencies: T9,T1 | Files: `rules/`, `backend/`, `tests/` | Scope: M

- [ ] **T12 环境策略守卫、审批、风险一页纸**
  - Acceptance: 生产默认只读中间件；唯一审批写入口；审批一页纸含前后差异/重启/回滚/业务影响；SoD 与过期审批
  - Verify: UAT-03 绕过全集（直调写 API、自审自批、过期审批、绕过计划）
  - Dependencies: T9,T11,T7 | Files: `backend/`, `frontend/` | Scope: M

- [ ] **T13 执行引擎纵切**
  - Acceptance: 幂等、快照、首批 1 台灰度、并发上限、维护窗口、急停、单机失败隔离、日志双视图
  - Verify: UAT-04 故障注入（kill worker、断网、重复提交、单机失败）
  - Dependencies: T12,T2 | Files: `backend/`, `scripts/`, `frontend/` | Scope: M

- [ ] **T14 基线检查/修复/自动复验**
  - Acceptance: 执行器白名单+参数 schema；规则级修复；成功=复验通过；失败不得标成功
  - Verify: 复验失败注入；回滚分级演练
  - Dependencies: T13,T11 | Files: `backend/`, `rules/`, `tests/` | Scope: M

- [ ] **T15 交付报告、客户验收单、审计追踪**
  - Acceptance: 甲方精简版+技术版；PDF/Excel/Markdown；报告编号/哈希校验；审计故事化时间线与 `request_id` 贯通
  - Verify: UAT-06 报告评审；篡改报告后校验失败
  - Dependencies: T14 | Files: `backend/`, `frontend/`, `tests/` | Scope: M

### Checkpoint C
- [ ] UAT-01 通过（5 人 ≥4 人独立完成，≤30 分钟，0 命令行，0 致命误操作）
- [ ] 主链端到端：安装→交付单→接入→体检→蓝图→审批→执行→复验→报告

## Phase 3: 商用验收

- [ ] **T16 护栏绕过全集 + 故障注入 + 回滚演练**
  - Verify: UAT-03、UAT-04、UAT-05 全绿 | Dependencies: T15 | Scope: M

- [ ] **T17 多发行版兼容矩阵实测 + 压测**
  - Verify: UAT-07/UAT-08；不以"系统能启动"为通过标准 | Dependencies: T14 | Scope: M

- [ ] **T18 升级/补丁回归矩阵实测、发版演练、运维手册**
  - Verify: 每个 `from_version` 干净环境应用补丁成功；签名 tag→介质→现场升级→审计全链路；`git tag -f` 重写被拒；hotfix cherry-pick 回合所有受支持维护线且各有独立 `patch_id`；密钥门禁与离线公钥轮换演练；`report-replay` 重放旧报告一致；回滚计划就绪
  - Dependencies: T4,T15,T16 | Files: `deployment/`, `docs/`, `tests/upgrade/` | Scope: M

### Checkpoint D
- [ ] `CONSTRAINTS.md` 已生效门禁全绿、CHANGELOG 策展、ADR 齐备、监控与回滚计划就绪
