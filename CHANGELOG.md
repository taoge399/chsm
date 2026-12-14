# Changelog

本文件面向使用者，按影响策展，分组使用 Added / Changed / Fixed / Deprecated / Removed / Security，最新在上。它不是 `git log` 的导出。

版本遵循 SemVer，来源为签名 tag；格式参考 Keep a Changelog。

## [1.0.0] — 2026-12-14

从原型升级为可交付正式版。这一版的核心变化不是"功能变多"，而是**把原型里所有假的地方换成真的**：
内存 JSON → SQLite 事务库；明文口令比对 → PBKDF2 + 会话哈希 + CSRF + 登录锁定；
假检查值 → 规则引擎 + `host_states` 真实状态迁移；写死结论 → 复验重读真实状态。

### Added

- **持久化**：SQLite（WAL + `synchronous=FULL`）单库 24 张表，自研迁移（`schema_migrations` + 迁移列表，3 个版本）。
- **规则引擎**：9 种检查器 + 8 种修复动作白名单，规则内**禁止写 Shell**；规则包整包校验（未知检查器/动作、
  Shell 元字符、编号重复、通道与动作不匹配一律拒绝加载）；蓝图只引用规则编号 + `overrides`，
  消除"蓝图说 644、规则说 600"的自相矛盾。
- **执行器抽象**：`Executor`（probe / read_states / apply / validate / rollback / snapshot）
  + `SimulateExecutor`（写 `host_states`，修复→复验是真实状态迁移）
  + `SSHExecutor`（系统 `ssh`、argv + `shlex.quote`、按资产独立 `known_hosts`、
  `StrictHostKeyChecking=yes`、远端 `/var/backups/chsm` 留底、失败自动回滚）。
- **交付主线落库**：交付单状态机（10 个状态）、体检快照、计划（含 digest 指纹与 `consumed_at`）、
  审批（SoD + 过期 + digest 变化 + 维护窗口校验）、任务（逐机逐步）、复验（区分"执行后仍未达标"与"需人工处理"）。
- **治理能力**：按环境收敛策略（生产默认要审批/要窗口/并发 2/灰度 1 台）、急停、单机失败隔离、
  `Idempotency-Key` 幂等、僵尸任务心跳收敛。
- **审计**：只追加 + SHA-256 哈希链 + SQLite 触发器禁止 `UPDATE`/`DELETE`，提供链校验与导出。
- **签字交付报告**：Markdown + 可打印 HTML，含版本冻结信息、计划指纹、报告 SHA-256、
  遗留风险、仿真边界声明、客户签字栏。
- **现场运维 CLI `scripts/chsmctl.py`**：`version` / `doctor`（10 项自检，每项带处理建议）/
  `backup`（在线一致性快照）/ `restore`（先备份当前再覆盖，跨版本需 `--force`）/
  `patch list|inspect|apply|rollback` / `audit verify` / `diag`（诊断包，不含凭据）。
- **补丁体系（可承诺部分）**：清单契约校验、逐文件 sha256、`from_versions` 精确匹配、
  受保护路径禁写（客户蓝图、运行数据、审计库、`.git`）、依赖与互斥检查、
  openssl 离线验签（未签名默认拒绝）、原子替换 + 失败自动还原、安装记录与审计留痕、一键回滚。
- **部署产物 `deployment/`**：Dockerfile（非 root、只用标准库、healthcheck 走自身只读接口）、
  docker-compose（内网应用 + nginx TLS 终止）、nginx 配置（HSTS、登录限速、转发头）、`.env.example`、
  入口脚本（数据目录可写检查 + 生产三件套护栏 + 启动前自检）。
- **测试**：`tests/test_units.py`（68 项纯函数单测）、`tests/api_flow.py`（60 项 HTTP 端到端回归，
  覆盖认证越权、CSRF、SoD、维护窗口、幂等、故障隔离与回滚、急停、复验、报告、审计链、漂移重现）。
- **文档**：`docs/07`（架构与运行手册）、`docs/08`（部署与升级）、`docs/adr/0003`（SQLite 取舍）、
  `docs/adr/0004`（执行器抽象）、`deployment/patches/README.md`（补丁契约）。

### Changed

- 前端全量重写为正式版界面：侧边栏导航、七步交付向导、审批中心、任务中心（逐步详情抽屉）、
  规则库、审计、系统自检、批量导入；顶部显式标注仿真/演示模式，避免把演示当生产。
- `README.md` 重写：明确 V1.0 的边界表，不再声称"原型"。
- 环境策略未声明环境名时**按生产处理**（fail-closed），未知环境不会降级为免审批。

### Fixed

- `execute` 幂等重放会把已收敛的单据退回"执行中"，导致任务终态被覆盖、单据既不能执行也不能复验。
- `sysctl_set_line` 对 `key = value`（等号带空格）与 `key/value`（斜杠写法）漏删，同一键留两行、后者生效。
- `demo/reset` 只补缺失状态、不还原基线，导致重置后体检结论仍是"无变更"；现支持 `reset_states`。
- 计划执行时按蓝图"猜"规则，改为显式传入规则包版本对应的规则集。
- 僵尸任务收敛改为真实心跳超时比较（此前是占位实现）。

### Security

- 口令 PBKDF2-HMAC-SHA256（210000 轮、16 字节随机盐），过短口令拒绝；
- 会话 token 只存 sha256；CSRF 双提交；登录 5 次失败锁定 15 分钟且失败也审计；
- 安全响应头（CSP、X-Frame-Options、nosniff、Referrer-Policy）与静态目录穿越防护；
- 补丁通道：未签名默认拒绝、受保护路径禁写、符号链接与 `..` 越界拒绝。

### Note

- `SSHExecutor` **未做真机联调**：文本改写与输出解析有单测，但未在麒麟 V10 / openEuler 等发行版实机验证，
  首次进场必须逐条核对 `task_steps`（`docs/08` §4）。
- 容器形态不适用 `chsmctl patch`（`/app` 属镜像内容），容器升级走新镜像（`docs/08` §6）。
- 补丁体系未实现：三路合并、SBOM/组合清单校验、断电续跑分批提交。带相关字段的包会被直接拒绝。

## [0.1.0] — 2026-12-14

原型（7 步交付向导 + 护栏，仿真执行器，数据存 JSON）。逐项边界见 `docs/06-prototype.md`。
结论已被 1.0.0 取代，保留作为演进记录。

## 规划阶段（V0.2 文档）

### Added
- 项目骨架与独立 git 仓库（`main`）。
- 需求基线：商用交付版 PRD V1.1（小白化交付向导、商用性需求、验收判据、版本切分）。
- 版本与补丁体系设计：6 类版本对象、4 类变更通道、补丁 manifest 契约、升级状态机、回滚边界、兼容契约、升级回归矩阵。
- Git 工作流与发版规范、能力地图、实施计划、质量门槛、自我批判记录。

### Changed
- 版本与补丁体系、git 规范经一轮对抗式自我批判修订至 V0.2：tag 命名空间与不可变、PONR 后前滚修复、恢复域隔离、升级自身的审批与急停、禁写/可合并路径拆分、三类冻结版本重放、组合兼容门禁、检查器契约冻结、payload 路径与原子性、密钥生命周期阻断门禁、契约基线与 MAJOR 专属契约、`degraded_readonly` 恢复出口（详见 `docs/05-adversarial-review.md`）。
