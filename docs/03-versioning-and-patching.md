# 版本与补丁体系 — CHSM

> **历史文档（V1.0 正式版设计）**。`slim` 分支已整体移除补丁体系：`services/patching.py`、`scripts/build_patch.py`、
> `chsmctl patch *`、`deployment/patches/` 均不存在，本文仅存档。

Status: proposed（**V0.2**，经一轮对抗式复核修订；复核记录见 `docs/05-adversarial-review.md`）
适用：平台自身作为商用产品的升级/打补丁能力，以及本仓库的版本与发版纪律。

## 1. 设计原则

1. **版本号是承诺**：PATCH 必须向后兼容；不确定是否破坏兼容就视为破坏（Hyrum's Law），且判定须留痕（§12）。
2. **版本对象分离**：改一条基线规则不要求发布一版平台；升级平台也不覆盖客户自定义蓝图。
3. **补丁是一等公民**：机器可读、可校验、可审计、可重放，不是"手动替换几个文件"。
4. **升级是变更操作**：与主机变更同规格——检查优先、备份、计划、审批、验证、回退、审计，由 `patching` 承载，且**适用章程底座 R-01~R-14 全部条款**。
5. **不承诺全部自动回滚**：明确 `point_of_no_return`，可回滚/人工恢复/只能前滚分别标注。
6. **正向契约基线**：PATCH 兼容性不只有否定清单，还必须有机器可 diff 的契约基线产物（§7、§8）。

## 2. 六类独立版本对象与 tag 命名空间

| 对象 | 版本形式 | tag 命名空间 | 兼容性契约 |
|---|---|---|---|
| `platform` | SemVer `MAJOR.MINOR.PATCH` | `v1.4.0` | `/api/v1` 语义、DB schema N-1、Agent 协议 |
| `rules-pack` | SemVer + `schema_version` | `rules-pack/1.2.0` | YAML schema、执行器白名单版本 |
| `blueprint` | 版本 + 冻结快照 | `blueprint/1.0.0` | 引用 `rules-pack` 版本范围 |
| `compat-matrix` | 版本 | `compat-matrix/2026.12` | 与 `platform`/`rules-pack` 绑定 |
| `agent` | SemVer | `agent/1.1.0` | `min_platform` / `max_platform` |
| `offline-media` | 组合清单版本 | `media/1.4.0-1` | manifest 锁定上述版本 + 镜像 digest + 校验和 |

**版本派生规则**（修正 #2）：

- 平台版本只用 `git describe --tags --match 'v*' --abbrev=0`，**不会误取**内容包 tag；内容包版本由各自命名空间的 tag 派生。
- 所有发布 tag 必须 **annotated + signed**（`git tag -s`）；构建期验签；lightweight tag 一律拒绝。
- 非 tag 提交（`-N-g<sha>` 形式）**禁止生成发布产物**，dev 构建带明确 dev 标识且不进入 `from_versions[]`。
- **tag 不可变**：`git tag -f` 重写受分支保护同等约束；`built_from_tag` 与签名绑定，重写视为发布事故。
- 浅克隆需先 `git fetch --tags --force` 才能派生版本（判据命令见 `docs/04` §8）。
- 版本不在源码多处手写；`offline-media` manifest 是各对象版本的**唯一组合真相**。

规则：各对象独立签名、独立发布、独立灰度、独立回滚。`platform` 的 PATCH 不得改变 `rules-pack` 语义；`rules-pack` 更新走内容包通道，不触发平台代码升级。

**组合真相的维护**（修正 #8）：任一对象独立发布或独立回滚后，必须生成新的 `media/<组合版本>` 清单；现场只允许运行**在 CI 组合兼容门禁中验证过的组合**。补丁 manifest 必须携带 `locked_versions`（六对象版本集）与 `media_ref`，`precheck` 与 CI 均做组合校验；组合缺失或未验证 → fail-closed。

## 3. 四类变更通道

| 通道 | 版本位 | 允许改变 | 禁止 | 回归范围 |
|---|---|---|---|---|
| `release` | MINOR / MAJOR | 功能、API（语义内）、DB migration | 直接修改 compat-matrix 内容 | 全量 + 升级回归矩阵 |
| `patch` | PATCH | 缺陷/安全修复、日志与文案 | 改 API 契约、DB schema、规则语义、蓝图默认行为、配置键、**检查器语义** | 契约测试 + 受影响回归 + 升级回归 |
| `hotfix` | PATCH（紧急） | 同 patch | 同 patch | 安全回归子集 + 回合所有受支持维护线 |
| `content` | 内容包版本 | 规则库、漏洞库、兼容矩阵（**唯一通道**） | 平台代码 | 规则 schema 校验 + 灰度试运行 + 实测评据 |

**判定规则**：任何"需要改 schema / 改 API 语义 / 改默认行为 / 改检查器语义"的修复，即使只有三行代码，也必须升为 MINOR 走 release。需例外时必须在 ADR 中记录理由与审批人，且通道自动降级为 release。

**compat-matrix 归属**（修正 #10）：只能由 `content` 通道发布，且必须附**发行版实测评据**（测试环境、版本、用例、结果、判定命令）；未实测不得发布，也不得把"未核实事实"写成兼容结论。`release` 只能引用新的内容包版本，不直接改矩阵内容。

**MAJOR 专属契约**（修正 #18）：MAJOR 与 MINOR 虽同属 release 通道，但 MAJOR 必须额外提供 `/api/v2` 并存期、Agent 协议 major 迁移路径、v1 客户端存活期、数据迁移说明与专门 ADR；v1 存活期数值待确认，未定前不得发 MAJOR。

## 4. 补丁包契约（machine-readable）

每个补丁是自包含目录：`manifest.json`、`payload/`、`CHANGES.md`、`SBOM`、`signature`、`checksums.sha256`。

| 字段 | 含义 |
|---|---|
| `patch_id` | 全局唯一、不可复用（成功/失败/已回滚结果均占用该 id） |
| `attempt` | 重试序号；同一 `patch_id` 的重试用 `attempt` 区分（见下） |
| `kind`, `target_component`, `version` | 通道、六类对象之一、目标版本（与 tag 派生一致） |
| `from_versions[]` | 可应用版本，**精确列举**，来源为 CI 升级回归矩阵实际通过的版本清单 |
| `locked_versions`, `media_ref` | 六对象版本集与 `offline-media` 组合清单引用 |
| `requires[]`, `conflicts[]` | 依赖/互斥；`requires` 为 AND 且取**传递闭包**，按拓扑序应用；`conflicts` 含已被回滚的补丁（见下） |
| `breaks_contract` | `patch`/`hotfix` 必须为 `false` |
| `payload_files[]` | path、sha256、mode、owner、`replace_strategy`、原子提交点 |
| `db_migrations[]` | `patch`/`hotfix` 必须为空 |
| `pre_checks[]` / `post_checks[]` | `checker_id` + `checker_version` + 期望值 schema（§7），禁止任意 Shell |
| `rollback` | `strategy`(auto/manual/none)、`point_of_no_return`、`restore_ref` |
| `customization_policy` | `deny_paths[]` / `merge_paths[]` / `require_manual_paths[]`（§4.1） |
| `signature` | 签名值 + 公钥指纹（离线验签） |
| `sbom_ref`, `changelog_ref`, `built_from_tag` | 供应链与可追溯 |

### 4.1 受保护路径与三路合并（修正 #6）

将"受保护路径"拆成三类，避免 CI 门禁与合并策略互相否定：

| 类别 | 含义 | 门禁判据 |
|---|---|---|
| `deny_paths[]` | **禁写**：品牌/LOGO、自定义蓝图与规则、审批策略、通知配置、维护窗口、凭据、授权文件、报告与审计数据、已有 `rules-pack` 历史版本 | payload 中出现即拒 |
| `merge_paths[]` | **可合并**：平台自有配置模板；三路合并（base/现场/新版本），冲突进 `conflict_review` 状态并展示"哪些会被改 / 哪些保留"一页纸 | 只允许 `replace_strategy=merge` 且带 base 版本 |
| `require_manual_paths[]` | **需人工**：自定义内容冲突无法自动判定 | 必须给出人工确认记录才继续 |

`conflict_review` 是升级状态机 `precheck` 与 `applying` 之间的显式暂停状态；未解决不得进入 `applying`。

### 4.2 payload 安全与原子性（修正 #13）

- 路径规范化白名单：拒绝 `..`、绝对路径、symlink 目标逃逸；路径必须落在声明的组件根内。
- `replace_strategy` 增加 `delete`（用于移除有漏洞文件），`delete` 必须声明目标 sha256，防止误删现场变更文件。
- mode/owner 显式声明；逐文件写入记入 `payload_apply_log`（path、前后 sha256、结果），以**文件组原子提交点**分批提交；断电续跑依据该日志决定继续或回退该批，不允许"半应用"被当作成功。
- **换行归一化前提**：仓库由 `.gitattributes` 强制 `eol=lf`（含脚本、YAML、JSON、MD）。开发机 `core.autocrlf=true` 时 CRLF 会使 payload sha256 与 manifest 不符；构建端必须以索引内容生成校验和，现场校验前先确认目标文件未发生平台换行转换。该条为补丁契约校验的隐含前置，T4 需加入校验用例。

### 4.3 依赖、冲突与重试（修正 #9）

- `requires` 为 AND、取传递闭包、按拓扑序；循环依赖拒绝。
- `conflicts` 含"已回滚但曾应用过"的补丁，避免回滚后又装回不兼容组合。
- **重试不复用 `patch_id`**：失败/回滚后的热修生成新 `patch_id`，并在 `supersedes` 中指向原 id；仅"成功"结果的重放返回既有结果（幂等）。
- 跨版本跳升：默认逐级应用；若声明支持跳升，必须在升级回归矩阵中为每个跳升路径单列用例并标注 `cumulative_patch`。

### 4.4 签名与密钥生命周期（修正 #14）

补丁由构建端签名、现场用离线公钥验签；镜像以 digest 固定；`SBOM` 与 `checksums.sha256` 逐一校验；失败 fail-closed。补充：

- 密钥有版本、有效期、轮换与吊销清单；现场维护**公钥指纹白名单**；新公钥通过离线介质更新包分发，更新包本身由旧密钥签名（信任链不断裂）。
- 私钥托管方式与离线公钥首次分发流程**待确认**，但设硬门禁：**未确定并登记负责人前，禁止任何 release/patch 发布**（对应 §12）。
- 吊销后的公钥不得再验签历史介质以外的任何新 payload。

## 5. 升级状态机（可重入、幂等、受审批约束）

```
idle → precheck → [conflict_review] → backup → draining → applying → migrating → verifying → observing → completed
  │        │              │              │          │          │           │           │
  │        │              │              │          │          │           │           └─ observe_failed → manual_rollback
  │        │              │              │          │          │           └─ verify_failed → (PONR 前 auto_rollback / PONR 后 forward_fix)
  │        │              │              │          │          └─ apply_failed → auto_rollback
  │        │              │              │          └─ drain_timeout → 安全终止（§5.3）
  │        │              │              └─ backup_failed → abort
  │        │              └─ conflict 未解决 → abort
  │        └─ precheck_failed → abort（不改任何文件）
  └─ (no change)

auto_rollback / manual_rollback 失败 → degraded_readonly（只读开放 + 告警）→ offline_recovery → idle
```

- 每个状态有 entry/exit、超时、**持久化点**；断电/重启从持久化点续跑或回滚。
- `applied_patches` 记录 `patch_id`、`attempt`、前后版本、时间、操作人、**`request_id`**、审批引用、结果、checksum、状态轨迹。
- `request_id` 贯通交付单/计划/审批/任务/升级事件/Worker 日志（底座 R-09）。

### 5.1 升级自身也是受控变更（修正 #5）

进入 `precheck` 前必须存在 `approved_plan_id`（升级计划 + 风险一页纸 + 审批）；SoD（审批人≠发起人）、维护窗口、并发上限（升级期间**互斥**：不允许同时执行主机变更任务）、二次确认、急停均挂接到状态机转移条件。`rollback` 策略与 `point_of_no_return` 在审批一页纸中明示。幂等键 = `patch_id` + `attempt` + 目标环境。

### 5.2 PONR 之后的分支（修正 #3）

`point_of_no_return` 出现在 DB migration 的 contract 阶段（`rollback=none`）。此后：

- `verify_failed` **不得**进入 `auto_rollback`；转入 `forward_fix`（前滚修复补丁）或 `degraded_readonly`（只读开放 + 告警 + 技术支持介入）。
- 进入 PONR 前必须二次确认并在审批记录中留痕；`restore_ref` 在 PONR 后标记为不可用。

### 5.3 draining 安全边界（修正 #19）

`draining` 停止接收新任务，等待在途任务收尾；超时终止时必须调用与主机变更相同的急停/带外通道规则，**不得腰斩 SSH 等高风险变更**（避免"配置改一半、管理通道断开"）。被终止的任务状态写入审计与 `request_id` 链。

### 5.4 观察期与恢复出口（修正 #19）

`observing` 有明确时长（数值待确认，未定前不得发布 release）、期间监控自检/错误率/队列积压/冒烟结果，达标才 `completed`；不达标按 §5.2 处理。
`degraded_readonly` **不是终态**：提供 `offline_recovery` 出口——用离线介质/本地控制台/备份点恢复，独立于被管理主机（呼应章程"平台管理端必须有独立恢复能力"），恢复后回到 `idle` 并写审计。

### 5.5 precheck 检查器注册表归属（修正 #11）

检查器注册表与"受保护路径/最小桩契约"由 **`patching` 模块（被依赖方）** 定义；Phase 0 提供最小桩契约（检查器标识、版本、期望值 schema、注册校验命令），使 `precheck` 不依赖后续 Phase 的 `policy`/`identity` 实现。`policy` 消费该契约并在自身 spec 中声明自定义内容清单模式——依赖方向保持单向无环。

`precheck` 校验：tag 派生版本、`from_versions`、`locked_versions`/组合、requires/conflicts 闭包、磁盘/内存、备份可用、授权有效、维护窗口、`rules-pack` 兼容、自定义内容冲突、`post_checks` 检查器已注册且版本匹配、签名与公钥指纹。

## 6. 备份与回滚边界

**备份范围**：PostgreSQL、平台配置（不含凭据明文）、`rules-pack` 多版本、报告、授权文件、自定义蓝图、备份元数据。备份校验完整性后才允许 `applying`。

### 6.1 恢复域隔离（修正 #4）

备份/回滚按**三个独立恢复域**处理，禁止一次快照整体覆盖：

| 恢复域 | 内容 | 回滚行为 |
|---|---|---|
| `business_db` | 资产、交付单、任务、配置等 | 可随代码 auto 回滚 |
| `evidence_db` | 审计日志（只追加+哈希链）、`applied_patches`、报告、`payload_apply_log` | **不随代码回滚**；回滚事件本身追加为新链节点，哈希链从原链尾续接，不得断链或重写 |
| `key_domain` | 凭据密文、KMS 密钥引用、`key_version`、授权文件 | 不随代码回滚；备份必须保留密钥引用与版本，保证轮换后的密文在恢复点仍可解密（备份前验证可解密性） |

`auto_rollback` 只恢复 `business_db` + 镜像/代码/静态配置；恢复后必须校验 `evidence_db` 哈希链连续、`applied_patches` 完整、`key_domain` 可解密，任一失败 → `degraded_readonly`。

| 变更类型 | 回滚能力 | 说明 |
|---|---|---|
| 镜像/代码/静态配置 | `auto` | 换回上一版本 |
| DB migration 的 expand 阶段 | `auto`（旧代码可跑新 schema） | N-1 兼容窗口 |
| DB migration 的 contract 阶段 | `none`（不可逆） | PONR 二次确认，之后只能前滚 |
| 报告/审计/交付单数据 | 不随代码回滚 | 见恢复域隔离 |
| 内容包 | 版本回指 | 多版本共存，不覆盖历史版本 |

**DB 迁移 expand-contract**：expand → backfill/dual-write → contract，分属不同 release，contract 单独标不可逆点；migration 声明 `reversible` 与 `point_of_no_return`。schema 兼容窗口 N-1：旧版本代码必须能跑在新版本 schema 上。

**RTO/RPO、备份频率**需给出确定数值并演练验证（待确认），不在本稿臆定。

## 7. 兼容性契约

- **契约基线产物**（修正 #18）：每次 release 产出机器可 diff 的契约基线（OpenAPI 快照、错误码表、分页语义、配置键清单、执行器白名单、检查器注册表、DB schema 摘要、Agent 协议版本）。CI 以 `contract-diff` 命令对比基线，按"删除字段/改语义/改错误码/改分页/改配置键/改检查器语义"判为 breaking 并**强制版本位 ≥ MINOR 或 MAJOR**。
- **API**：`/api/v1` 语义版本化；PATCH 不得删字段、改语义、改错误码、改分页。
- **DB**：expand-contract + N-1 窗口。
- **Agent**：协议版本 + `min_platform`/`max_platform`；平台升级后老 Agent 仍能连接，仅在声明 EOL 后拒绝，**不得升级当天切断在线主机**；MAJOR 提供协议迁移路径。
- **规则 YAML**：`schema_version`；未知执行器 fail-closed；执行器白名单版本化。
- **检查器契约冻结**（修正 #12）：`checker_id` + `checker_version` + 期望值 schema 属于契约基线；PATCH 不得改其语义或期望值解释；旧补丁必须能按记录的版本调用对应检查器（注册表保留历史版本实现或明确兼容别名）。
- **配置**：向后兼容；未知键不覆盖用户自定义值；三路合并冲突进 `conflict_review` 并出一页纸。
- **三类冻结版本的保留与重放**（修正 #7）：交付单冻结 `blueprint`/`rules-pack`/`compat-matrix`。三者均须**多版本共存、按需加载、禁止删除或覆盖**；内容包"版本回指"只允许改变**新交付单的默认引用**，不得改变已冻结交付单的引用。保留期 ≥ 报告保留期（数值待确认）。判据命令：`report-replay --order <id>` 重放旧报告，结果须与归档时逐项一致。

## 8. CI 质量门与升级回归矩阵

发版/补丁构建强制通过：

1. 单元/集成/API 契约测试、lint、类型检查；
2. 依赖与镜像漏洞扫描、机密扫描（`--redact`）、离线介质校验和；
3. **补丁契约校验**：`breaks_contract=false`、空 `db_migrations`、payload 仅落在 `merge_paths`/`require_manual_paths` 且不得命中 `deny_paths`、路径规范化、`from_versions` 与 CI 矩阵通过清单一致、tag 已签名且 `built_from_tag` 匹配；
4. **契约基线 diff**：与上一 release 基线对比，判定版本位；不确定即 breaking；判定结果写入发版 ADR；
5. **组合兼容门禁**：`locked_versions` 组合存在对应 `media_ref` 且该组合在矩阵中验证过；
6. **升级回归矩阵**：对 `from_versions` 中每个版本（**枚举来源 = 本矩阵实际通过的版本清单**），从干净环境（含真实历史数据快照）应用 → `post_checks` → 自检 → 冒烟；跳升路径单列；
7. **回滚演练**：一次 `auto_rollback`、一次 `degraded_readonly` 注入，并校验哈希链续接与密钥可解密性；
8. 变更日志策展条目、ADR、实测评据（若含 compat-matrix）齐备。

## 9. 可观测与审计

- `/health/version` 返回六类对象版本、`applied_patches` 摘要、构建 tag、可用 `rules-pack` 版本列表、当前组合 `media_ref`；
- 自检面板：可升级版本、规则库版本、Agent 版本分布、证书/授权/公钥到期、上次升级结果与备份点、`evidence_db` 哈希链状态；
- 升级全过程写入不可篡改审计（操作人、时间、前后版本、checksum、状态轨迹、失败原因），与 `request_id` 贯通；
- 升级失败/`degraded_readonly`/公钥即将到期触发通知（渠道待确认）。

## 10. 商用支持边界

维护线（LTS）与支持窗口、补丁级别（安全/关键/一般）、响应 SLA、离线补丁交付方式、升级失败降级策略与免责条款随版本清单发布；支持窗口、RTO/RPO、审计保留期数值**待确认**。文档明确不承诺"全部操作自动回滚"与"未实测发行版兼容"。

## 11. 待落实落点（规划，尚未实现）

| 落点 | 用途 |
|---|---|
| `deployment/patches/` | 补丁包与 manifest 样例（清单/校验和入库，介质本体不入库） |
| `deployment/releases/` | 离线介质组合清单 |
| `scripts/` | 升级器、manifest 校验器、版本派生、`contract-diff`、`report-replay` |
| `rules/` | 规则库多版本共存目录与 schema 定义 |
| `tests/upgrade/` | 升级回归矩阵、故障注入、回滚演练 |
| `docs/adr/` | 破坏性变更、例外、版本位判定、密钥托管决策记录 |

> 本稿为设计，上述目录目前仅为空骨架占位，无任何可执行实现；`CONSTRAINTS.md` 中门禁状态如实标注为"规划中，0 条已跑通"。

## 12. 版本位判定与发布阻断门禁（修正 #14/#18）

- 每次发版填写版本位判定记录：契约基线 diff 结果、是否 breaking、判定人、ADR 链接；"不确定即 breaking"由此记录落地。
- **阻断门禁**：以下任一未满足，禁止 `release`/`patch`/`hotfix`/`content` 发布——签名私钥托管与离线公钥分发流程未登记（需负责人与截止日期）、tag 未签名或已重写、`locked_versions` 组合未通过矩阵、观察期数值未确认（release）、compat-matrix 无实测评据（content）、MAJOR 缺迁移契约。
- 门禁为"未定即禁止"，不是待办清单；接受由此带来的发布延迟，换取不把未验签/未验证组合发到现场（显式 trade-off，见 `docs/05-adversarial-review.md`）。

## 13. V0.2 修订索引

对应 `docs/05-adversarial-review.md` 的发现 #2,3,4,5,6,7,8,9,10,12,13,14,18,19 分别落在 §2、§5.2、§6.1、§5.1、§4.1、§7、§2/§4/§8、§4.3、§3、§7、§4.2、§4.4/§12、§1/§3/§7/§8、§5.3/§5.4。#1/#15/#16/#17/#20 落在 `docs/04`、`.gitignore`、索引/status、`CONSTRAINTS.md`。
