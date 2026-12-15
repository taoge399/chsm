# 自我批判记录 — 对抗式复核与修正

> **历史文档（V1.0 正式版阶段）**。其中关于审批/补丁/审计链的复核结论适用于 `main`，`slim` 分支已移除这些能力。

Date: 2026-12-14 | Method: `doubt-driven-development`（独立上下文对抗式复核）

## Step 1: CLAIM（被检验的主张）

> "以 `docs/03-versioning-and-patching.md` V0.1 为核心的版本/补丁体系，配合 git 规范、章程、能力地图与实施计划，已经构成一套成熟、可交付给开发团队、且满足'能升级、打补丁'与商用小白化目标的规划。"

WHY THIS MATTERS：升级/补丁体系是横切地基；若这里有漏洞，后面所有业务模块的 migration、规则库共存、回滚与发版都会被推翻，且商用现场直接出现"升级把客户环境弄坏且回不去"。

## Step 2: EXTRACT

交给评审者的只有 ARTIFACT（六类版本对象、四类通道、补丁 manifest 契约、升级状态机、备份与回滚边界、兼容契约、CI 门禁、git/发版规范、章程底座、能力地图、任务计划的浓缩）与 CONTRACT（用户本轮要求 + PRD V1.1 底座 R-01~R-14 + SemVer/trunk-based/DoD/不承诺全部自动回滚/不杜撰事实等约束）。**未传 CLAIM，未传我的结论或辩护**。

## Step 3: DOUBT — 发现（20 条，按严重度）

| # | WHERE | WHY（摘要） |
|---|---|---|
| 1 | 仓库本身 / 03 §2 / 04 §3 | 仓库零提交零 tag，`git describe --tags` 直接失败，"版本从签名 tag 派生""用 git 做版本管理"尚未成立 |
| 2 | 03 §2 / 04 §3 | 六对象各有 tag 时 `git describe --tags` 会取到 rules-pack tag；非 tag 提交带 `-N-g<sha>` 不匹配精确 `from_versions[]`；lightweight tag 无签名；tag 可 `-f` 重写 |
| 3 | 03 §5 / §6 | `verify_failed → auto_rollback` 在 contract 阶段（PONR 之后、`rollback=none`）不可能执行，违背"不承诺全部自动回滚" |
| 4 | 03 §5 / §6 / §9 | 备份含 DB 与 `applied_patches`，auto 回滚恢复快照会抹掉升级期审计哈希链与该表，且与"审计/报告不随代码回滚""凭据轮换后可解密性"冲突 |
| 5 | 03 §5 vs 章程 §2 | 升级本身是写操作，却无 `approved_plan_id` 入口、审批/SoD、急停、维护窗口强制点、并发上限、`request_id`、幂等键；违反"底座适用于所有变更操作" |
| 6 | 03 §4 / §8 | CI"payload 不触碰受保护路径"与 `three_way_merge`/`require_manual`/`replace_strategy=merge`/冲突一页纸直接互斥：合法补丁被拒或字段形同虚设 |
| 7 | 03 §7 | 交付单冻结三类版本，但只保证 `rules-pack` 多版本共存；内容包"版本回指"可移离冻结版本，blueprint 快照与 compat-matrix 无保留/重放规则 |
| 8 | 03 §2 / §4 | 声称各对象独立发布/回滚，但 patch manifest 无其余五对象锁定字段与组合校验，现场可拼出未验证组合；独立回滚后组合真相如何更新未定 |
| 9 | 03 §4 / §5 / §8 | `requires/conflicts` 无 AND/OR、传递闭包、顺序、已回滚冲突语义；`patch_id` 不可复用 + 重放返回既有结果 ⇒ 失败/回滚的紧急 hotfix 永远无法重试；跳升逐级规则缺失 |
| 10 | 03 §3 / §8 | `release` 与 `content` 都声称可改兼容矩阵（双通道归属），content 回归不足以支撑"发行版实测结论"，违反"未核实事实不得写成结论" |
| 11 | 03 §5 / 能力地图 / plan | `patching` 前置但 precheck 依赖后续 Phase 的授权/规则库/维护窗口/检查器注册；且"policy 向 patching 声明受保护路径"与依赖方向相反 |
| 12 | 03 §4 / §7 / §8 | 检查器标识无版本与语义冻结；PATCH 改检查器实现会让旧补丁期望值语义漂移，标识未纳入"禁改配置键" |
| 13 | 03 §4 / §5 | `payload_files` 无路径规范化（`..`/绝对路径/symlink）、mode/owner、`delete` 策略与逐文件原子提交点，与"断电续跑、不允许半应用"冲突 |
| 14 | 03 §4 / §11 / 04 §6 / T18 | 私钥托管与离线公钥分发"待确认"却卡住签名 tag、验签、发布与演练；无负责人/截止/判定门禁、无密钥轮换吊销后的离线更新规则 |
| 15 | `.gitignore` | `*.sha256`/`*.tar`/`*.pem` 忽略掉补丁包必含的 `checksums.sha256`、signature 与介质清单；`!deployment/patches/manifest.json` 是无匹配模式的无效例外 |
| 16 | README / CHANGELOG / 03 / ADR / 章程 | 索引与 CHANGELOG 声称"自我批判记录"已 Added 但文件不存在；03 仍"待复核"、ADR 分离决策 proposed 却被当既定架构；门禁状态口径不一致 |
| 17 | 04 §2 / §5 | hotfix 从旧 tag 切却要求回合 main/release（main 可能已 2.0）；无 cherry-pick vs merge、多维护线同一 CVE 的 `patch_id`/`from_versions` 派生；tag 可重写破坏 `built_from_tag` |
| 18 | 03 §1 / §3 / 04 §5 | PATCH 兼容性只有否定清单、无正向机器可校验契约基线；"不确定即 breaking"无判定记录；MAJOR 与 MINOR 共用 release 通道，无 `/api/v2`、Agent 协议 major、v1 客户端存活规则 |
| 19 | 03 §5 / §9 | `degraded_readonly` 为终态无恢复出口；`draining` 超时终止在途任务可能腰斩 SSH 变更且未接急停/带外通道；`observing` 时长与完成判定缺失使 `completed` 不可达 |
| 20 | CONSTRAINTS / 03 §8 / 04 §7 | 门禁表 9 行却写 `0/10`；"`from_versions` 与 tag 一致"字面不可执行；RTO/RPO/支持窗口/保留期"待确认"却决定 EOL、precheck 与矩阵规模，违反"有数字必须有判据命令" |

## Step 4: RECONCILE — 分类与处理

分类优先级：Contract misread → Valid + actionable → Valid trade-off → Noise。

| 分类 | 编号 | 处理 |
|---|---|---|
| **Contract misread** | #16 中"Plan/Tasks 已存在违反门禁" | 用户明确要求"做规划"，门禁禁止的是**实现**，Plan/Tasks 文档属规划交付物。已在章程 §6 澄清口径，不改产物 |
| **Valid + actionable** | #1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16（索引/status 部分）,17,18,19,20 | 全部落到 V0.2 修订，见下表 |
| **Valid trade-off** | #14 中"未定即禁止 release" | 接受"密钥托管未定前禁止 release"的保守代价，换取不把未验签介质发到现场；记录为显式门禁而非待办 |
| **Noise** | 无 | — |

### 修正落点（文档级，非实现级）

| 落点 | 吸收的发现 |
|---|---|
| `docs/03` → **V0.2** | #2,3,4,5,6,7,8,9,10,12,13,14,18,19：tag 命名空间与 `--match`、PONR 后前滚修复分支、恢复域隔离、升级自身的审批/急停/request_id、禁写 vs 可合并路径拆分、三类冻结版本保留与重放、`locked_versions` 组合校验、依赖闭包与重试键、compat-matrix 唯一通道与实测评据、检查器契约冻结、payload 路径规范与 delete 策略、密钥生命周期门禁、契约基线与 MAJOR 专属迁移契约、`degraded_readonly` 恢复出口与观察期判据 |
| `docs/04` → **V0.2** | #1,2,17,18：首个提交与 tag 前置、annotated+signed tag 与 `--match v*`、tag 不可变、hotfix cherry-pick 回合与多维护线派生、MAJOR 版本位判定 ADR |
| `.gitignore` | #15：精确例外（介质不入库，清单/校验和/签名/样例入库），删除无效例外行 |
| `CONSTRAINTS.md` | #20：`0/9`、门禁行补可运行判据或标 aspiration、`from_versions` 枚举来源、补丁契约判据改写为可执行 |
| `spec/capability-map.md` | #11：接口归属方向纠正，检查器注册表归 `patching`，给 Phase 0 最小桩契约 |
| `tasks/plan.md` / `todo.md` | #11,14,19：T1~T4 增加最小桩契约与密钥门禁；T18 增加 tag 不可变与多维护线回合用例 |
| `README.md` / `CHANGELOG.md` / `docs/01-charter.md` / `adr/0001` | #16：统一 status 口径、澄清门禁范围、索引与实际文件一致 |
| **仓库本身** | #1：完成首个原子提交序列，并提供"版本已纳管且 = tag"的判据命令（见 `docs/04` §8） |

### 明确仍为规划、未验证的事项

以上修正是**规格文本的修正**，不是运行时验证。升级状态机、manifest 校验器、升级回归矩阵、回滚演练目前都只有规格与任务条目（`CONSTRAINTS.md` 诚实标注为"规划中、0 条已跑通"）。任何"已具备升级能力"的表述都只能指"设计已定义"，不能指"能力已验证"。

## Step 5: STOP

一轮对抗式复核后所有实质性发现均已归类并落到修订，满足"findings 全部 actionable 或已显式记录 trade-off"的停止条件；剩余问题转为 `docs/01-charter.md` 的待确认项（需用户输入），不再自行迭代。

**跨模型第二意见**：单模型对抗复核已完成；已在会话中向用户提供跨模型（Gemini CLI / Codex CLI / 手工外部复核 / 跳过）选项，由用户决定是否追加。
