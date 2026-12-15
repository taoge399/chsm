# Git 工作流与发版规范

> 历史文档（V1.0 正式版）。文中 `deployment/patches/`、补丁契约校验、升级回归矩阵等条目在 `slim` 分支已不适用。

Status: proposed（**V0.2**，经对抗式复核修订）

## 1. 仓库归属决策

`D:/learn` 本身是 git 仓库根（零提交、无 `.gitignore`、含大量学习资料）。CHSM 采用**独立仓库** `D:/learn/code/chsm`，父仓库通过 `D:/learn/.git/info/exclude` 本地排除 `code/chsm/`。

理由：发版、签名 tag、CHANGELOG、升级回归矩阵都要求"仓库 = 一个产品"；复用父仓库会把无关资料混入同一历史，且 tag 无法只针对 CHSM。决策记录见 `docs/adr/0001-repository-and-version-objects.md`。

## 2. 分支模型（trunk-based）

```
main ──●──●──●──●──●──●──●── 始终可发布
        ╲  ╱      ╲ ╱
         ●●        ●●   feature/* / fix/*（短生命周期 1-3 天）
main ────●────────────────── v1.0.0 (annotated + signed tag)
           ╲
            release/1.0 ──●── v1.0.1 (patch)
                 ╲
                  hotfix/cve-xxxx ── v1.0.2 (紧急补丁，cherry-pick 回合)
```

- `main` 始终可发布；`release/<major.minor>` 为维护线，用于稳定已交付版本并承接补丁。
- `feature/*`、`fix/*`、`chore/*`、`refactor/*`、`hotfix/*`；`hotfix/*` 从**发布 tag** 切出。
- 分支短命，合并后删除；禁止对 `main`/`release/*` force push；PR 需 CI 门禁与评审。
- 未完成的横切能力用 feature flag，不用长分支。
- **tag 命名空间与不可变**：`v*`（platform）、`rules-pack/*`、`blueprint/*`、`compat-matrix/*`、`agent/*`、`media/*`；发布 tag 必须 annotated + signed（`git tag -s`），构建期验签，`git tag -f` 重写视为发布事故并触发审计。`built_from_tag` 与签名绑定。

## 3. 提交与变更日志

- Conventional Commits：`<type>: <短描述>` + 说明 **why** 的正文；type 用 `feat/fix/refactor/test/docs/chore`。
- 原子提交：一个提交一件事，目标约 100 行、最多约 300 行；格式化与行为变更分开。
- **版本派生**：平台版本 `git describe --tags --match 'v*' --abbrev=0`；内容包版本按各自命名空间前缀派生。只从签名 tag 取发布版本；非 tag 提交（`-N-g<sha>`）只生成带 dev 标识的构建，禁止进入 `from_versions[]`。不在源码里手写散落的版本号。
- 浅克隆/单分支 CI 需先 `git fetch --tags --force` 才能派生版本。
- `CHANGELOG.md` 面向使用者按 `Added/Changed/Fixed/Deprecated/Removed/Security` 策展，写在**产生变更的那次提交里**，不是发版时从 `git log` 倒推。

## 4. 发版与补丁流程

| 步骤 | 动作 | 门禁 |
|---|---|---|
| 1 | 版本位判定（契约基线 diff；不确定即 breaking） | 判定记录 + ADR |
| 2 | 策展 CHANGELOG、必要时写 ADR | 文档齐备 |
| 3 | 打 annotated + signed tag `vX.Y.Z` | 版本与 tag 一致、tag 验签 |
| 4 | 构建离线介质/补丁 + manifest + `locked_versions` + SBOM + checksums | `docs/03` §4 契约字段齐全 |
| 5 | CI 门禁：测试/契约 diff/lint/类型/依赖与机密扫描/**补丁契约校验**/**组合兼容**/**升级回归矩阵**/**回滚演练** | 全绿 |
| 6 | 签名并发布到 `deployment/releases/`、`deployment/patches/` 清单 | 离线验签通过；§12 阻断门禁全清 |
| 7 | 现场按升级状态机应用（需 `approved_plan_id`） | `post_checks`/自检/冒烟通过 |
| 8 | 观察期后关闭发布；维护线继续承接补丁 | 支持窗口内 |

## 5. 变更类型 → 版本 / 通道 / 分支 对照

| 变更 | 版本位 | 通道 | 分支 | 回归范围 |
|---|---|---|---|---|
| 新功能、兼容 schema 变更 | MINOR | `release` | `feature/*` → `main` | 全量矩阵 |
| 破坏性契约变更 | MAJOR | `release` | `main` + 迁移 ADR | 全量矩阵 + MAJOR 迁移契约 |
| 缺陷/安全修复（契约冻结） | PATCH | `patch` | `release/<line>` | 受影响版本矩阵 |
| 紧急安全修复 | PATCH | `hotfix` | `hotfix/*` from tag，回合 | 最小安全回归子集 |
| 规则/漏洞库/兼容矩阵更新 | 内容包版本 | `content` | 独立内容包目录 | schema 校验 + 灰度 + 实测评据 |

**版本位判定 ADR**：每次发版记录契约基线 diff 结果、是否 breaking、判定人、ADR 链接；MAJOR 额外要求 `/api/v2` 并存期、Agent 协议 major 迁移、v1 客户端存活期与数据迁移说明，未齐不得发 MAJOR。

**hotfix 回合与多维护线派生**（修正 #17）：

- `hotfix/*` 从受影响的**发布 tag** 切出，修复后以 **cherry-pick** 回合 `main` 与**所有受支持的 release 维护线**；不采用 merge，避免把新功能带进维护线。
- 同一 CVE 影响多条维护线时，每条线生成**独立 `patch_id`**（因 `from_versions[]` 与二进制基线不同），共享同一 `cve_ref` 与 `changelog_ref`，在 ADR 中列出全部分支与 tag 映射。
- 回合后逐线跑该线的升级回归子集；漏回合的线不得关闭该 CVE。
- `patch_id` 不可复用；失败/回滚后的修复生成新 id 并 `supersedes` 原 id（`docs/03` §4.3）。

**红线**：把 breaking change 发成 MINOR/PATCH、发布无 tag 或重写 tag 的版本、手写版本号与 tag 不一致、CHANGELOG 直接倒 `git log`、跳过升级回归矩阵发布补丁、tag 轻量化或未签名。

## 6. 维护线与支持周期

`release/1.0` 等维护线只接收 PATCH/hotfix 与内容包；支持窗口、LTS 标识、EOL 日期与 SLA 数值**待确认**后写入版本清单。达到 EOL 的版本不再收补丁，但已交付环境保持只读可用（与授权降级策略一致）。

## 7. 发版前检查清单（对齐 shipping-and-launch）

代码质量 / 安全 / 性能 / 可访问性 / 基础设施 / 文档六类检查全绿；回滚计划已写明触发条件、步骤、DB 边界（含 PONR）与回滚耗时；自检面板与告警就绪；发版后第一小时验证健康检查、错误率、时延、关键流程、日志流与回滚可用性。

## 8. 首个提交与"版本已纳管"判据（修正 #1）

规划阶段的提交序列按原子提交拆分：`chore`（仓库骨架与 `.gitignore`）、`docs`（需求基线/章程/能力地图）、`docs`（版本与补丁体系 + git 规范 + ADR）、`docs`（实施计划 + 质量门槛 + 自我批判记录）。CHANGELOG 条目随产生它的提交写入。

**发布 tag 的前置条件**：仓库存在提交、`CONSTRAINTS.md` 中门禁已生效、签名密钥与离线公钥分发流程已登记、升级回归矩阵与回滚演练通过。

判据命令（当前只能验证"已纳管"，尚不能验证"可发布"）：

```bash
git -C D:/learn/code/chsm log --oneline          # 提交历史存在
git -C D:/learn/code/chsm status --short         # 工作区干净
git -C D:/learn/code/chsm tag -l                 # 规划阶段为空属正常
git -C D:/learn/code/chsm describe --tags --match 'v*' --abbrev=0   # 无 tag 时应失败，说明尚无发布版本
git -C D:/learn status --short --untracked-files=all | grep chsm      # 无输出 = 父仓库排除生效
```

> 诚实标注：本仓库处于规划阶段，**尚无发布 tag**，`describe` 失败是预期状态，不是缺陷；首个发布 tag 在 V1.0 可发布时创建。
