# CHSM — CloudHost Security Manager

天翼云主机初始化与安全管理平台。面向商用交付与一线运维：标准化初始化、最小化安全配置、安全基线、漏洞治理、云上云下统一管理。

**当前阶段：规划（Specify）**。仓库内目前只有骨架、需求基线、工程规范、实施计划与自我批判记录，**没有任何业务实现代码**；`CONSTRAINTS.md` 如实标注门禁 0/9 已生效、`git tag -l` 为空（规划阶段的预期状态）。按门禁，规划经评审通过后才进入实现；门禁禁止的是**实现代码**，`tasks/plan.md`/`todo.md` 属于本轮明确要求的规划交付物。

架构决策（六类版本对象分离、能力地图）当前为 **proposed**，任务计划按该设计编排，评审调整时同步更新。

## 文档索引

| 文档 | 内容 |
|---|---|
| `docs/01-charter.md` | 项目章程：定义、不可协商底座、完成标准、待核实清单 |
| `docs/02-prd-v1.1.md` | 需求基线：商用交付版 PRD V1.1（10 组需求 + 验收判据 + 版本切分） |
| `docs/03-versioning-and-patching.md` | **版本与补丁体系**：版本对象、补丁契约、升级状态机、回滚边界、兼容契约、CI 门禁 |
| `docs/04-git-and-release.md` | Git 工作流、分支/标签/变更日志、发版与维护线 |
| `docs/05-adversarial-review.md` | 自我批判记录：对抗式复核发现与修正对照 |
| `spec/capability-map.md` | 能力地图（Phase 0，模块 id、依赖方向、构建顺序） |
| `tasks/plan.md` / `tasks/todo.md` | 实施计划与任务清单（规划产物，未开始实现） |
| `CONSTRAINTS.md` | 项目质量门槛（含"规划中/已生效"状态标注） |
| `CHANGELOG.md` | 面向使用者的变更日志 |

## 目录骨架

```
backend/      FastAPI 服务（规划中）
frontend/     Vue 3 控制台（规划中）
agent/        主机 Agent（V1.1）
rules/        规则库：baseline / initialization / vulnerability（多版本共存）
deployment/   部署介质、补丁包清单、nginx 配置（规划中）
scripts/      升级器与校验工具（规划中，见 03 文档）
tests/        单元/契约/升级回归/故障注入测试（规划中）
docs/, spec/, tasks/
```

空目录以 `.gitkeep` 占位，便于 git 跟踪结构；不代表已有实现。

## Git 约定（摘要）

- 本仓库是**独立 git 仓库**，分支 `main`。父目录 `D:/learn` 另有仓库，已通过 `D:/learn/.git/info/exclude` 本地排除 `code/chsm/`，互不影响。
- trunk-based：`main` 始终可发布；短生命周期 `feature/*`、`fix/*`；`release/1.x` 维护线；`hotfix/*` 从发布 tag 切出。
- Conventional Commits，原子提交，版本从 tag 派生，不在源码里手写版本号。
- 详见 `docs/04-git-and-release.md`。

## 版本与补丁能力

本项目的产品需求之一是"平台自己能升级、能打补丁"。这不是一个按钮，而是贯穿仓库设计的工程体系：**6 个独立版本对象、4 类变更通道、机器可读补丁契约、可重入升级状态机、明确的回滚边界、升级回归矩阵**。详见 `docs/03-versioning-and-patching.md`。

## 尚未确认

见 `docs/01-charter.md` 的"待核实与待确认"章节：商用形态、支持周期数值、离线验签密钥托管方式、RTO/RPO、等保条款等。凡涉及外部技术事实（天翼云 API 签名、Trivy/OpenSCAP 覆盖边界、麒麟 V10 差异、发行版生命周期）均须按官方文档与实机验证，本仓库不把它们写成结论。
