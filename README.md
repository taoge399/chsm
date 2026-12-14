# CHSM — CloudHost Security Manager

天翼云主机初始化与安全管理平台。面向商用交付与一线运维：标准化初始化、最小化安全配置、安全基线、漏洞治理、云上云下统一管理。

**当前阶段：可运行原型（prototype）**。规划文档已成型，并在其上实现了一个用于评审的原型：一条"选主机 → 体检 → 选蓝图 → 风险确认 → 审批 → 执行 → 复验/报告"的 7 步交付向导，配套权限分离、计划一次性消费、幂等、急停、失败隔离与审计哈希链。

原型**不代表产品完成度**：执行器是仿真的，不连真实主机；未接天翼云 API；无漏洞扫描；数据存 JSON 而非 PostgreSQL。逐项边界见 `docs/06-prototype.md`。`CONSTRAINTS.md` 如实标注门禁 0/9 已生效、`git tag -l` 为空。

## 快速开始

```bash
cd D:/learn/code/chsm
python run.py            # http://127.0.0.1:8788
python tests/smoke_flow.py   # 27 项护栏回归
python scripts/seed_demo.py  # 重置并生成一单完整交付 + 一单待审批
```

零第三方依赖（Python 3.11+ 标准库）。演示账号口令统一 `demo123`：`zhangwei`（一线运维）/ `liyun`（安全审批）/ `admin`（平台管理员）。

## 文档索引

| 文档 | 内容 |
|---|---|
| `docs/01-charter.md` | 项目章程：定义、不可协商底座、完成标准、待核实清单 |
| `docs/02-prd-v1.1.md` | 需求基线：商用交付版 PRD V1.1（10 组需求 + 验收判据 + 版本切分） |
| `docs/03-versioning-and-patching.md` | **版本与补丁体系**：版本对象、补丁契约、升级状态机、回滚边界、兼容契约、CI 门禁 |
| `docs/04-git-and-release.md` | Git 工作流、分支/标签/变更日志、发版与维护线 |
| `docs/05-adversarial-review.md` | 自我批判记录：对抗式复核发现与修正对照 |
| `docs/06-prototype.md` | **原型说明**：怎么跑、覆盖了什么、明确没做什么、已知短板 |
| `docs/adr/0001-*.md` | 决策：独立仓库与六类版本对象 |
| `docs/adr/0002-prototype-tech-form.md` | 决策：原型阶段零依赖形态，与正式选型的替换路径 |
| `spec/capability-map.md` | 能力地图（Phase 0，模块 id、依赖方向、构建顺序） |
| `tasks/plan.md` / `tasks/todo.md` | 实施计划与任务清单 |
| `CONSTRAINTS.md` | 项目质量门槛（含"规划中/已生效"状态标注） |
| `CHANGELOG.md` | 面向使用者的变更日志 |

## 目录骨架

```
backend/app/    原型服务：core（路由/安全/状态）→ services（蓝图/计划/执行/报告）→ api
frontend/       无构建原生 JS 单页（原型）；正式版按 ADR 0002 迁 Vue 3
agent/          主机 Agent（V1.1，未实现）
rules/blueprints/  3 套版本化蓝图；baseline / vulnerability 规则库待补
deployment/     部署介质、补丁包清单、nginx 配置（规划中）
scripts/        演示数据与校验工具
tests/          端到端护栏回归（smoke_flow.py）
run.py          原型启动入口
docs/, spec/, tasks/
```

## Git 约定（摘要）

- 本仓库是**独立 git 仓库**，分支 `main`。父目录 `D:/learn` 另有仓库，已通过 `D:/learn/.git/info/exclude` 本地排除 `code/chsm/`，互不影响。
- trunk-based：`main` 始终可发布；短生命周期 `feature/*`、`fix/*`；`release/1.x` 维护线；`hotfix/*` 从发布 tag 切出。
- Conventional Commits，原子提交，版本从 tag 派生，不在源码里手写版本号。
- 详见 `docs/04-git-and-release.md`。

## 版本与补丁能力

本项目的产品需求之一是"平台自己能升级、能打补丁"。这不是一个按钮，而是贯穿仓库设计的工程体系：**6 个独立版本对象、4 类变更通道、机器可读补丁契约、可重入升级状态机、明确的回滚边界、升级回归矩阵**。详见 `docs/03-versioning-and-patching.md`。

## 尚未确认

见 `docs/01-charter.md` 的"待核实与待确认"章节：商用形态、支持周期数值、离线验签密钥托管方式、RTO/RPO、等保条款等。凡涉及外部技术事实（天翼云 API 签名、Trivy/OpenSCAP 覆盖边界、麒麟 V10 差异、发行版生命周期）均须按官方文档与实机验证，本仓库不把它们写成结论。
