# CHSM — CloudHost Security Manager

天翼云主机初始化与安全管理平台。面向商用交付与一线运维：标准化初始化、最小化安全配置、安全基线、
云上云下统一管理。

**当前版本：V1.0.0（可交付正式版）**。一条完整的交付主线已经跑通并落库：
`选主机 → 体检 → 选蓝图 → 出计划 → 风险确认 → 审批 → 灰度执行 → 复验 → 签字报告`。
护栏（职责分离、计划指纹与一次性消费、维护窗口、并发上限、急停、单机失败隔离并回滚、审计哈希链）
全部是真实代码路径，不是前端演示。

**V1.0 真实做了什么、没做什么**，以 `docs/07` §1 与 §7 为准，请先看那张表再评估：
真实主机下发走系统 `ssh`，已在一台 Ubuntu 26.04 / OpenSSH 10.2 主机上完成真机联调
（全程含失败与回滚，记录见 `docs/09`，尚未验证的发行版也在那里列明）；未接天翼云 IAM；未接漏洞扫描；单机 SQLite；
容器形态的补丁通道不适用。这些不是"以后再说"，是写进验收清单的边界。

## 快速开始

```bash
cd chsm
python run.py                     # http://127.0.0.1:8788
```

演示模式（默认）内置 5 个账号，口令统一 `demo1234`，登录页可一键切换：

| 账号 | 角色 | 能做什么 |
|---|---|---|
| `zhangwei` | 一线运维 ops | 建单、体检、出计划、执行 |
| `liyun` | 安全审批 approver | 放行/驳回（不能自己执行） |
| `auditor` | 审计 auditor | 只读 + 审计导出 |
| `viewer` | 只读 viewer | 只读 |
| `admin` | 管理员 admin | 全部 + 系统设置 |

生产部署必须 `CHSM_DEMO=0`：首启生成随机管理员口令到 `var/initial-admin.txt`。

## 测试与自检

```bash
python tests/test_units.py        # 68 项纯函数单测（规则比较/文本改写/口令/策略）
python tests/api_flow.py          # 60 项 HTTP 端到端回归（需服务已启动）
python scripts/chsmctl.py doctor  # 10 项现场自检，每项带处理建议
python scripts/chsmctl.py backup  # 一致性备份包
```

回归覆盖的重点不是"接口能返回 200"，而是：无审批不能执行、自审自批被拒、计划只能用一次、
换幂等键不能重复消费、生产不确认维护窗口被拒、注入故障的主机自动回滚且不影响其他主机、
急停后剩余主机不下发、复验读的是真实状态而不是缓存、审计链可校验且数据库禁止改删。

## 零第三方依赖

Python 3.11+ 标准库 + 免构建原生 JS。`python run.py` 即可运行，无需 pip / npm。
取舍与迁移路径见 `docs/adr/0002`、`docs/adr/0003`。

## 部署

```bash
# 裸机 / 虚拟机
python scripts/chsmctl.py doctor && python run.py

# Docker Compose（含 nginx TLS 终止）
cd deployment && cp .env.example .env && vi .env
docker compose --env-file .env up -d --build
```

完整步骤、systemd 单元、验收清单见 **`docs/08-deploy-and-upgrade.md`**。

## 升级与打补丁

平台自身可升级、可打补丁是产品需求之一，V1.0 实现了其中可承诺的部分：

```bash
python scripts/chsmctl.py patch list
python scripts/chsmctl.py patch inspect deployment/patches/P-2026.001
python scripts/chsmctl.py patch apply   deployment/patches/P-2026.001 --yes
python scripts/chsmctl.py patch rollback P-2026.001 --yes
```

已实现：清单契约校验、逐文件 sha256、`from_versions` 精确匹配、受保护路径禁写、依赖/互斥检查、
openssl 离线验签（未签名默认拒绝）、原子替换 + 失败自动还原、安装记录与审计留痕、一键回滚。
未实现（带相关字段的包会被**直接拒绝**，不静默忽略）：三路合并、SBOM/组合清单、分批提交续跑。
详见 `docs/03` 与 `deployment/patches/README.md`。

## 文档索引

| 文档 | 内容 |
|---|---|
| `docs/01-charter.md` | 项目章程：定义、不可协商底座、完成标准、待核实清单 |
| `docs/02-prd-v1.1.md` | 需求基线：商用交付版 PRD V1.1 |
| `docs/03-versioning-and-patching.md` | 版本对象、补丁契约、升级状态机、回滚边界 |
| `docs/04-git-and-release.md` | Git 工作流、分支/标签、发版纪律 |
| `docs/05-adversarial-review.md` | 自我批判记录：对抗式复核发现与修正对照 |
| `docs/06-prototype.md` | 原型阶段说明（历史存档，结论已被 V1.0 取代） |
| **`docs/07-architecture-and-runbook.md`** | **架构、数据模型、交付时序、安全设计、故障处置、已知边界** |
| **`docs/08-deploy-and-upgrade.md`** | **部署、纳管、首次变更、升级补丁、备份恢复、回滚决策树、验收清单** |
| `docs/adr/0001~0004` | 决策记录：独立仓库与版本对象 / 零依赖形态 / SQLite / 执行器抽象 |
| `spec/capability-map.md` | 能力地图（模块 id、依赖方向） |
| `tasks/plan.md`、`tasks/todo.md` | 实施计划与任务清单 |
| `CONSTRAINTS.md` | 质量门槛（含"规划中/已生效"的诚实标注） |
| `CHANGELOG.md` | 面向使用者的变更日志 |

## 目录骨架

```
backend/app/
  core/          config / db（SQLite+迁移）/ auth / audit / errors / http（路由与安全头）
  rules/         规则引擎：检查器与修复动作白名单、规则包校验、比较语义
  executors/     Executor 接口 + SimulateExecutor + SSHExecutor
  services/      assets / blueprints / planner / execution / orders / reports / policy / system / patching
  api/routes.py  全部 REST 路由（只做鉴权与参数校验）
  cli.py         后端运维命令（doctor / rules / user / audit）
frontend/        免构建原生 JS 单页（侧边栏 + 七步向导 + 审批 / 任务 / 规则库 / 审计 / 自检）
rules/           packs/（版本化规则包）+ blueprints/（蓝图，只引用规则编号 + overrides）
deployment/      Dockerfile / docker-compose / nginx / 补丁介质目录 / 验签公钥
scripts/         chsmctl.py（现场运维 CLI）、build_patch.py、seed_demo.py
tests/           test_units.py（纯函数）、api_flow.py（端到端）
agent/           主机 Agent（V1.1，未实现，目录留空）
```

## Git 约定（摘要）

- 独立 git 仓库，trunk-based：`main` 始终可发布；短生命周期 `feature/*`、`fix/*`；`release/1.x` 维护线；
  `hotfix/*` 从发布 tag 切出。
- Conventional Commits，原子提交；版本从签名 tag 派生，不在源码里手写版本号（`VERSION` 与 tag 交叉校验）。
- 详见 `docs/04-git-and-release.md`。

## 尚未确认（不在代码里假装确定）

见 `docs/01-charter.md` 的待核实清单：商用形态、支持周期数值、离线验签密钥托管方式、RTO/RPO、
等保条款，以及天翼云 API 签名、Trivy/OpenSCAP 覆盖边界、麒麟 V10 差异等外部技术事实。
凡未实机/官方文档验证的，一律标注为未核实，不写成结论。
