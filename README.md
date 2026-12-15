# CHSM — CloudHost Security Manager（内部精简版）

主机安全基线体检与修复工具，内部团队自用。一台装在内网的单机 Web 工具：
**选主机 → 一键体检 → 一键/逐项修复 → 复验 → 导出报告**。

> 分支 `slim`。相对 `main` 的 V1.0 正式版，去掉了交付单、审批/职责分离、维护窗口、补丁体系、
> 规则包签名与灰度切换、审计哈希链；角色收敛为管理员 / 操作员 / 只读三种。
> 后台仍保留计划指纹、执行前备份、单机失败自动回滚、幂等键与操作日志。

## 快速开始

```bash
cd chsm
python run.py                     # http://127.0.0.1:8788
```

演示模式（默认）内置 3 个账号，口令统一 `demo1234`（可用 `CHSM_DEMO_PASSWORD` 覆盖），登录页可一键切换：

| 账号 | 角色 | 能做什么 |
|---|---|---|
| `zhangwei` | 操作员 ops | 主机管理、体检、修复、复验、看报告 |
| `admin` | 管理员 admin | 全部 + 用户管理与系统设置 |
| `viewer` | 只读 viewer | 只看主机列表与报告 |

生产部署必须 `CHSM_DEMO=0`：首启生成随机管理员口令到 `var/initial-admin.txt`。

## 界面与主流程

侧边栏 5 项：**安全总览 / 主机管理 / 体检与修复 / 安全报告 / 系统设置**。

1. 安全总览：4 个 KPI + 合规环形图与环境分布 + 风险主机 + 5 步工作流程 + 最近操作时间线。
2. 主机管理：新增、CSV 导入、测试连通、信任主机指纹、删除；可设环境与提权方式（`none`/`sudo`）。
3. 体检与修复：选一台主机与蓝图 → 一键体检 → 看检查项表 → 每项「修复此项」或「一键修复」→ 复验。
   执行中可急停；任一主机修复失败自动回滚。
4. 安全报告：按最近一次运行生成报告，支持 JSON / Markdown / HTML 预览与下载。
5. 设置：改口令、平台信息、规则包重载、自检、用户列表、操作日志。

对应接口：`GET /api/v1/assets/{id}/state`、`POST /api/v1/assets/{id}/check`、
`POST /api/v1/assets/{id}/fix`（可带 `codes` 只修指定项；支持 `run_id` 与 `Idempotency-Key`）、
`POST /api/v1/assets/{id}/verify`、`GET /api/v1/assets/{id}/report?format=json|md|html`。

## 测试与自检

```bash
python tests/test_units.py        # 47 项纯函数单测（规则比较/文本改写/口令/策略/sysctl 回滚）
python tests/api_flow.py          # 35 项 HTTP 端到端回归（自起临时服务，跑完整主流程）
python scripts/chsmctl.py doctor  # 现场自检，每项带处理建议
python scripts/chsmctl.py backup  # 一致性备份包
```

端到端回归覆盖：登录与 401/403/404、体检、单项修复、计划消费后再次修复被拒、复验、
一键修复后 `still_bad==0`、三种格式报告、管理员重载规则与自检、操作日志、旧接口（orders/approvals）返回 404。

## 零第三方依赖

Python 3.11+ 标准库 + 免构建原生 JS。`python run.py` 即可运行，无需 pip / npm。
取舍与迁移路径见 `docs/adr/0002`、`docs/adr/0003`。

## 真实主机下发

默认 `CHSM_EXECUTOR=simulate`（仿真，不连任何主机）。真实下发：

```bash
CHSM_EXECUTOR=ssh CHSM_DEMO=0 python run.py
```

已在一台 Ubuntu 26.04 / OpenSSH 10.2 主机上完成真机联调（全程含失败与回滚，记录见 `docs/09`）。
未验证的发行版、`dnf` 路径、SELinux 场景等边界见 `docs/07` §7。

## 部署

```bash
# 裸机 / 虚拟机
python scripts/chsmctl.py doctor && python run.py

# Docker Compose（含 nginx TLS 终止）
cd deployment && cp .env.example .env && vi .env
docker compose --env-file .env up -d --build
```

完整步骤见 **`docs/08-deploy-and-upgrade.md`**（其中补丁相关章节已不适用于本分支）。

## 文档索引

| 文档 | 内容 |
|---|---|
| **`docs/07-architecture-and-runbook.md`** | **架构、数据模型、体检修复时序、安全设计、故障处置、已知边界** |
| `docs/08-deploy-and-upgrade.md` | 部署、纳管、首次变更、备份恢复（补丁章节已过时） |
| `docs/09-real-machine-validation.md` | 真机联调记录 |
| `docs/01-charter.md` ~ `docs/06-prototype.md` | V1.0 阶段的历史文档（审批/补丁/审计链已移除） |
| `docs/adr/0001~0004` | 决策记录 |
| `CHANGELOG.md` | 变更日志（顶部为 `内部精简版 slim` 段） |

## 目录骨架

```
backend/app/
  core/          config / db（SQLite+迁移）/ auth / audit / errors / http（路由与安全头）
  rules/         规则引擎：检查器与修复动作白名单、规则包校验、比较语义
  executors/     Executor 接口 + SimulateExecutor + SSHExecutor
  services/      assets / blueprints / planner / execution / orders / reports / policy / system
  api/routes.py  全部 REST 路由（只做鉴权与参数校验）
  cli.py         后端运维命令（doctor / rules / user）
frontend/        免构建原生 JS 单页（5 导航：安全总览 / 主机管理 / 体检与修复 / 安全报告 / 系统设置）
rules/           packs/（版本化规则包）+ blueprints/（蓝图，只引用规则编号 + overrides）
deployment/      Dockerfile / docker-compose / nginx
scripts/         chsmctl.py（现场运维 CLI）、seed_demo.py
tests/           test_units.py（纯函数）、api_flow.py（端到端）
agent/           主机 Agent（V1.1，未实现，目录留空）
```

## Git 约定（摘要）

- 独立 git 仓库，trunk-based：`main` 始终可发布；短生命周期 `feature/*`、`fix/*`。
- Conventional Commits，原子提交；详见 `docs/04-git-and-release.md`。
