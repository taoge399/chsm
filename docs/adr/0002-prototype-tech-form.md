# ADR 0002：原型阶段采用零依赖技术形态

- 状态：accepted（仅对原型有效，不改变正式选型）
- 日期：2026-12-14

## 背景

`docs/01-charter.md` 与 PRD 已确定正式技术栈为 FastAPI + SQLAlchemy + PostgreSQL + Vue 3。
本次需要尽快交付一个"可以点、可以评"的原型，用于验证交付向导与护栏是否成立。

实际约束：

1. 当前环境的 pip 索引不可用（`ERROR: Could not find a version that satisfies the requirement fastapi`），无法安装任何第三方包；
2. Node 可用但无 npm registry 访问，前端也无法走 Vite 构建；
3. 原型的第一目的是**验证交互与规则，而不是验证技术栈**；
4. 任何需要用户先装环境才能看的"原型"，评审成本过高。

## 决策

原型阶段：

- 后端使用 Python 标准库 `http.server` + 自建极简路由（`backend/app/core/router.py`）；
- 数据用进程内状态 + `var/state.json` 快照（`backend/app/core/state.py`）；
- 前端为无构建的原生 JS 单页（`frontend/`）；
- 执行器为仿真执行器，不对真实主机下发任何命令。

同时**保持**正式设计的三条契约，避免原型变成一次性废物：

| 契约 | 保持方式 |
|---|---|
| 统一响应 `{code, message, data, request_id}` 与分段错误码 | `core/router.py` 的 `ok/fail/ApiError`，错误码与 docs/03 §9 一致 |
| 分层：api → services → core，业务不写在路由里 | `api/routes.py` 只做鉴权、校验、调用 |
| 实体命名与正式库表一致（orders/plans/tasks/approvals/assets） | 状态字典直接用实体名，迁移到 SQLAlchemy 时映射即可 |

## 后果

正面：

- 克隆仓库后 `python run.py` 即可运行，评审零门槛；
- 护栏逻辑（SoD、计划一次性消费、幂等、急停、失败隔离）是真实代码路径，不是前端演示；
- 前端与接口契约已按正式格式写，换后端不改前端。

负面 / 代价：

- 无 ORM、无迁移，数据是 JSON 快照，并发与持久化能力不可用于生产；
- 无 OpenAPI、无自动参数校验，契约测试需自己写（已有 `tests/smoke_flow.py`）；
- 仿真执行器与真实 SSH 行为存在差距，执行器的错误处理路径真实度有限。

## 退出条件

进入 Phase 1 时，本 ADR 失效，按以下顺序替换，且不得同时改动前端契约：

1. `core/state.py` → SQLAlchemy 模型 + Alembic 迁移（表名沿用现有实体名）；
2. `core/router.py` → FastAPI 路由与依赖注入（响应包装保留）；
3. `services/execution.py` → Paramiko / Agent 双通道执行器（任务状态机与结果模型不变）；
4. `frontend/` → Vue 3 + Element Plus（页面与交互沿用原型）。
