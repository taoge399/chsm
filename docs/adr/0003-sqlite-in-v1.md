# ADR 0003：V1.0 用 SQLite 单文件，而不是 PostgreSQL

- 状态：accepted（V1.0 正式版；对 V1.1 及以后不构成约束）
- 日期：2026-12-14
- 相关：`docs/adr/0002`（零依赖技术形态）、`docs/07` §3（数据模型）

## 背景

PRD 与章程里写的正式技术栈是 FastAPI + SQLAlchemy + PostgreSQL。V1.0 要在现场真正跑起来，
必须回答一个具体问题：这一版的数据存哪里。

约束（按重要性排序）：

1. **现场可达性**：客户内网常常不能装数据库、不能开服务、DBA 走流程要两周；
2. **单机定位**：一版平台管几十到几百台主机，单实例部署，没有多副本需求；
3. **可交付性**：一线人员要能自己备份、自己恢复、自己把数据拷走给厂商分析；
4. **零第三方依赖**：`docs/adr/0002` 已确认本机 pip 索引不可用，引入 psycopg/SQLAlchemy 无法验证；
5. **审计证据链**：审计表必须物理上不允许改删，否则"哈希链"只是自证。

## 决策

用 **SQLite（WAL + synchronous=FULL）单文件**，全部数据落 `var/chsm.db`：

- 连接与事务集中在 `backend/app/core/db.py`，业务层只调 `query/query_one/execute/insert/update/tx`；
- 迁移自研：`schema_migrations` 表 + 代码里的 `MIGRATIONS` 列表，逐版本顺序执行，不依赖 Alembic；
- 审计表的不可变靠 **SQLite 触发器**（`audit_no_update` / `audit_no_delete`）在数据库层阻断。

## 理由

- **事务够用**：写操作是"低并发、强一致"（一个人点一次变更），WAL 下读不阻塞写，够跑。
- **备份简单到不会做错**：`sqlite3` 的在线 `.backup` API 拿一致性快照，`chsmctl backup` 一个命令，
  不用解释 pg_dump 的版本兼容问题。
- **审计证据可验**：触发器是数据库自己的能力，不依赖应用代码"记得别改"。
- **迁移风险可控**：把访问面收敛到 `core/db.py` 一层，换 PostgreSQL 时只改这一层 + SQL 方言。

## 后果

正面：

- 部署零外部依赖，`python run.py` 就能跑，容器 40 MB 出头；
- 备份 = 一个 tar.gz，恢复 = 覆盖一个文件，现场不需要 DBA；
- 单机故障域清晰：数据在一个文件里，拷走即可离线分析。

负面（必须记住，别假装没有）：

- **写入串行化**：单写者模型，写并发上来（如几十个任务同时写 `task_steps`）会锁等待。
  当前用 `BEGIN IMMEDIATE` + 短事务规避，任务执行是线程池按主机并行、写库集中在步进点，实测够用；
- **没有行级权限/多租户**：`assets` 等表无租户隔离字段，V1.0 单租户；
- **不适合多副本**：网络文件系统上跑 SQLite 会损坏数据，禁止把 `var/` 放在 NFS/SMB 上；
- **大表增长**：`audit_logs`、`task_steps` 长期增长，需按保留期归档（当前未实现自动归档，
  见 `CONSTRAINTS.md` 的 aspiration 项）。

## 换 PostgreSQL 的路径（预留，不承诺时间）

1. `core/db.py` 抽出 `Dialect` 接口：`placeholder()`（`?` vs `%s`）、`now()`、`upsert()`、`increment()`；
2. SQL 里避免 SQLite 专有写法（现在已避免 `INSERT OR REPLACE`，统一用 `ON CONFLICT DO UPDATE`）；
3. 审计触发器改为 PostgreSQL 的 `BEFORE UPDATE/DELETE` 触发器 + `REVOKE`；
4. 迁移脚本从 `MIGRATIONS` 列表生成 Alembic revision（一一对应，不重写历史）；
5. 迁移工具：`chsmctl export/import`（未实现，届时补）。

## 什么情况下必须推翻这个决策

- 需要多实例/高可用（HA、读写分离）；
- 单实例并发写导致可观测的锁等待（`database is locked` 出现在日志里）；
- 需要按租户隔离数据；
- 审计保留期要求超过单文件可维护规模（如 ≥ 5 年、千万行级）且需要在线归档查询。

出现以上任一条，就不是"调优 SQLite"，而是按上面的路径迁移。
