# 架构与运行手册 — CHSM（内部精简版）

Status: 与 `slim` 分支代码同步。凡是与实现不符的描述都算缺陷，改代码时同步改本文。
配套：部署见 `docs/08-deploy-and-upgrade.md`。

> 与 V1.0 正式版的差异：内部团队自用，去掉了交付单、审批/职责分离、补丁体系、审计哈希链，
> 交互改为「选主机 → 一键体检 → 一键/逐项修复 → 复验 → 报告」。`docs/01`、`docs/02`、`docs/03`、
> `docs/05` 是 V1.0 阶段的历史文档，其中提到的审批、补丁、审计链均已不在当前代码中。

## 1. 这套系统是什么、不是什么

**是什么**：一台可以装在内网的单机 Web 工具。运维选一台主机，一键体检、一键（或逐项）修复、复验、出报告。
后台每次操作生成一条运行记录（`RUN-*`），保留计划指纹、执行前备份、单机失败自动回滚、复验读数。

**不是什么**（这些边界写在这里，是为了避免把"没做"误当"坏了"）：

| 能力 | 内部精简版状态 |
|---|---|
| 主机安全基线检查与修复 | 真实实现（规则引擎 + 执行器） |
| 主机真实下发 | `CHSM_EXECUTOR=ssh` 时走系统 `ssh`；已做真机联调，见 §7 |
| 交付单 / 审批 / 职责分离 / 维护窗口 | 已移除 |
| 补丁体系 / 规则包签名与灰度切换 | 已移除（规则包改动后重启或 `reload-rules`） |
| 审计哈希链 | 已移除（`audit_logs` 仍只追加 + 触发器禁改删） |
| 自研基线标准 | CHSM-HSB v1.0（L1 基础合规 32 条 / L2 生产加固 70 条），映射等保 2.0 三级、CIS Linux、ISO/IEC 27001:2022 Annex A；规则包 `rp-2026.12.4` |
| 云平台 IAM（AK/SK）自动纳管主机 | 未实现自动纳管；已实现天翼云只读 AK/SK 识别云主机并按 IP 关联主机管理（`assets.cloud_*`），以及 VPC 子网/安全组只读基线检查（CLOUD-001/002）；AK/SK 仅加密保存、仅调用查询类 OpenAPI，不修改云资源 |
| 漏洞扫描（非 Trivy/OpenSCAP，数据外置） | 已实现：`var/vuln/vuln-db.jsonl.gz` 同步库按发行版修复版本比对（8 个发行版约 65 万条）+ 高危监听端口；未同步时回退内置基础规则库（6 条常见组件 CVE 版本区间 + 12 条端口规则）；未收录发行版或 Ubuntu 16.04/18.04（不在已同步 series 白名单）降级为「已同步库未收录，仅检查端口」；CentOS Stream 套用 RHEL 数据存在误报/漏报风险，已在比对基线/命中说明标注 |
| 多租户 / 集群 / 高可用 | 未实现（单机单进程） |
| 数据库 | SQLite 单文件（取舍见 `docs/adr/0003`） |

## 2. 分层与依赖方向

依赖只能向下，不允许反向（`docs/adr/0002`）：

```
            api/routes.py            ← 只做参数解析、权限校验、调 service
                 │
             services/               ← 业务：资产、计划、运行记录、执行、报告、策略、系统
                 │
      ┌──────────┴──────────┐
   rules/engine.py      executors/        ← 两个并列的基础能力层
      │                     │
      └──────────┬──────────┘
              core/            ← config / db / auth / audit / errors / http
```

几处刻意的设计：

- **`core` 不认识业务**。`db.py` 只有 `query/execute/tx/insert/update`，没有 `get_run()`。
- **规则引擎不认识执行器**。它只回答"这条规则当前值是否达标"，怎么读到值是执行器的事。
- **执行器不认识运行记录**。它只接受 `(asset, rule)`，不知道自己在为谁服务——这样才能被单测直接调用。
- **写操作只有一个入口**：`execution.create_task()`。改主机状态必须先有一份未被消费的计划（`plan + digest`），
  约束落在函数第一行，而不是靠前端隐藏按钮。

## 3. 数据模型

14 个迁移版本（`schema_migrations`，当前 schema v14）；覆盖 23 张核心表，另有 `scripts` / `script_runs` / `script_run_hosts` / `vuln_scans` 四张扩展表。按用途分四组：

**身份与会话**
`users`（PBKDF2 口令、角色、锁定计数）、`sessions`（只存 token 的 sha256）、`user_prefs`。

**资产与状态**
`assets`（主机、发行版、环境、`sim_profile`、`privilege`、软删）、`host_states`（**当前配置值**，仿真实体的真实存储）、
`asset_compliance`（最近一次合规率）。

**运行主线**
`orders`（当作"单主机运行记录"复用，id 为 `RUN-*`，状态 `checked/executing/fixed/verified/failed`）→
`order_assets` → `prechecks` / `baseline_results`（体检快照）→ `plans`（含 `digest` 指纹、`consumed_at`）→
`tasks` / `task_hosts` / `task_steps`（逐机逐步）→ `idempotency`（幂等键）。

**规则与治理**
`rule_packs` / `rule_pack_rules`（加载快照 + 校验和）、`audit_logs`（只追加 + 两个阻断触发器）、
`settings` / `counters`。历史迁移里的 `approvals`、`applied_patches` 表及 `orders`/`plans` 的审批列保留不动，当前代码不再读写。

**为什么状态值要落库**：原型把"主机当前值"放在内存里，导致"修复 → 复验"是假的（复验读的还是初始值）。
现在修复动作真的写 `host_states`，复验真的重读，所以"复验通过"才是一条有意义的结论。

`audit_logs` 上有两个 SQLite 触发器，`UPDATE` / `DELETE` 直接报错。日志不可篡改不是靠约定，是靠数据库拒绝执行。

## 4. 一次体检修复的时序

```
体检 POST /assets/{id}/check → 运行记录 checked
   → 修复 POST /assets/{id}/fix（全部或 codes 逐项）→ 执行 executing → fixed/failed
   → 复验 POST /assets/{id}/verify → verified
   → 报告 GET /assets/{id}/report?format=json|md|html
```

快捷入口：`GET /assets/{id}/state` 返回该主机最近一次运行、计划项、任务状态（前端轮询用）。

每一步写什么、留什么证据：

| 步骤 | 写入 | 审计 action |
|---|---|---|
| 体检 | 运行记录、`prechecks`、`baseline_results`、`asset_compliance`、`plans`（含 digest） | `run.checked` |
| 修复（可带 `codes`） | `codes` 外的计划项标 `skipped` 并重算 digest；`tasks`/`task_hosts`/`task_steps`/`host_states`、计划 `consumed_at` | `task.started` / `task.finished` / `task.stopped` |
| 复验 | 重读 `host_states`，区分"执行后仍未达标"与"需人工处理" | `run.verified` |
| 报告 | 生成 JSON / Markdown / HTML，含报告 SHA-256 | `report.generated` |

**计划的指纹（digest）**覆盖主机清单、每条待执行项和规则包版本。计划被修改或消费后不能再次执行，
修复接口支持可选 `run_id` 与 `Idempotency-Key` 头：同一幂等键重放不会重复下发。

## 5. 安全设计

| 面 | 做法 | 为什么这样做 |
|---|---|---|
| 口令 | PBKDF2-HMAC-SHA256，210000 轮，16 字节随机盐 | 标准库内可用的最强选择，无第三方依赖 |
| 会话 | 随机 token，库里只存 `sha256(token)` | 库被读走也无法直接冒用会话 |
| CSRF | 双提交 Cookie + 请求头比对 | 写接口全部 POST，必须带 token |
| 登录 | 5 次失败锁定 15 分钟，失败也留日志 | 爆破要留痕 |
| 权限 | 单管理员（admin，拥有全部功能权限），权限点仍按最小粒度检查 | 单机自用工具，不维护多角色与审批链 |
| 并发/灰度 | 生产并发上限 1、首批灰度 1 台 | 出问题先炸一台，不是全炸 |
| 急停 | 任务级 stop，未下发主机标记 skipped | 现场第一反应必须是"停" |
| 失败隔离 | 单机失败自动回滚该机 | 修复失败不留下半截配置 |
| 操作日志 | 只追加 + 触发器禁改删（不维护哈希链） | 内部追溯够用 |
| 响应头 | CSP、X-Frame-Options、nosniff、Referrer-Policy | 单页应用也要防点击劫持 |

## 6. 运行手册

### 6.1 启动

```bash
python run.py                 # 默认 SSH 真实执行，http://127.0.0.1:8788
python run.py 9000            # 换端口
CHSM_EXECUTOR=simulate python run.py           # 仅演练/回归：仿真通道，不连真实主机
```

启动时自动完成：迁移数据库 → 建管理员账号 → 校验并加载规则包 →（仿真模式）补齐主机状态 → 收敛僵尸任务 → 打印自检摘要。
任何一步失败都会在启动日志里给出可执行的处理建议，不会静默跳过。

### 6.2 账号

- 平台仅保留一个管理员账号 `admin`（拥有全部功能权限），不内置演示账号，不自动写入演示主机。
- 首次启动（`users` 表为空）时创建：默认初始口令为 `Chsm@2026`，可用 `CHSM_ADMIN_PASSWORD`（≥8 位）覆盖；登录后请及时改密。
- 旧版本遗留的演示账号（zhangwei / viewer 等非 admin 账号）在升级迁移 v7 中自动清理。

### 6.3 自检（现场第一入口）

```bash
python scripts/chsmctl.py doctor      # 每项含结论 + 处理建议
```

### 6.4 常见故障处置

| 现象 | 可能原因 | 处理 |
|---|---|---|
| 打开页面空白，控制台 404 | 静态目录缺失或反向代理未转发 `/assets` | 确认 `frontend/` 完整；检查 nginx `location /` |
| 登录成功但立刻掉线 | `CHSM_COOKIE_SECURE=1` 却用 HTTP 访问 | 改走 HTTPS，或验收环境临时设 0 |
| 操作返回 403 | 缺 CSRF token 或该角色无此权限 | 刷新页面重新取 token；核对角色矩阵 |
| 修复报"计划已被消费/已变化" | 同一次运行修过了，或计划项被改过 | 重新体检后再修复 |
| 报告里出现"执行后仍未达标" | 修复动作成功但检查值没变 | 查该主机 `task_steps` 的 apply/validate 输出 |
| 启动报"没有可用的规则包" | 规则包含未注册检查器/动作 | `python backend/app/cli.py rules validate` 看具体哪条 |

## 7. 已知边界（如实声明）

1. **SSH 执行器已做真机联调**（2026-12-14 起，累计 7 台次：Ubuntu 26.04 / 22.04、CentOS 8 / 6.8、
   CTyunOS 4、openEuler 22.03、openSUSE Leap 16.0，详见 `docs/09`），验证通过的是：
   指纹登记 → 只读体检 → 计划 → 真实下发（写 drop-in/主配置 + `sshd -T` 确认生效）→ 复验
   （`still_bad=0`）→ 真实失败与自动回滚。老系统兼容（OpenSSH 5.3 的 `ssh-rsa`、无 systemd 的
   SysV `chkconfig`/`service`）已在 CentOS 6.8 实机验证。
   仍未验证：麒麟 V10 / CentOS 7 实机；`dnf` / `zypper` 装包路径；SELinux 开启场景。这些发行版
   首次进场仍需照 `docs/08` §4 逐项核对 `task_steps`。
2. **仿真与真实的差别**：仿真执行器不连主机，它的"修复"是写 `host_states`。因此仿真环境下的结论
   只能证明流程通、不能证明主机达标——报告里对此有强制声明。
3. **单机 SQLite**：适合单实例部署（并发写入量小）。不做多副本。取舍与迁移路径见 `docs/adr/0003`。
4. **未接云平台 IAM**：主机靠手工录入或 CSV 导入。**漏洞扫描数据外置**：软件本体不含漏洞库，由管理员在
   漏洞页触发同步或运行 `python tools/vuln_sync.py`，从 OSV.dev / Canonical OVAL 下载转换后生成
   `var/vuln/vuln-db.jsonl.gz`（全量约 23.8 MB、652,489 条，覆盖 Debian、Ubuntu、Alpine、Rocky Linux、
   AlmaLinux、Red Hat、openEuler、openSUSE Leap；原始文件转换后即删）。扫描按主机发行版与已装版本做
   「已装 < 官方修复版本」比对（dpkg/rpm/apk 语义），并采集 dpkg 源包名；未收录发行版只做端口检查。
   未覆盖内核 CVE、RHEL EUS 等子通道、Ubuntu ESM；同步前回退内置基础规则库（6 条常见组件 CVE 版本区间 + 12 条端口规则）。**脚本部署不自动回滚**，
   脚本内容与参数由操作人负责。
5. **不再提供**：交付单/审批、补丁体系、规则包签名与灰度切换、审计哈希链、多用户并发护栏。
   需要这些能力的场合请用 `main` 的 V1.0 正式版。
