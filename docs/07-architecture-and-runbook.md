# 架构与运行手册 — CHSM V1.0

Status: 与代码同步（V1.0.0）。凡是与实现不符的描述都算缺陷，改代码时同步改本文。
配套：部署与升级见 `docs/08-deploy-and-upgrade.md`；版本与补丁契约见 `docs/03`。

## 1. 这套系统是什么、不是什么

**是什么**：一台可以装在内网的单机 Web 平台。一线人员用它把"新开的天翼云主机"从裸机状态推进到
"按基线加固完成、有体检结论、有审批、有复验、有签字报告"的状态。

**不是什么**（这些边界写在这里，是为了避免验收时把"没做"误当"坏了"）：

| 能力 | V1.0 状态 |
|---|---|
| 主机初始化 / 安全基线检查与修复 | 真实实现（规则引擎 + 执行器） |
| 主机真实下发 | `CHSM_EXECUTOR=ssh` 时走系统 `ssh`；**未做真机联调**，见 §7 |
| 天翼云 IAM（AK/SK）自动纳管主机 | 未实现 |
| 漏洞扫描（集成 Trivy/OpenSCAP） | 未实现 |
| 多租户 / 集群 / 高可用 | 未实现（单机单进程） |
| 数据库 | SQLite 单文件（取舍见 `docs/adr/0003`） |

缺口清单与原因集中在 §7，不在别处重复。

## 2. 分层与依赖方向

依赖只能向下，不允许反向（`docs/adr/0002` 定下的分层在正式版保留）：

```
            api/routes.py            ← 只做参数解析、权限校验、调 service
                 │
             services/               ← 业务规则：订单状态机、计划、执行、报告、补丁
                 │
      ┌──────────┴──────────┐
   rules/engine.py      executors/        ← 两个并列的基础能力层
      │                     │
      └──────────┬──────────┘
              core/            ← config / db / auth / audit / errors / http
```

几处刻意的设计：

- **`core` 不认识业务**。`db.py` 只有 `query/execute/tx/insert/update`，没有 `get_order()`。
- **规则引擎不认识执行器**。它只回答"这条规则当前值是否达标"，怎么读到值是执行器的事。
- **执行器不认识订单**。它只接受 `(asset, rule)`，不知道自己在为谁服务——这样才能被单测直接调用。
- **写操作只有一个入口**：`execution.create_task()`。任何想改主机状态的代码，都必须先有一份已审批的计划，
  这个约束落在函数第一行，而不是靠前端隐藏按钮。

## 3. 数据模型

24 张表，3 个迁移版本（`schema_migrations`）。按用途分四组：

**身份与会话**
`users`（PBKDF2 口令、角色、锁定计数）、`sessions`（只存 token 的 sha256）、`user_prefs`。

**资产与状态**
`assets`（主机、发行版、环境、`sim_profile`、软删）、`host_states`（**当前配置值**，仿真实体的真实存储）、
`asset_compliance`（最近一次合规率）。

**交付主线**
`orders`（交付单状态机）→ `order_assets` → `prechecks` / `baseline_results`（体检快照）→
`plans`（含 `digest` 指纹、`consumed_at`）→ `approvals`（SoD、维护窗口）→
`tasks` / `task_hosts` / `task_steps`（逐机逐步）→ `idempotency`（幂等键）。

**规则与治理**
`rule_packs` / `rule_pack_rules`（加载快照 + 校验和）、`audit_logs`（哈希链 + 两个阻断触发器）、
`applied_patches`（补丁安装记录）、`settings` / `counters`。

**为什么状态值要落库**：原型把"主机当前值"放在内存里，导致"修复 → 复验"是假的（复验读的还是初始值）。
现在修复动作真的写 `host_states`，复验真的重读，所以"复验通过"才是一条有意义的结论。

`audit_logs` 上有两个 SQLite 触发器，`UPDATE` / `DELETE` 直接报错。审计的不可篡改不是靠约定，
是靠数据库拒绝执行。

## 4. 一次交付的完整时序

```
建单(draft) → 体检(prechecked) → 出计划(planned) → 提交审批(pending_approval)
   → 审批通过(approved) → 执行(executing → executed/failed) → 复验(verified) → 报告
```

每一步写什么、留什么证据：

| 步骤 | 写入 | 产生的审计 |
|---|---|---|
| 体检 | `prechecks`、`baseline_results`、`asset_compliance` | `order.precheck` |
| 出计划 | `plans`（含 digest、风险等级、并发/灰度、是否需审批） | `order.plan_built` |
| 提交审批 | `approvals` | `order.submitted` |
| 审批 | `approvals.decision`、`orders.approved_by` | `approval.approved` / `rejected` |
| 执行 | `tasks`、`task_hosts`、`task_steps`、`host_states`、计划 `consumed_at` | `task.started` / `task.finished` / `task.stopped` |
| 复验 | 重读 `host_states`，区分"执行后仍未达标"与"需人工处理" | `order.verified` |
| 报告 | 生成 Markdown/HTML，含报告 SHA-256 | `report.generated` |

**计划的指纹（digest）**覆盖主机清单、每条待执行项和规则包版本。审批通过后如果有人改了计划项，
digest 变化，执行会被拒绝并要求重新审批——这是防"批了 A 执行 B"的唯一有效手段。

## 5. 安全设计

| 面 | 做法 | 为什么这样做 |
|---|---|---|
| 口令 | PBKDF2-HMAC-SHA256，210000 轮，16 字节随机盐 | 标准库内可用的最强选择，无第三方依赖 |
| 会话 | 随机 token，库里只存 `sha256(token)` | 库被读走也无法直接冒用会话 |
| CSRF | 双提交 Cookie + 请求头比对 | 写接口全部 POST，必须带 token |
| 登录 | 5 次失败锁定 15 分钟，失败也审计 | 爆破要留痕，不能只在成功时审计 |
| 权限 | 5 角色（viewer/auditor/ops/approver/admin），权限点粒度 | 一线运维与安全审批必须是两个人 |
| SoD | 申请人 ≠ 审批人，代码里校验用户名字 | 制度不能靠"请注意" |
| 维护窗口 | 生产计划必须由审批人勾选"在窗口内执行" | 生产变更不能随手点 |
| 并发/灰度 | 生产并发上限 2、首批灰度 1 台 | 出问题先炸一台，不是全炸 |
| 急停 | 任务级 stop，未下发主机标记 skipped | 现场第一反应必须是"停" |
| 失败隔离 | 单机失败自动回滚该机，其他机继续 | 一台坏不拖垮整批 |
| 审计 | 只追加 + 哈希链 + 触发器禁改删 | 事后追责要能自证没被改过 |
| 响应头 | CSP、X-Frame-Options、nosniff、Referrer-Policy | 单页应用也要防点击劫持 |

## 6. 运行手册

### 6.1 启动

```bash
python run.py                 # 开发/验收，http://127.0.0.1:8788
python run.py 9000            # 换端口
CHSM_EXECUTOR=ssh CHSM_DEMO=0 python run.py    # 真实下发（先看 §7）
```

启动时自动完成：迁移数据库 → 建初始账号 → 校验并加载规则包 → 补齐主机状态 → 收敛僵尸任务 → 打印自检摘要。
任何一步失败都会在启动日志里给出可执行的处理建议，不会静默跳过。

### 6.2 账号

- `CHSM_DEMO=1`：内置 5 个演示账号（口令 `demo1234`），登录页可一键切换。**生产必须 `CHSM_DEMO=0`。**
- `CHSM_DEMO=0`：首启生成随机 admin 口令，写在 `var/initial-admin.txt`，登录后立即改密并删除该文件。

### 6.3 自检（现场第一入口）

```bash
python scripts/chsmctl.py doctor      # 10 项，每项含结论 + 处理建议
```

### 6.4 常见故障处置

| 现象 | 可能原因 | 处理 |
|---|---|---|
| 打开页面空白，控制台 404 | 静态目录缺失或反向代理未转发 `/assets` | 确认 `frontend/` 完整；检查 nginx `location /` |
| 登录成功但立刻掉线 | `CHSM_COOKIE_SECURE=1` 却用 HTTP 访问 | 改走 HTTPS，或验收环境临时设 0 |
| 提交操作返回 403 | 缺 CSRF token 或该角色无此权限 | 刷新页面重新取 token；核对角色矩阵 |
| 执行报"计划尚未审批放行" | 生产计划需要审批人放行 | 走审批中心，注意申请人与审批人不能同一人 |
| 执行报"计划已被修改" | 审批后有人改了计划项 | 重新提交审批 |
| 报告里出现"执行后仍未达标" | 修复动作成功但检查值没变 | 查该主机 `task_steps` 的 apply/validate 输出 |
| 审计链校验失败 | 有人绕过接口改了库 | 立即停服，从备份恢复，按事故流程处理 |
| 启动报"没有可用的规则包" | 规则包含未注册检查器/动作 | `python backend/app/cli.py rules validate` 看具体哪条 |

## 7. 已知边界（V1.0 如实声明）

1. **SSH 执行器已做真机联调（Ubuntu 26.04 / OpenSSH 10.2，2026-12-14）**，验证通过的是：
   指纹登记 → 只读体检（18 条规则全部读到真实值）→ 计划 → 真实下发（写 drop-in + `sshd -T` 确认生效）
   → 复验（`still_bad=0`）→ 真实失败（目标机缺 auditd）→ **自动回滚把配置还原**。
   联调中修掉的实现缺陷见 `CHANGELOG` 的 `fix(executor)` 条目。
   仍未验证：麒麟 V10 / openEuler / CentOS 7 实机；`dnf` 装包路径；SELinux 开启场景；
   非 systemd 的老系统。这些发行版首次进场仍需照 `docs/08` §4 逐项核对 `task_steps`。
2. **仿真与真实的差别**：仿真执行器不连主机，它的"修复"是写 `host_states`。因此仿真环境下的结论
   只能证明流程通、不能证明主机达标——报告里对此有强制声明。
3. **单机 SQLite**：适合单实例部署（并发写入量小）。不做多副本。取舍与迁移路径见 `docs/adr/0003`。
4. **未接天翼云 IAM**、**未接漏洞扫描**：主机靠手工录入或 CSV 导入。
5. **补丁体系只实现了契约校验 + 原子替换 + 回滚**，三路合并/SBOM/组合清单未实现，
   带相关字段的 manifest 会被直接拒绝（见 `deployment/patches/README.md`）。
6. **容器化部署的补丁通道**：容器内 `/app` 属镜像内容，`chsmctl patch` 应作用于裸机/虚拟机部署；
   容器形态的升级走"打新版本镜像"。差异见 `docs/08` §6。
