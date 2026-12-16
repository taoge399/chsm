# 10 · 基线标准与规则映射（rp-2026.12.3）

本文说明 CHSM 当前基线规则包 `rules/packs/rp-2026.12.3/` 的**标准依据、检查域划分、阈值来源
与未覆盖边界**，供等保测评配合、客户答疑与内部评审使用。

## 1. 来源声明（先读这一段）

- 规则包按**公开的云厂商主机安全基线与通用 Linux 基准的"检查域"**抽象重写，覆盖：
  - **阿里云** 云服务器 ECS 安全基线（主机安全基线检查项）
  - **华为云** 主机安全服务 HSS 基线检查规范（Linux）
  - **天翼云** 主机安全基线规范（Linux）
  - **腾讯云** 云服务器 CVM 安全基线（主机加固）
  - **等保 2.0 三级**：《信息安全技术 网络安全等级保护基本要求》GB/T 22239-2019 安全计算环境
  - **CIS Linux Benchmark**（RHEL / Ubuntu 发行版基准）
- 它**不是**任何厂商控制台的逐字复制，也不承诺与厂商评分公式、扣分权重一致。厂商基线会随
  控制台版本调整，本规则包是**某一时点检查域的通用实现**，正式测评时以测评机构与厂商控制台
  当前检查项为准。
- 全部阈值为**通用推荐值**（业内共识的加固默认值），已尽量取在"多数云主机可直接落地"的
  区间；与合同、行业规范冲突时，用蓝图的 `overrides` 或新版本规则包调整（见 §6）。

## 2. 标准目录（规则包 `standards`）

规则条的 `standards` 字段引用 `标准ID` 或 `标准ID#条款`，校验器要求被引用的标准必须在目录中登记。

| 标准 ID | 展示名 | 引用粒度 |
|---|---|---|
| `djbh-2-l3` | 网络安全等级保护基本要求 三级（GB/T 22239-2019）安全计算环境 | 条款级，如 `djbh-2-l3#8.1.4.1` |
| `aliyun-ecs` | 阿里云 云服务器 ECS 安全基线（主机安全基线检查项） | 检查域级（全量引用，不带条款） |
| `huawei-hss` | 华为云 主机安全服务 HSS 基线检查规范（Linux） | 检查域级（全量引用） |
| `ctyun-host` | 天翼云 主机安全基线规范（Linux） | 检查域级（全量引用） |
| `tencent-cvm` | 腾讯云 云服务器 CVM 安全基线（主机加固） | 检查域级（全量引用） |
| `cis-linux` | CIS Linux Benchmark（RHEL / Ubuntu 发行版基准） | **章节级**：`#1` 初始设置、`#2` 服务、`#3` 网络配置、`#4` 日志与审计、`#5` 访问认证与授权 |

等保条款对照（GB/T 22239-2019 §8.1.4 安全计算环境）：

| 条款 | 控制点 | 本规则包对应域 |
|---|---|---|
| 8.1.4.1 | 身份鉴别 | 账户唯一性、空口令、口令生命周期/复杂度/长度、哈希算法、SSH 认证方式、时间同步 |
| 8.1.4.2 | 访问控制 | 关键文件权限（passwd/shadow/group/gshadow/crontab）、root 远程登录限制、SELinux/AppArmor |
| 8.1.4.3 | 安全审计 | auditd/rsyslog、审计文件容量、cron 权限、日志级别、伪造源地址记录 |
| 8.1.4.4 | 入侵防范 | 内核网络参数、服务最小化、防火墙、SSH 防暴力破解、挂载加固、无用模块、内核补丁 |

> 章节/条款归属为**人工对照的近似映射**，用于报告展示与测评沟通，不构成测评结论；正式测评由
> 测评机构依据当前标准文本判定。

## 3. 规则总览（61 条）

规则包 `rp-2026.12.3`（`released_at: 2026-12-15`）：61 条规则，覆盖 10 个检查类别、12 种检查器。

| 类别 | 条数 | 规则编号段 |
|---|---|---|
| 系统信息 | 2 | SYS-001~002 |
| 账户与口令 | 13 | ACCT-001~013 |
| SSH 配置 | 11 | SSH-001~011 |
| 内核参数 | 14 | SYSCTL-001~014 |
| 系统服务 | 5 | SVC-001~005 |
| 网络安全 | 4 | FW-001~004 |
| 日志审计 | 6 | LOG-001~006 |
| 文件系统 | 4 | MNT-001~003、MOD-001 |
| 软件管理 | 1 | PKG-001 |
| 系统补丁 | 1 | KERN-001 |

执行模式分布：`auto` 29 · `confirm` 19 · `manual` 7 · `check`（只检查）5 · `forbidden`（只检查、
禁止自动修复）1。

### 3.1 账户与口令（等保 8.1.4.1 / 8.1.4.2，CIS 5）

| 编号 | 检查项 | 严重级 | 检查方式 | 修复动作（模式） |
|---|---|---|---|---|
| ACCT-001 | UID 0 账户唯一（仅 root） | high | `account_check:uid0_unique` | 无（人工） |
| ACCT-002 | 无空口令账户 | critical | `account_check:empty_password` | 无（人工） |
| ACCT-003 | `/etc/passwd` 权限 644 | medium | `file_permission` | `set_file_mode`（confirm） |
| ACCT-004 | `/etc/shadow` 权限 ≤640 | high | `file_permission:no_more` | `set_file_mode`（confirm） |
| ACCT-005 | `/etc/group` 权限 644 | medium | `file_permission` | `set_file_mode`（confirm） |
| ACCT-006 | `/etc/gshadow` 权限 ≤640 | medium | `file_permission:no_more` | `set_file_mode`（confirm） |
| ACCT-007 | GID 0 账户唯一（仅 root） | medium | `account_check:gid0_unique` | 无（人工） |
| ACCT-008 | 系统账户禁止登录 shell | medium | `account_check:system_shell` | 无（人工） |
| ACCT-009 | `PASS_MAX_DAYS ≤ 90`（`/etc/login.defs`） | medium | `config_value:le` | `set_config`（confirm） |
| ACCT-010 | `PASS_MIN_DAYS ≥ 1` | low | `config_value:ge` | `set_config`（confirm） |
| ACCT-011 | `pwquality minlen ≥ 8` | medium | `config_value:ge` | `set_config`（confirm） |
| ACCT-012 | `pwquality minclass ≥ 4` | medium | `config_value:ge` | `set_config`（confirm） |
| ACCT-013 | root 口令哈希算法为 `sha512` 或 `yescrypt` | medium | `account_check:root_hash_algo` | 无（人工，需改口令才生效） |

### 3.2 SSH 配置（等保 8.1.4.1 / 8.1.4.2 / 8.1.4.4，CIS 5）

| 编号 | 检查项 | 严重级 | 目标值 | 修复（模式） |
|---|---|---|---|---|
| SSH-001 | 禁止 root 直接登录 | high | `PermitRootLogin no` | `set_sshd`（confirm） |
| SSH-002 | 禁用口令认证（仅密钥） | high | `PasswordAuthentication no` | `set_sshd`（confirm） |
| SSH-003 | 空闲会话超时 | medium | `ClientAliveInterval 300` | `set_sshd`（auto） |
| SSH-004 | 最大认证尝试次数 | medium | `MaxAuthTries 4` | `set_sshd`（auto） |
| SSH-005 | 会话存活探测次数 | low | `ClientAliveCountMax 3` | `set_sshd`（auto） |
| SSH-006 | 禁止空口令登录 | high | `PermitEmptyPasswords no` | `set_sshd`（auto） |
| SSH-007 | 禁用 X11 转发 | low | `X11Forwarding no` | `set_sshd`（auto） |
| SSH-008 | 禁用 TCP 转发 | medium | `AllowTcpForwarding no` | `set_sshd`（confirm） |
| SSH-009 | 忽略 rhosts 信任 | medium | `IgnoreRhosts yes` | `set_sshd`（auto） |
| SSH-010 | 禁用主机基认证 | medium | `HostbasedAuthentication no` | `set_sshd`（auto） |
| SSH-011 | 日志级别 | low | `LogLevel INFO` 或 `VERBOSE` | `set_sshd`（auto） |

### 3.3 内核网络与系统参数（等保 8.1.4.4 / 8.1.4.3，CIS 3 / 1）

| 编号 | 参数 | 目标值 | 比较 | 严重级 |
|---|---|---|---|---|
| SYSCTL-001 | `net.ipv4.ip_forward` | 0 | eq | medium |
| SYSCTL-002 | `net.ipv4.conf.all.accept_redirects` | 0 | eq | medium |
| SYSCTL-003 | `net.ipv4.conf.default.accept_redirects` | 0 | eq | medium |
| SYSCTL-004 | `net.ipv4.conf.all.send_redirects` | 0 | eq | medium |
| SYSCTL-005 | `net.ipv4.conf.all.accept_source_route` | 0 | eq | medium |
| SYSCTL-006 | `net.ipv4.icmp_echo_ignore_broadcasts` | 1 | eq | medium |
| SYSCTL-007 | `net.ipv4.conf.all.log_martians` | 1 | eq | medium |
| SYSCTL-008 | `net.ipv4.conf.all.rp_filter` | 1 | eq | medium |
| SYSCTL-009 | `net.ipv4.tcp_syncookies` | 1 | eq | medium |
| SYSCTL-010 | `kernel.randomize_va_space` | 2 | eq | medium |
| SYSCTL-011 | `fs.suid_dumpable` | 0 | eq | medium |
| SYSCTL-012 | `kernel.dmesg_restrict` | 1 | eq | medium |
| SYSCTL-013 | `kernel.kptr_restrict` | ≥1 | ge | low |
| SYSCTL-014 | `kernel.yama.ptrace_scope` | ≥1 | ge | low |

全部为 `set_sysctl`（auto）：写入 `/etc/sysctl.d/99-chsm.conf` + `sysctl -w` 生效；回滚同时恢复
运行时值与持久化文件。

### 3.4 服务、防火墙与网络安全（等保 8.1.4.4 / 8.1.4.2，CIS 2 / 3）

| 编号 | 检查项 | 严重级 | 修复（模式） |
|---|---|---|---|
| SYS-001 | 时区 `Asia/Shanghai`（CIS 1） | low | `set_timezone`（auto） |
| SYS-002 | 时间同步 `chronyd` 开机自启 | low | `enable_service`（auto） |
| SVC-001 | `telnet.socket` 停用 | high | `disable_service`（auto） |
| SVC-002 | `rsh.socket` 停用 | high | `disable_service`（auto） |
| SVC-003 | `tftp.socket` 停用 | medium | `disable_service`（auto） |
| SVC-004 | `avahi-daemon` 停用 | low | `disable_service`（confirm） |
| SVC-005 | `cups` 停用 | low | `disable_service`（confirm） |
| FW-001 | firewalld 运行中 | medium | `enable_firewall`（confirm） |
| FW-002 | ufw 运行中（Debian 系） | medium | 无（manual，仅判定） |
| FW-003 | SELinux `enforcing` | medium | 无（manual，需改配置并重启） |
| FW-004 | AppArmor 启用 | medium | 无（manual） |

> 系统无对应 unit 时（如 Ubuntu 没有 `telnet.socket`），`disable_service` 视为**合法无操作**
> （`changed=false`）：不算修复失败，也不计入"已执行变更"。

### 3.5 日志审计、文件系统与补丁（等保 8.1.4.3 / 8.1.4.2 / 8.1.4.4）

| 编号 | 检查项 | 严重级 | 检查/修复 |
|---|---|---|---|
| LOG-001 | auditd 运行中 | medium | `enable_service`（confirm） |
| LOG-002 | rsyslog 启用 | medium | `enable_service`（auto） |
| LOG-003 | `auditd.conf` `max_log_file ≥ 8`（MB） | low | `config_value:ge` / `set_config`（confirm） |
| LOG-004 | `journald.conf` `Storage=persistent` | low | 无（manual） |
| LOG-005 | `/etc/crontab` 权限 ≤600 | medium | `set_file_mode`（confirm） |
| LOG-006 | `/etc/cron.d` 权限 ≤700 | medium | `set_file_mode`（confirm） |
| MNT-001 | `/tmp` 挂载含 `noexec,nodev,nosuid` | medium | 无（manual，`fstab` 改动需重启生效） |
| MNT-002 | `/var/tmp` 同上 | medium | 无（manual） |
| MNT-003 | `/dev/shm` 同上 | medium | 无（manual） |
| MOD-001 | 未加载 `cramfs,freevxfs,jffs2,hfs,hfsplus,udf` | low | `kernel_module` / `disable_module`（confirm） |
| PKG-001 | 基础工具 `curl,vim,chrony` 已安装 | low | `install_packages`（auto） |
| KERN-001 | 内核为最新安全版本 | high | `advisory`（forbidden，只提示不自动升级） |

## 4. 蓝图（7 套，含四家云厂商专用）

| 蓝图 | 层级 | 说明 | 对齐标准 |
|---|---|---|---|
| `bp-std-linux` | standard | 新机交付默认：25 条基础项 | 等保三级、CIS |
| `bp-hardened-linux` | hardened | 生产加固：继承标准 + 补齐至全量 61 条 | 全部 6 项 |
| `bp-check-linux` | check | 只读体检：全量检查，不写入任何配置 | 全部 6 项 |
| `bp-aliyun-linux` | vendor | 阿里云 ECS 基线，`provider=aliyun` | 等保三级、阿里云 ECS、CIS |
| `bp-huawei-linux` | vendor | 华为云 HSS 基线，`provider=huawei` | 等保三级、华为云 HSS、CIS |
| `bp-ctyun-linux` | vendor | 天翼云主机基线，`provider=ctyun` | 等保三级、天翼云、CIS |
| `bp-tencent-cvm` | vendor | 腾讯云 CVM 基线，`provider=tencent` | 等保三级、腾讯云 CVM、CIS |

厂商蓝图继承 `bp-hardened-linux`，通过 `overrides` 调整执行模式（例如阿里云蓝图将 `SVC-004`、
`SVC-005` 改为 `auto`、华为云蓝图将 `SSH-005/011`、`SYSCTL-013/014`、`ACCT-010`、`LOG-003`
从严处理、腾讯云蓝图将 `ACCT-013` 设为只检查、`SSH-008` 设为确认）。新增主机的 `provider`
为 `aliyun/huawei/ctyun/tencent` 时，体检页会推荐对应蓝图。

四家厂商基线在本规则包中的映射为**检查域级全量引用**：61 条规则均属于四家厂商基线检查域的
并集实现，不在规则粒度区分"某厂商独有扣分项"。这是有意的抽象取舍：四家检查域重合度很高
（账号口令、SSH、内核参数、服务、防火墙、日志审计、文件系统），差异主要在默认阈值与
控制台侧项目（见 §5）。

## 5. 不在主机内的检查项（云控制台侧，需人工核对）

以下项目属于云平台侧配置，主机内检查器**无法验证**，报告也不会声称已覆盖。客户落地时请按
控制台清单人工核对并留档：

| 云厂商 | 控制台侧核对项 |
|---|---|
| 阿里云 ECS | 安全组出入站最小化、密钥对而非口令登录、实例元数据访问模式（加固模式）、云监控告警、快照与镜像、云安全中心基线策略 |
| 华为云 HSS | HSS Agent 在线与配额、安全组规则、企业项目与 IAM 权限、主机防篡改/勒索防护开关、镜像基线 |
| 天翼云 | 安全组规则、云监控与告警、云备份/快照、主机安全（云等保）Agent 状态、VPC 网络 ACL |
| 腾讯云 CVM | 云镜（主机安全）Agent 与基线策略、安全组、CAM 最小权限、操作审计（CloudAudit）、快照策略 |

## 6. 如何调整阈值或新增规则

1. **临时调整**（不改规则包）：在蓝图 JSON 里用 `overrides` 把某条规则的 `mode` 改为
   `auto/confirm/manual/check/forbidden`；阈值本身由规则包决定。
2. **改阈值**：编辑 `scripts/build_baseline_pack.py` 中对应条目重新生成，或直接改
   `rules/packs/rp-2026.12.3/rules.json`（保持 `check.kind` 与 `remediate.action` 在白名单内），
   设置页「重载规则包」生效。
3. **规则包校验**（加载时强制执行）：`standards` 必须登记在目录；`standards` 引用必须是
   `id` 或 `id#条款`；`check.op` 只能取 `eq/ne/le/ge/lt/gt/in/not_in/no_more`；`key/param/value`
   不允许 Shell 元字符；`install_packages`/`disable_module` 不要求 `value`。

## 7. 验证状态与已知边界

- 规则包解析、61 条规则的**检查器评估与仿真执行**、蓝图展开与推荐、阈值边界由
  `tests/test_units.py`（150 项）与 `tests/api_flow.py`（64 项）覆盖，全部通过。
- **真机复核（Ubuntu 26.04.1，SSH 通道，普通账号 + `sudo -n`）**：`config_value`、`kernel_module`
  读取与 `set_config`（改写 `/etc/login.defs` 并保留原 Tab 分隔符、新建 `/etc/security/pwquality.conf`、
  回读校验）已实测通过；`bp-std-linux` 全部 6 项可自动/确认项一键修复 12.4s 成功、复验 5.8s
  `still_bad=0`；`bp-hardened-linux` 59 条适用规则只读体检 14.9s 完成。
- **真机复核（rhel 族，root 账号，SSH 通道）**：CentOS Linux 8（systemd 239、OpenSSH 8.0，无
  `/etc/ssh/sshd_config.d`）与 CTyunOS 4 25.07（kernel 6.6，`sshd_config.d` 有云厂商
  drop-in `00-ctims.conf`/`50-cloud-init.conf`）各 59 条适用规则只读体检完成（`bp-hardened-linux` 12.1s / `bp-ctyun-linux` 13.3s）；
  `bp-std-linux` 一键修复成功（10.5s / 8.0s，sshd 分别直接改主配置与写 `00-chsm.conf`）、复验
  `still_bad=0`，达标 21/24，遗留 `SSH-001`/`MNT-001` 人工与 `KERN-001` 禁止。由此暴露并修复：
  `probe` 多行 os-release 解析、老 systemd `is-enabled` 把错误写到 stderr 导致 `not-found`
  识别失败、rpm 虚拟提供（`vim` 由 `vim-enhanced` 提供）误报缺失、`pwquality.conf` 全注释
  （`unset`）被判未知、root 账号接入时下发 `PermitRootLogin no` 的防锁死降级、`trust-host`
  多次扫描指纹不一致（ssh-keyscan 多密钥顺序不固定）。详见 `docs/09` §8。
- **真机复核（Ubuntu 22.04.5 LTS、openEuler 22.03 LTS-SP3，root 账号）**：`bp-hardened-linux`/
  `bp-ctyun-linux` 只读体检 15.0s / 14.1s；`bp-std-linux` 一键修复 15.3s / 8.0s 成功、复验
  `still_bad=0`；`install_packages` 的 `apt-get` 路径（安装 `chrony`）与 `firewalld` 启用（openEuler，
  启用前已手工确认 SSH 可达）首次真机通过；`00-chsm.conf` 与云镜像 `00-ctims.conf` 并存时确认
  先出现者生效（`sshd -T` 为 `passwordauthentication no`）。详见 `docs/09` §9。
- **真机复核（openSUSE Leap 16.0 / CentOS 6.8，root 账号）**：`suse` 族已纳入 57 条通用规则与
  `FW-001`/`FW-004`（openSUSE 默认 firewalld + AppArmor），`bp-hardened-linux` 59 条只读体检 18.0s；
  `bp-std-linux` 一键修复 5 项 12.2s 成功、复验 `still_bad=0`；openSUSE 的 `/etc/login.defs`
  默认不存在（读 vendor `/usr/etc/login.defs`，写入拷贝完整底稿），`/etc/security` 缺失也已适配。
  CentOS 6.8（OpenSSH 5.3、SysV init、无 `os-release`）59 条只读 11.3s，一键修复 5 项 8.4s 成功、
  复验 `still_bad=0`，`FW-001` 未装 firewalld 降级人工、`SYSCTL-014` 老内核无 Yama 显示未知。
  详见 `docs/09` §10。
- **`disable_module`（写 `/etc/modprobe.d/chsm-disable.conf` 并 `modprobe -r`）尚未真机触发**：
  七台次目标机都没有已加载的无用文件系统模块（`MOD-001` 直接合规），目前仍只有单测与仿真覆盖。
- 真机未安装 `auditd` / `rsyslog` 时，`LOG-001` / `LOG-002`（`service_state=not-found`）在计划阶段
  降级为人工处理，不会被选入一键修复（避免执行器拒绝后整机回滚）；`/etc/audit/auditd.conf` 这类
  配置与目录都不存在的项标为 `missing-dir`，只提示不自动新建孤立配置。
- `CIS Linux` 为**章节级**引用，未锁定 Benchmark 版本；`等保 2.0 三级` 为**条款级**人工对照，
  不代表测评机构结论。
- 云厂商基线未逐字对齐厂商控制台最新检查项（厂商会调整），不承诺与厂商评分一致。
- 未覆盖：恶意代码防范（等保 8.1.4.5）、可信验证（8.1.4.6）、剩余信息保护等，需要终端
  EDR/防病毒或云平台侧能力，不在本工具范围。
