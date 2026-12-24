# 10 · 基线标准与规则映射（CHSM-HSB v1.0 / rp-2026.12.4）

本文说明 CHSM 当前基线规则包 `rules/packs/rp-2026.12.4/` 的**标准依据、检查域划分、阈值来源
与未覆盖边界**，供等保测评配合、客户答疑与内部评审使用。

## 1. 来源声明（先读这一段）

- **主标准是本平台自研的 `CHSM-HSB`（CHSM Host Security Baseline，CHSM 主机安全基线）v1.0**：
  由本平台定义控制域、等级与阈值，并随规则包版本化演进。规则包 `rp-2026.12.4`（70 条规则，含 2 条天翼云云主机只读检查）
  按 `CHSM-HSB` 的检查域抽象重写，统一使用平台可执行的检查器/动作，不写 Shell 字符串。
- **对外挂三类公开行业标准作为「外部坐标」**（均为人工对照的近似映射）：
  - **等保 2.0 三级**：《信息安全技术 网络安全等级保护基本要求》GB/T 22239-2019 安全计算环境（条款级）
  - **CIS Linux Benchmark**（RHEL / Ubuntu 发行版基准，章节级，不锁定版本）
  - **ISO/IEC 27001:2022 Annex A** 控制项（控制项参考映射，如 A.5.15 访问控制、A.8.5 安全鉴别、A.8.9 配置管理、A.8.15 日志）
- 它**不是**任何第三方控制台检查项的逐字复制，不承诺与任何第三方评分公式、扣分权重一致。
- 全部阈值为**通用推荐值**（业内共识的加固默认值），已尽量取在"多数生产主机可直接落地"的
  区间；与合同、行业规范冲突时，用蓝图的 `overrides` 或新版本规则包调整（见 §6）。

## 2. 标准目录（规则包 `standards`）与自研控制域

规则条的 `standards` 字段引用 `标准ID` 或 `标准ID#条款/等级`，校验器要求被引用的标准必须在目录中登记。
每条规则**首项固定挂 `CHSM-HSB` 等级引用**，其后是等保条款、CIS 章节与 ISO 控制项映射。

| 标准 ID | 展示名 | 引用粒度 |
|---|---|---|
| `chsm-hsb` | CHSM 主机安全基线 CHSM-HSB v1.0（CHSM Host Security Baseline） | 等级级：`#L1` 基础合规级 / `#L2` 生产加固级；L1 规则同时挂 L1、L2，其余规则只挂 L2 |
| `djbh-2-l3` | 网络安全等级保护基本要求 三级（GB/T 22239-2019）安全计算环境 | 条款级，如 `djbh-2-l3#8.1.4.1` |
| `cis-linux` | CIS Linux Benchmark（RHEL / Ubuntu 发行版基准） | **章节级**：`#1` 初始设置、`#2` 服务、`#3` 网络配置、`#4` 日志与审计、`#5` 访问认证与授权 |
| `iso27001-2022` | ISO/IEC 27001:2022 信息安全管理体系 Annex A 控制项（参考映射） | 控制项级，如 `iso27001-2022#A.8.5`（人工对照，不构成认证结论） |

### 2.1 自研基线的等级与控制域

| 等级 | 规则数 | 定位 | 对应蓝图 |
|---|---|---|---|
| **CHSM-HSB L1 · 基础合规级** | 32 条（L2 的子集） | 新机交付、测试与初始交付环境的最小安全底线 | `bp-std-linux` |
| **CHSM-HSB L2 · 生产加固级** | 70 条（全量） | 生产与预生产主机的完整加固基线 | `bp-hardened-linux` |
| 只读核查（执行模式，不单列等级） | 70 条 | 只采集、只判定，不写入任何配置 | `bp-check-linux` |

| 控制域（自研编号沿用中性规则代码） | 条数 | 规则编号 | L1 包含 |
|---|---|---|---|
| 系统信息（时区同步与资源限制） | 3 | SYS-001~002、ACCT-017 | SYS-001/002（2 条） |
| 账户与口令 | 16 | ACCT-001~016 | 001/002/003/009/011/014/015/016 |
| SSH 远程接入 | 12 | SSH-001~012 | 001/002/003/004/006/007 |
| 内核网络与系统参数 | 18 | SYSCTL-001~018 | 001/009/010 |
| 系统服务 | 5 | SVC-001~005 | 001/002/003 |
| 网络安全（防火墙、强制访问控制与端口暴露） | 6 | FW-001/002/004、PORT-001~003 | FW-001/002、PORT-001/002/003 |
| 日志与审计 | 5 | LOG-001/002/003、LOG-005~006 | 001 |
| 文件系统与内核模块 | 1 | MOD-001 | 0 条 |
| 软件管理 | 1 | PKG-001 | 001 |
| 系统补丁 | 1 | KERN-001 | 001 |
| 云资源安全（天翼云只读 OpenAPI） | 2 | CLOUD-001~002 | CLOUD-001/002（2 条） |

### 2.2 行业标准映射摘要

等保条款对照（GB/T 22239-2019 §8.1.4 安全计算环境）：

| 条款 | 控制点 | 本规则包对应域 |
|---|---|---|
| 8.1.4.1 | 身份鉴别 | 账户唯一性、空口令、口令生命周期/复杂度/长度、哈希算法、SSH 认证方式、时间同步 |
| 8.1.4.2 | 访问控制 | 关键文件权限（passwd/shadow/group/gshadow/crontab）、root 远程登录限制、AppArmor（强制访问控制） |
| 8.1.4.3 | 安全审计 | auditd/rsyslog、审计文件容量、cron 权限、日志级别、伪造源地址记录 |
| 8.1.4.4 | 入侵防范 | 内核网络参数、服务最小化、防火墙、SSH 防暴力破解、无用模块、内核补丁 |

CIS Linux 章节对照：`#1` 初始设置（时区、基础工具、强制访问控制）· `#2` 服务（冗余服务停用）·
`#3` 网络配置（内核网络参数与主机防火墙）· `#4` 日志与审计（auditd/rsyslog/journald）·
`#5` 访问认证与授权（账户口令策略、SSH 加固、关键文件权限）。

ISO/IEC 27001:2022 Annex A 参考控制项：A.5.15 访问控制、A.5.17 鉴别信息、A.5.18 访问权限、
A.8.2 特权访问权限、A.8.5 安全鉴别、A.8.8 技术脆弱性管理、A.8.9 配置管理、A.8.15 日志、
A.8.17 时钟同步、A.8.20 网络安全、A.8.24 密码技术使用。具体映射以每条规则 `standards` 字段为准。

> 以上章节/条款/控制项归属均为**人工对照的近似映射**，用于报告展示与合规沟通，不构成测评或认证结论；
> 正式测评由测评机构依据当前标准文本判定。

## 3. 规则总览（70 条）

规则包 `rp-2026.12.4`（`released_at: 2026-12-21`）：70 条规则，覆盖 11 个检查类别、18 种检查器。

> 2026-12-22 增补：按《操作系统安全配置规范》（以麒麟 V10 为例）补齐 PAM 口令复杂度/登录失败锁定、
> 命令历史记录审计增强、系统资源限制（nofile/nproc）、消息队列参数、IPv6 禁用、SSH 端口规范（51958）共 9 条规则；
> **`/etc/fstab` 不处理也不检测**：原 `MNT-001~003`（/tmp、/var/tmp、/dev/shm 挂载选项）已从规则包移除，体检不读取 fstab、不调用 findmnt，也不生成任何挂载类计划或变更。
> **初始化基线新增端口暴露检查**：`PORT-001~003`（L1，`listening_port`）：
> 445/139/135 文件共享端口、21/23/69/512/513/514 明文远程端口、以及 111/1433/2049/2375/3306/5432/5900/6379/11211/9200/27017 的对外监听。
> **L1 与 L2 修复策略不同**：L1 基础合规（新机交付）按 `auto` 自动停用对应服务并取消开机自启（`disable_port_service`）；
> L2 生产加固只告警、不自动停用（`manual`），需要人工核对业务后处理。
> **LOG-002 兼容纯 journald**：rsyslog 启用，或 systemd-journald 运行且日志持久化（`/var/log/journal`），均判合规。
> **ACCT-007 修正**：同时检查 `/etc/passwd` 主组 GID 0 的账户与 `/etc/group` 中 GID 0 的组；正常仅 root 时判合规（原实现读错列导致误报）。2026-12-24 再调整：发行版默认的 GID 0 系统账户（`halt`/`operator`/`shutdown`/`sync`，连 root 共 5 个）视为正常，只有额外 GID 0 账户或非 root 的 GID 0 组才判不合规。
> **2026-12-24 基线调整**：按用户要求，`FW-003`（SELinux 强制模式）与 `LOG-004`（journald 日志持久化）移出基线，不再体检、不再出现在规则库/蓝图与报告；规则包由 72 条减至 70 条（L1 仍 32 条，L2 / 只读核查 70 条）。

| 类别 | 条数 | 规则编号段 |
|---|---|---|
| 系统信息 | 3 | SYS-001~002、ACCT-017 |
| 账户与口令 | 16 | ACCT-001~016 |
| SSH 配置 | 12 | SSH-001~012 |
| 内核参数 | 18 | SYSCTL-001~018 |
| 系统服务 | 5 | SVC-001~005 |
| 网络安全 | 6 | FW-001/002/004、PORT-001~003 |
| 日志审计 | 5 | LOG-001/002/003、LOG-005~006 |
| 文件系统 | 1 | MOD-001 |
| 软件管理 | 1 | PKG-001 |
| 系统补丁 | 1 | KERN-001 |
| 云资源安全（天翼云只读） | 2 | CLOUD-001~002 |

执行模式分布：`auto` 32 · `confirm` 24 · `manual` 6 · `check`（只检查）7 · `forbidden`（只检查、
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
| ACCT-007 | GID 0 账户/组唯一（仅 root 及发行版默认系统账户 halt/operator/shutdown/sync；仅额外 GID 0 账户或非 root 的 GID 0 组判不合规） | medium | `account_check:gid0_unique` | 无（人工） |
| ACCT-008 | 系统账户禁止登录 shell | medium | `account_check:system_shell` | 无（人工） |
| ACCT-009 | `PASS_MAX_DAYS ≤ 90`（`/etc/login.defs`） | medium | `config_value:le` | `set_config`（confirm） |
| ACCT-010 | `PASS_MIN_DAYS ≥ 1` | low | `config_value:ge` | `set_config`（confirm） |
| ACCT-011 | `pwquality minlen ≥ 8` | medium | `config_value:ge` | `set_config`（confirm） |
| ACCT-012 | `pwquality minclass ≥ 4` | medium | `config_value:ge` | `set_config`（confirm） |
| ACCT-013 | root 口令哈希算法为 `sha512` 或 `yescrypt` | medium | `account_check:root_hash_algo` | 无（人工，需改口令才生效） |
| ACCT-014 | PAM 口令复杂度（`system-auth` 的 `pam_pwquality.so`：`retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root`，RHEL 系） | medium | `pam_policy` | `set_pam_policy`（confirm，校验模块存在才写入；RHEL 系；`set_pam_policy` 在 `password-auth` 存在且已引用同模块时同步更新） |
| ACCT-015 | PAM 登录失败锁定（连续 5 次失败锁定 180 秒并审计；按目标机实际安装并启用的模块判定：新版 RHEL 系/CTyunOS/openEuler 用 `pam_faillock.so`（preauth/authfail/authsucc + account），旧版用 `pam_tally2.so onerr=fail audit silent deny=5 unlock_time=180`） | medium | `pam_lockout` | `set_pam_lockout`（confirm，按实际模块改写；模块未安装或无可更新配置行时拒绝写入；同步更新 `password-auth` 中同模块配置） |
| ACCT-016 | 命令历史记录审计增强（`/root/.bashrc`：`HISTTIMEFORMAT`/`HISTFILESIZE=2000`/`HISTSIZE=1000`/`histappend`） | low | `file_lines` | `append_lines`（confirm） |
| ACCT-017 | 系统资源限制（`limits.conf`：root nofile 65535；* nofile/nproc 10240） | low | `file_lines` | `append_lines`（auto） |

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
| SSH-012 | SSH 监听端口非默认（规范 51958） | low | `Port 51958` | 无（manual：改端口涉及防火墙/SELinux/平台接入端口，禁止自动执行） |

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
| SYSCTL-015 | `kernel.msgmax` | 65536 | eq | medium |
| SYSCTL-016 | `kernel.msgmnb` | 65536 | eq | medium |
| SYSCTL-017 | `net.ipv6.conf.all.disable_ipv6` | 1 | eq | medium |
| SYSCTL-018 | `net.ipv6.conf.default.disable_ipv6` | 1 | eq | medium |

SYSCTL-001~016 为 `set_sysctl`（auto），SYSCTL-017/018（禁用 IPv6）为 `set_sysctl`（confirm，避免业务依赖 IPv6 时被误关闭）：
写入 `/etc/sysctl.d/99-chsm.conf` + `sysctl -w` 生效；回滚同时恢复运行时值与持久化文件。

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
| FW-004 | AppArmor 启用 | medium | 无（manual） |

> 系统无对应 unit 时（如 Ubuntu 没有 `telnet.socket`），`disable_service` 视为**合法无操作**
> （`changed=false`）：不算修复失败，也不计入"已执行变更"。

### 3.4.1 高危端口暴露（初始化基线，等保 8.1.4.4，CIS 2/3）

| 编号 | 检查项 | 严重级 | 检查方式 | 修复动作（模式） |
|---|---|---|---|---|
| PORT-001 | 未监听文件共享端口 135/137/138/139/445 | high | `listening_port`（任何地址） | L1：`disable_port_service`（auto，停用 smbd/nmbd 或 smb/nmb）；L2：manual（仅告警，人工核对） |
| PORT-002 | 未监听明文远程端口 21/23/69/512/513/514 | high | `listening_port`（任何地址） | L1：`disable_port_service`（auto，停用 telnet/rsh/tftp/ftp 或对应 socket）；L2：manual（仅告警，人工核对） |
| PORT-003 | 数据/缓存/管理端口不对外监听：111/1433/2049/2375/3306/5432/5900/6379/11211/9200/27017 | medium | `listening_port`（仅非回环监听；127.0.0.1 视为合规） | L1：`disable_port_service`（auto，停用对外监听的服务）；L2：manual（仅告警，人工核对） |

端口检查通过 `ss -lntu` 采集（缺失时回退 `netstat -lntu`），按「端口/协议@监听地址」报告命中项。
自动停用实现（`disable_port_service`）：用 `ss -lntup`（回退 `netstat -lntup`）取得监听进程，按 `/proc/<pid>/cgroup`
关联 systemd unit（socket 激活的端口查 `systemctl list-sockets`），逐个 `systemctl disable --now`；
SSH/系统基础服务（`ssh*`/`sshd*`/`dbus`/`systemd-*` 等）拒绝自动停用，关联不到 unit 或读不到进程信息时
不做停用并明确交人工，停用中途失败会恢复本次已停服务；回滚按原 `enabled/other` 状态恢复（`enable --now` 或 `start`）。
L2 生产环境下这些规则在计划阶段即为「需人工处理」，不会进入一键修复。

### 3.5 日志审计、文件系统与补丁（等保 8.1.4.3 / 8.1.4.2 / 8.1.4.4）

| 编号 | 检查项 | 严重级 | 检查/修复 |
|---|---|---|---|
| LOG-001 | auditd 运行中 | medium | `enable_service`（confirm） |
| LOG-002 | 系统日志服务可用（rsyslog 启用，或 journald 持久化） | medium | `log_service` / `enable_service`（auto，未安装且 journald 未持久化时降级人工） |
| LOG-003 | `auditd.conf` `max_log_file ≥ 8`（MB） | low | `config_value:ge` / `set_config`（confirm） |
| LOG-005 | `/etc/crontab` 权限 ≤600 | medium | `set_file_mode`（confirm） |
| LOG-006 | `/etc/cron.d` 权限 ≤700 | medium | `set_file_mode`（confirm） |
| MOD-001 | 未加载 `cramfs,freevxfs,jffs2,hfs,hfsplus,udf` | low | `kernel_module` / `disable_module`（confirm） |
| PKG-001 | 基础工具 `curl,vim,chrony` 已安装 | low | `install_packages`（auto） |
| KERN-001 | 内核为最新安全版本 | high | `advisory`（forbidden，只提示不自动升级） |

### 3.6 云资源安全（天翼云 OpenAPI 只读）

| 编号 | 检查项 | 严重级 | 检查方式 | 修复动作（模式） |
|---|---|---|---|---|
| CLOUD-001 | 云主机所在 VPC 子网可扩展（至少 2 个子网，或单子网为 VPC 真子集） | medium | `cloud_vpc_subnet`（实时读取云侧 VPC 与子网） | 无（`check` 只读；平台只持有只读 AK/SK，不修改云资源） |
| CLOUD-002 | 云主机安全组入方向最小化：禁止 22/3389 等高危端口对 `0.0.0.0/0`、`::/0` 放行，禁止全端口/全协议放行 | high | `cloud_security_group`（实时读取云主机关联安全组入方向 accept 规则） | 无（`check` 只读） |

- **适用范围**：仅对已在「主机管理」关联天翼云云主机（`assets.cloud_instance_id` 非空）的主机生效；非云主机显示「未关联天翼云主机，不适用」并按合规计。
- **关联方式**：在主机管理点击「识别天翼云主机」调用 `list-instances` 遍历所选资源池，按已关联实例 ID / 主机管理 IP / 业务 IP 匹配云主机私网/公网 IP 自动关联；未匹配到已有资产的云主机自动导入主机列表（公网 IP 作管理 IP、私网 IP 作业务 IP，环境待补充、兼容性待验证；环境为必填项，补充环境且连通性正常后才允许体检；重复识别按实例 ID 关联不重复导入）。AK/SK 通过 `core.vault` 加密保存在 settings，接口只返回掩码。
- **只读边界**：只调用 `list-instances`、`vpc/list`、`vpc/list-subnet`、`vpc/query-security-groups` 等查询接口，不创建/修改/删除任何云资源。
- **VPC 判定**：按 `list-subnet` 返回的子网判断该 VPC 是否仍可扩展：子网数 `≥ 2` 判合规；仅有 `1` 个子网时，若该子网是 VPC 网段的**真子集**（前缀长度更长且在 VPC 网段内，例如 VPC `192.168.0.0/16` 下仅 `192.168.0.0/24`）判**合规**（VPC 内仍有空间可继续扩子网）；若仅有 `1` 个子网且与 VPC 网段**全等**（如 VPC `10.0.0.0/24` 下仅 `10.0.0.0/24`）、或 VPC 内没有子网，判不合规。结论中列出 VPC 名称、ID、网段与现有子网及判定原因。
- **安全组判定**：只看 `direction=ingress` 且 `action=accept` 的规则：
  - 来源为 `0.0.0.0/0`、`::/0`（含 `0:0:0:0:0:0:0:0/0`）且放行 22(SSH)、3389(RDP)、3306/5432/6379/11211/9200/27017/1433/2375/5900 等高危/管理端口 → 不合规；
  - 任意来源（平台内网放行段 `100.64.0.0/10`、`198.19.128.0/20`、`127.0.0.0/8`、`169.254.0.0/16`、`fe80::/10`、`::1/128` 及平台 IPv6 映射段除外）存在全端口/全协议（`ANY` 或 1-65535）放行 → 不合规（非公网来源标注「未最小化」）；
  - 逐条列出安全组名称/ID、协议、端口范围、来源与原因；80/443 等正常业务端口对公网放行不算违规。
- **按当前主机的云侧只读检查**：体检与修复页「天翼云云资源只读检查」面板按当前选中的单台主机实时调用 `GET /api/v1/assets/{id}/cloud-check`，
  读取该主机实际所在资源池、VPC、子网与安全组，逐项显示 CLOUD-001 / CLOUD-002 合规或不合规（不合规列出具体入方向规则）；
  未关联云主机显示「不适用」，未配置凭据或接口失败显示失败原因，不会按合规处理。
- **账号级只读扫描**：系统设置页「天翼云只读凭据」卡片内提供账号级扫描，扫描所选资源池下全部 VPC 与安全组（并发 8、只读），
  列出所有不符合要求的 VPC（无子网，或单子网与 VPC 网段全等）与不合规安全组，仅用于资产盘点；即使账号下没有 ECS 实例也可用。

## 4. 蓝图（3 套，均基于自研基线）

| 蓝图 | 对应等级 | 说明 | 对齐标准 |
|---|---|---|---|
| `bp-std-linux` | CHSM-HSB L1 | 新机交付默认：32 条基础项 | CHSM-HSB L1、等保三级、CIS、ISO 27001 |
| `bp-hardened-linux` | CHSM-HSB L2 | 生产加固：继承 L1 并补齐至全量 70 条 | CHSM-HSB L1/L2、等保三级、CIS、ISO 27001 |
| `bp-check-linux` | 只读核查 | 全量检查，不写入任何配置 | 同 `bp-hardened-linux` |

蓝图推荐只由**兼容性与环境**决定，不再依赖部署形态或任何厂商画像：

- `compat != verified`（未实机验证）→ `bp-check-linux`（只读核查）
- `environment` 为 `production` / `staging` → `bp-hardened-linux`（CHSM-HSB L2）
- `environment` 为 `test` / `delivery` → `bp-std-linux`（CHSM-HSB L1）

资产的部署形态字段（公有云 / 私有云 / IDC 机房 / 虚拟化平台 / 其他）只用于资产盘点与统计；
历史数据中的旧厂商取值在升级迁移与 CSV 导入时自动归并为对应部署形态。

## 5. 不在主机内的检查项（平台 / 云控制台侧，需人工核对）

以下项目属于云平台或虚拟化平台侧配置，主机内检查器**无法验证**，报告也不会声称已覆盖。
其中「网络边界」里的 VPC 子网可扩展性（≥2 个子网或单子网为 VPC 真子集）与安全组入方向最小化，已通过天翼云只读 OpenAPI 纳入 `CLOUD-001` / `CLOUD-002`（仅检查、不修改）；
其余项目仍需按云控制台清单人工核对并留档：

| 类别 | 平台侧核对项 |
|---|---|
| 网络边界 | 安全组 / 防火墙出入站最小化、管理端口不对公网开放、VPC 与网络 ACL（安全组入方向与 VPC 子网规划已由 CLOUD-001/002 只读检查覆盖；网络 ACL 等仍需人工核对） |
| 身份与访问 | 平台 IAM / CAM 最小权限、密钥对优先于口令、操作审计开启 |
| 数据保护 | 云盘 / 对象存储加密、快照与备份策略、镜像来源可信 |
| 监控与响应 | 平台监控告警、主机安全 Agent 在线与授权状态、告警处置流程 |
| 实例配置 | 实例元数据访问模式（加固模式）、启动模板 / 镜像安全基线 |

## 6. 如何调整阈值或新增规则

1. **临时调整**（不改规则包）：在蓝图 JSON 里用 `overrides` 把某条规则的 `mode` 改为
   `auto/confirm/manual/check/forbidden`；阈值本身由规则包决定。
2. **改阈值**：编辑 `scripts/build_baseline_pack.py` 中对应条目重新生成，或直接改
   `rules/packs/rp-2026.12.4/rules.json`（保持 `check.kind` 与 `remediate.action` 在白名单内），
   设置页「重载规则包」生效。
3. **规则包校验**（加载时强制执行）：`standards` 必须登记在目录；`standards` 引用必须是
   `id` 或 `id#条款`；`check.op` 只能取 `eq/ne/le/ge/lt/gt/in/not_in/no_more`；`key/param/value`
   不允许 Shell 元字符；`install_packages`/`disable_module` 不要求 `value`。

## 7. 验证状态与已知边界

- 规则包解析、70 条规则的**检查器评估与仿真执行**、蓝图展开与推荐、自研/行业标准映射、阈值边界由
  `tests/test_units.py`（449 项）与 `tests/api_flow.py`（151 项）覆盖，全部通过。
- 应用漏洞库与探测范围：NVD 应用漏洞库映射 57 个产品，探测引擎 `netprobe` 当前能自动识别其中 30 个产品
  （`netprobe.RECOGNIZED_PRODUCTS`，实测断言见 `tests/test_units.py`），其余 27 个产品仅同步 NVD 记录、本轮未扩展指纹，
  不会产生对应命中；应用页「覆盖产品」折叠区与 `GET /api/v1/appscan/meta` 的 `library_detectable_count` 如实标注该差异。
- **真机复核（Ubuntu 26.04.1，SSH 通道，普通账号 + `sudo -n`）**：`config_value`、`kernel_module`
  读取与 `set_config`（改写 `/etc/login.defs` 并保留原 Tab 分隔符、新建 `/etc/security/pwquality.conf`、
  回读校验）已实测通过；`bp-std-linux` 全部 6 项可自动/确认项一键修复 12.4s 成功、复验 5.8s
  `still_bad=0`；`bp-hardened-linux` 59 条适用规则只读体检 14.9s 完成。
- **真机复核（rhel 族，root 账号，SSH 通道）**：CentOS Linux 8（systemd 239、OpenSSH 8.0，无
  `/etc/ssh/sshd_config.d`）与 CTyunOS 4 25.07（kernel 6.6，`sshd_config.d` 有云镜像预置 drop-in
  `00-ctims.conf`/`50-cloud-init.conf`）各 59 条适用规则只读体检完成（`bp-hardened-linux` 12.1s / 13.3s；
  厂商专用蓝图已随去厂商化移除）；`bp-std-linux` 一键修复成功（10.5s / 8.0s，sshd 分别直接改主配置与
  写 `00-chsm.conf`）、复验 `still_bad=0`，达标 21/24，遗留 `SSH-001`/`MNT-001` 人工与 `KERN-001` 禁止。
  由此暴露并修复：`probe` 多行 os-release 解析、老 systemd `is-enabled` 把错误写到 stderr 导致
  `not-found` 识别失败、rpm 虚拟提供（`vim` 由 `vim-enhanced` 提供）误报缺失、`pwquality.conf` 全注释
  （`unset`）被判未知、root 账号接入时下发 `PermitRootLogin no` 的防锁死降级、`trust-host`
  多次扫描指纹不一致（ssh-keyscan 多密钥顺序不固定）。详见 `docs/09` §8。
- **真机复核（Ubuntu 22.04.5 LTS、openEuler 22.03 LTS-SP3，root 账号）**：`bp-hardened-linux`
  只读体检 15.0s / 14.1s；`bp-std-linux` 一键修复 15.3s / 8.0s 成功、复验 `still_bad=0`；
  `install_packages` 的 `apt-get` 路径（安装 `chrony`）与 `firewalld` 启用（openEuler，启用前已手工确认
  SSH 可达）首次真机通过；`00-chsm.conf` 与云镜像预置 `00-ctims.conf` 并存时确认先出现者生效
  （`sshd -T` 为 `passwordauthentication no`）。详见 `docs/09` §9。
- **真机复核（openSUSE Leap 16.0 / CentOS 6.8，root 账号）**：`suse` 族已纳入 57 条通用规则与
  `FW-001`/`FW-004`（openSUSE 默认 firewalld + AppArmor），`bp-hardened-linux` 59 条只读体检 18.0s；
  `bp-std-linux` 一键修复 5 项 12.2s 成功、复验 `still_bad=0`；openSUSE 的 `/etc/login.defs`
  默认不存在（读 vendor `/usr/etc/login.defs`，写入拷贝完整底稿），`/etc/security` 缺失也已适配。
  CentOS 6.8（OpenSSH 5.3、SysV init、无 `os-release`）59 条只读 11.3s，一键修复 5 项 8.4s 成功、
  复验 `still_bad=0`，`FW-001` 未装 firewalld 降级人工、`SYSCTL-014` 老内核无 Yama 显示未知。
  详见 `docs/09` §10。
- **真机复核（2026-12-22，Ubuntu 26.04.1，SSH 口令通道 + `sudo -n`，AST-20261222-0001）**：新增规则
  `ACCT-016`（`/root/.bashrc` 补 `HISTTIMEFORMAT`）、`ACCT-017`（`limits.conf` 补 6 行）、`SYSCTL-015/016`
  （`kernel.msgmax/msgmnb=65536`）、`SYSCTL-017/018`（禁用 IPv6）实测检出并由计划修复（6 项全部成功、复验
  `still_bad=0`，`/etc/sysctl.d/99-chsm.conf` 持久化正确）；`SSH-012` 正确检出端口 22 并标为人工处理（未改动 sshd 端口，
  管理通道保持可用）；高危端口规则实测（临时 systemd 服务监听 0.0.0.0:445）：L1 `bp-std-linux` 检出不合规并按计划自动
  停用对应 unit（`inactive/disabled`、445 关闭、复验 `still_bad=0`），L2 `bp-hardened-linux` 检出不合规为 `manual`、
  计划 changes=0、尝试修复被拒绝且服务保持 `active/enabled`（随后清理临时服务）。其后按用户要求将原 `MNT-001~003` 彻底移出规则包（`/etc/fstab` 不处理也不检测）。`ACCT-014/015` 仅适用于 RHEL/Kylin/openEuler（其中 ACCT-015 同时兼容 `pam_faillock.so` 与 `pam_tally2.so`，按目标机实际启用的模块检查与配置）
  （`/etc/pam.d/system-auth`），由 `FakePamSSH` 单测覆盖读取、替换参数保留原前缀、模块缺失拒绝写入；因当前无麒麟 V10 真机可达，
  尚未在麒麟真机实测这两条规则。
- **复验进度与 fail2ban 脚本（2026-12-22，Ubuntu 26.04.1，AST-20261222-0001）**：复验 66 项采集到 50 个进度点
  （`连接主机 → 读取状态 i/66 → 汇总`，约 34s），结束后进度返回 `running=false/percent=100`；目标机系统时间比实际慢约 6 天，
  `apt-get update` 报 `Release file ... is not valid yet`（退出码 100），内置 fail2ban 脚本按新逻辑忽略仓库时间校验重试后
  执行成功（`SR-20261222-0002`，fail2ban `active/enabled`，`sshd` jail 已生效）。

- **`disable_module`（写 `/etc/modprobe.d/chsm-disable.conf` 并 `modprobe -r`）尚未真机触发**：
  七台次目标机都没有已加载的无用文件系统模块（`MOD-001` 直接合规），目前仍只有单测与仿真覆盖。
- 真机未安装 `auditd` / `rsyslog` 时，`LOG-001` / `LOG-002`（`service_state=not-found`）在计划阶段
  降级为人工处理，不会被选入一键修复（避免执行器拒绝后整机回滚）；`/etc/audit/auditd.conf` 这类
  配置与目录都不存在的项标为 `missing-dir`，只提示不自动新建孤立配置。
- **标准映射边界**：`CHSM-HSB` 为本平台自研基线，规则与阈值由本平台维护并版本化；`等保 2.0 三级` 为
  条款级、`CIS Linux` 为章节级、`ISO/IEC 27001:2022 Annex A` 为控制项级人工对照映射，均不锁定第三方
  版本，不承诺与任何第三方控制台检查项或评分公式一致，也不构成测评 / 认证结论。
- 未覆盖：恶意代码防范（等保 8.1.4.5）、可信验证（8.1.4.6）、剩余信息保护等，需要终端
  EDR/防病毒或平台侧能力，不在本工具范围。
