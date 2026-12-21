# 真机联调记录（SSH 执行器）

状态：**已执行**（2026-12-14）。本文记录"平台在真实主机上到底能不能改对、改错能不能退回来"的验证过程。
它取代 `docs/07` §7 原先那条"未做真机联调"的声明，同时明确还**没**验证什么。

## 1. 验证环境

| 项 | 值 |
|---|---|
| 平台 | CHSM v1.0.0，`CHSM_EXECUTOR=ssh`，运行在 Windows 上（走系统 `ssh` 客户端） |
| 目标机 | Ubuntu 26.04.1 LTS，内核 7.0.0-42-generic，`192.168.x.x` |
| OpenSSH | 10.2p1-2ubuntu3.8（服务端） |
| 登录账号 | `<test-user>`（普通用户，sudo 组），**非 root** |
| 认证 | 公钥（`BatchMode=yes`），平台不保存口令 |
| 提权 | 资产 `privilege=sudo`，目标机配 NOPASSWD |
| 规则包 | `rp-2026.12.2`（18 条） |
| 蓝图 | `bp-std-linux` 2.1.0 / `bp-hardened-linux` 2.1.0 |

> 表中目标机地址与登录账号已脱敏（`192.168.x.x` / `<test-user>`），避免内网拓扑与运维账号进入版本库。

联调库留档：`var/evidence/chsm-real-machine-2026-12-14.db`——用 `VACUUM INTO` 生成的**一致性**快照
（直接 `cp` 主库文件会漏掉 WAL 里尚未 checkpoint 的提交，第一次就踩了这个坑），
内含真机资产、单据 `DO-20261214-0006/0007`、任务 `TASK-20261214-0006/0007` 与 95 条审计。

## 2. 验证矩阵

| # | 场景 | 预期 | 实际结果 |
|---|---|---|---|
| 1 | 指纹登记 | 拒绝盲连，登记后放行 | ✅ 3 个主机密钥登记，`StrictHostKeyChecking=yes` 下连上 |
| 2 | 连通性探测 | 识别发行版与架构 | ✅ 读到 Ubuntu 26.04.1 |
| 3 | 只读体检 | 18 条规则读到真实值 | ✅ 全部读到；`PermitRootLogin prohibit-password`、`ip_forward=1`、`/tmp` 缺 `noexec` 等与手工核对一致 |
| 4 | 非 root 直读 | 应失败并说清原因 | ✅ `sshd -T` Permission denied → 明确提示"读取生效配置需要 root，请启用 sudo" |
| 5 | 凭据用 sudo | 读到 shadow / 生效配置 | ✅ 空口令账户检查通过（`/etc/shadow` 需 root） |
| 6 | 计划生成 | 可跳过危险项，digest 随之变化 | ✅ 跳过 `SSH-001`/`SYSCTL-001`/`FW-001`/`SSH-002` 后只执行 `SSH-004` + `LOG-001`，digest `092f0dcd…` |
| 7 | 真实下发 | 改配置并**确认生效** | ✅ 写入 `/etc/ssh/sshd_config.d/00-chsm.conf`（600 root），`sshd -T` 回读 `clientaliveinterval 300` |
| 8 | 主配置不被污染 | 只写平台专属 drop-in | ✅ `/etc/ssh/sshd_config` 原样 |
| 9 | 管理通道 | reload 后仍可连 | ✅ `ssh` 服务 active，后续会话正常 |
| 10 | 复验 | 重读真实状态 | ✅ `still_bad=0`，6 项残留为人工项/未知项 |
| 11 | 真实失败 | 缺依赖时明确失败 | ✅ `auditd` 未安装 → "目标机未安装 auditd，请先安装" |
| 12 | 自动回滚 | 把已改项还原 | ✅ `MaxAuthTries` 4 → 6；drop-in 内容还原；备份留存 `/var/backups/chsm/etc_ssh_sshd_config.d_00-chsm.conf.SSH-004-*.bak` |
| 13 | 回滚不越界 | 不回退前一个任务的成果 | ✅ `ClientAliveInterval 300` 保留 |
| 14 | 提权缺失 | 不挂住、不静默降级 | ✅ 未配 NOPASSWD 时报"远端 sudo 需要口令"（`sudo -n` 立刻失败） |
| 15 | 权限边界 | 一线运维不能改兼容性结论 | ✅ 403「无权执行变更兼容性验证结论」 |

## 3. 联调中修掉的缺陷

真机把仿真环境永远盖不住的问题全暴露了出来，逐条修复见 `CHANGELOG` 的 `fix(executor)`：

1. `sshd` 重复项语义**搞反**：sshd 取首次出现的值（实测 `MaxAuthTries 3` 后跟 `7`，`sshd -T` 输出 3），
   而平台取"后者"、写"最后一条"——改了不生效却报成功。
2. Debian 系包检查恒失败：`-f=${Status}\n` 的 `\n` 是真实换行，被自身换行检查拒掉。
3. `chronyd` 返回 `alias` 被判未启用（实际 `chrony.service` 已启用）。
4. 未安装的服务（`telnet.socket: not-found`）被判"未停用"。
5. advisory 型检查在无数据时报"不合规"（编造结论），应报未知。
6. 服务未安装时仍尝试 `systemctl enable`，失败导致整机回滚并留下误导性结论。
7. 规则包校验自相矛盾：`MODES` 缺 `check`，导致入库的包无法再通过校验，新包切不上去。
8. 新增提权通道、规则包切换接口、兼容性结论权限收紧（见 `CHANGELOG` 的 Added/Changed）。

## 4. 仍未验证（不要当成已验证）

| 项 | 说明 |
|---|---|
| 发行版覆盖 | 只在 Ubuntu 26.04 验过。麒麟 V10、openEuler、CentOS 7、SUSE 未上机 |
| `dnf` 装包路径 | 只跑过 `apt-get`（`DEBIAN_FRONTEND=noninteractive`） |
| SELinux 开启场景 | 目标机为 AppArmor/未启用 SELinux，未验证策略拦截下的文本改写 |
| 非 systemd 系统 | 依赖 `systemctl`，老系统（SysV）不适用 |
| 并发/灰度 | 单机验证，多机并发与灰度首批未压测 |
| 断连恢复 | 未在真实网络抖动/中途断连下验证任务收敛 |

## 5. 复现步骤

```bash
# 1. 目标机准备（一次即可）
echo '<test-user> ALL=(root) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/90-chsm
sudo chmod 0440 /etc/sudoers.d/90-chsm && sudo visudo -c
# 撤销：sudo rm -f /etc/sudoers.d/90-chsm

# 2. 平台侧确认公钥免密可用（执行器不传 -i，走系统 ssh 配置）
ssh -o BatchMode=yes <test-user>@192.168.x.x 'id'
ssh -o BatchMode=yes <test-user>@192.168.x.x 'sudo -n true && echo ok'

# 3. 平台启动（真实通道）
CHSM_EXECUTOR=ssh CHSM_ADMIN_PASSWORD=<初始管理员口令> python run.py 8788

# 4. 纳管：新建主机 → 提权方式选 sudo → 登记指纹 → 测试连接
# 5. 实机核对无误后，由系统管理员把兼容性结论改为 verified
# 6. 建单 → 体检 → 生成计划 → 关掉有断连风险的项 → 提交 → 执行 → 复验
```

## 6. 对目标机造成的变更（可完全撤销）

| 变更 | 位置 | 撤销 |
|---|---|---|
| NOPASSWD 提权 | `/etc/sudoers.d/90-chsm` | `sudo rm -f /etc/sudoers.d/90-chsm` |
| SSH 空闲超时 | `/etc/ssh/sshd_config.d/00-chsm.conf`（平台写入） | 平台回滚，或直接删除该文件后 `sudo systemctl reload ssh` |
| 配置备份 | `/var/backups/chsm/*.bak` | 手动删除 |
| 平台主机指纹 | 目标机 `~/.ssh/known_hosts`（平台侧 `var/known_hosts/`） | 平台解除纳管即可 |

主配置 `/etc/ssh/sshd_config` **未被修改**。

## 7. 第二轮复测（2026-12-15，slim 分支）

同一台 Ubuntu 26.04.1 目标机、`CHSM_EXECUTOR=ssh`、普通账号 + `sudo -n`、`bp-std-linux`，按精简后的主流程
（选主机 → 体检 → 一键修复 → 复验 → 报告）跑通并计时：

| 步骤 | 耗时 | 结果 |
|---|---|---|
| 登记主机指纹（ssh-keyscan） | 0.2s | 3 个主机密钥登记成功 |
| 连通测试（probe） | 0.3s | 识别为 Ubuntu 26.04.1 |
| 一键体检（12 条适用于 debian 的规则） | 3.4s | 7 合规 / 1 自动 / 1 确认 / 2 人工 / 1 禁止 |
| 一键修复（确认项 + 自动项，含快照/校验/重载/探测） | 4.2s | 成功，2 项变更 |
| 复验 | 6.4s | `still_bad=0`，遗留 3 项为人工/禁止项 |
| 导出报告 JSON / Markdown | 0.15s | 正常 |

复测暴露并已修复的两个缺陷（详见 `CHANGELOG` 2026-12-15 段）：

1. **规则未按系统族过滤**：蓝图展开后 Ubuntu 也带上了 RHEL 专属的 `FW-001`（firewalld），
   被「一键修复」执行时因未安装 firewalld 失败，整机回滚（首次运行 5.2s 失败并回滚）。
   修复：`planner.precheck` 按 `os_family` 过滤规则。
2. **sysctl 回滚不还原持久化文件**：回滚后运行时 `ip_forward` 已恢复为 1，但
   `/etc/sysctl.d/99-chsm.conf` 仍留着 `ip_forward=0`，重启后会重新生效。
   修复：应用前备份持久化文件，回滚时还原或删除平台新建的文件（单测用内存假远端覆盖该路径；
   本轮未在真机上再次触发失败回滚来复验这一条）。

收尾：两次运行对目标机做的变更（`99-chsm.conf`、`00-chsm.conf` 的 `PermitRootLogin` 行、`ip_forward`）
已按备份恢复为复测前状态，SSH 登录与 `sudo -n` 正常。

## 8. 第三轮复测：RHEL 系两台真机（2026-12-16）

为覆盖非 Debian 系统族，新增两台公网主机，均为 `CHSM_EXECUTOR=ssh`、root 账号直接登录
（`privilege=none`，不依赖 sudo）：

| 主机 | 系统 | 关键差异 | 推荐蓝图 |
|---|---|---|---|
| `106.227.90.146` | CentOS Linux 8（hostname `ecm-7109-0001`，kernel 4.18） | systemd 239；无 `/etc/ssh/sshd_config.d`；无 `vim` 虚拟包；`pwquality.conf` 参数全注释 | `bp-hardened-linux`（`provider=idc` 按环境选择） |
| `106.227.89.110` | CTyunOS 4 25.07（hostname `ecm-7109`，kernel 6.6，`ID=ctyunos`） | `sshd_config.d` 已有云镜像预置 `00-ctims.conf`/`50-cloud-init.conf` | `bp-ctyun-linux`（当时厂商专用蓝图，已随去厂商化移除；等效 `bp-hardened-linux`） |

两台均登记资产：`os_family=rhel`、`compat=verified`、`credential_ref=root`、`privilege=none`
（CentOS 8 生命周期标 `eol`，CTyunOS 4 为 `supported`）。体检前先手工确认 `firewalld` 启动后
新连接仍可 SSH，再恢复原状交给平台执行。

| 步骤 | CentOS 8 | CTyunOS 4 |
|---|---|---|
| 信任主机指纹（两段式） | 成功（修复了多密钥顺序导致的指纹不一致） | 成功 |
| 只读体检 | `bp-hardened-linux` 12.1s：59 条适用，34 合规 / 17 变更（9 确认 + 8 自动）/ 6 人工 / 1 检查 / 1 禁止 | 等效厂商蓝图 13.3s：59 条适用，41 合规 / 10 变更（5 确认 + 5 自动）/ 6 人工 / 1 检查 / 1 禁止 |
| 一键修复 `bp-std-linux` | 首次在 `sshd -t` 步骤遇 `Connection reset`，任务失败并**完整回滚**；重试 10.5s 成功 | 8.0s 成功 |
| 复验 | 4.5s，`still_bad=0`，达标 21/24 | 5.2s，`still_bad=0`，达标 21/24 |
| 遗留 | `SSH-001`（人工）、`MNT-001`（人工）、`KERN-001`（禁止） | 同左 |

实测生效内容：`/etc/login.defs` `PASS_MAX_DAYS 90`（保留 Tab）；`pwquality.conf minlen = 8`；
sshd 生效 `passwordauthentication no`、`maxauthtries 4`、`x11forwarding no`（CentOS 8 无 drop-in
目录，直接改主配置；CTyunOS 4 写入 `/etc/ssh/sshd_config.d/00-chsm.conf`）；`firewalld` active +
enabled。CentOS 8 首次失败的回滚经核对：基线文件哈希全部与测试前一致；判断为公网瞬时连接重置，
非代码缺陷。

本轮暴露并修复的 6 个问题（`probe` 多行 os-release、systemd 239 `is-enabled` stderr、rpm 虚拟
提供、配置 `unset` 语义、root 账号 `PermitRootLogin no` 防锁死降级、`trust-host` 指纹排序）
见 `CHANGELOG` 与 `docs/10` §7。

收尾：两台 `/var/backups/chsm*` 已清理，临时验证公钥从 `/root/.ssh/authorized_keys` 移除（口令
登录仍正常），`/etc/login.defs` 与 `/etc/ssh/sshd_config` 的 md5 与测试前一致，`firewalld` 回到
inactive，平台侧临时 `known_hosts` 与 `~/.ssh/config` 条目已删除。

## 9. 第四轮复测：Ubuntu 22.04 与 openEuler 22.03（2026-12-16）

两台主机更换系统后复跑同一流程（`CHSM_EXECUTOR=ssh`、root 账号直接登录、`privilege=none`），
本轮**未暴露新代码缺陷**，一次通过：

| 主机 | 当前系统 | 只读体检 | 一键修复 `bp-std-linux` | 复验 |
|---|---|---|---|---|
| `106.227.90.146` | Ubuntu 22.04.5 LTS（systemd 249、OpenSSH 8.9p1，`sshd_config.d` 有 `00-ctims.conf`/`50-cloud-init.conf`） | `bp-hardened-linux` 59 条适用，15.0s：30 合规 / 17 变更（8 确认 + 9 自动）/ 9 人工 / 2 检查 / 1 禁止 | 6 项（ACCT-009/011、SSH-002/004/007、PKG-001），15.3s 成功 | 6.4s，`still_bad=0`，达标 19/24，遗留 5 项均为人工/禁止 |
| `106.227.89.110` | openEuler 22.03 LTS-SP3（systemd 249、OpenSSH 8.8p1、内核 5.10，`sshd_config.d` 有 `00-ctims.conf`，SELinux Disabled） | 等效厂商蓝图 58 条适用，14.1s：41 合规 / 10 变更（5 确认 + 5 自动）/ 5 人工 / 1 检查 / 1 禁止 | 4 项（ACCT-009、SSH-002、SSH-004、FW-001），8.0s 成功 | 5.1s，`still_bad=0`，达标 21/24，遗留 `SSH-001`/`MNT-001` 人工、`KERN-001` 禁止 |

实测生效与细节：

- Ubuntu 22.04：`00-chsm.conf` 字母序在 `00-ctims.conf` 之前，sshd 先出现者生效，`sshd -T`
  确认 `passwordauthentication no`、`maxauthtries 4`、`x11forwarding no`；`PASS_MAX_DAYS` 改为 90
  且保留原 Tab；**`PKG-001` 自动装包首次真机验证**：`apt-get install -y chrony` 成功
  （同时系统自带的 `systemd-timesyncd` 被 chrony 替代，这是 Ubuntu 包依赖行为，非工具改动）；
  `/etc/security/pwquality.conf` 原不存在，`set_config` 新建 `minlen = 8`。
- openEuler 22.03：`sshd -T` 确认 `passwordauthentication no`、`maxauthtries 4`；`PASS_MAX_DAYS 90`
  保留 Tab；`firewalld` 启用前先手工启动并验证新 SSH 连接仍可登录，再恢复交给平台执行，最终
  active+enabled，SSH 管理通道正常。
- openEuler 的 `/etc/shadow`、`/etc/gshadow` 权限为 `000`（比 640 更严），`file_permission` 的
  `no_more` 数值比较判为合规，读数显示为 `0`。
- `KERN-001` 两台均为 `unknown`（未安装 kernel 更新检查工具/无数据），按规则禁止自动处理。

收尾：两台均按备份恢复基线（`login.defs`、`sshd_config` md5 与测试前一致，`00-chsm.conf`、
新建的 `pwquality.conf` 已删，Ubuntu 卸载 chrony 并装回 `systemd-timesyncd`，openEuler `firewalld`
回到 inactive+disabled），`/var/backups/chsm` 与 `/root/.ssh/authorized_keys` 清理完毕，口令登录复核正常。

> 更正：§9 曾写「保留原 Tab 与 CRLF」。本轮查明该 CRLF 并非 Ubuntu 原文件所有，而是平台在
> Windows 上以文本模式向 `ssh` 传 stdin 时把 `\n` 翻成 `\r\n` 的缺陷（见 §10），已改为按 UTF-8
> 原始字节发送；本节表述随之更正为「保留原 Tab」。

## 10. 第五轮复测：openSUSE Leap 16.0 与 CentOS 6.8（2026-12-16）

再次重装后测试两台「新老两极」系统，都是 `CHSM_EXECUTOR=ssh`、root 直接登录：

| 主机 | 系统 | 家族 | 只读体检（`bp-hardened-linux`，59 条） | 一键修复 `bp-std-linux` | 复验 |
|---|---|---|---|---|---|
| `106.227.90.146` | openSUSE Leap 16.0（kernel 6.12、OpenSSH 10.0p2、systemd 249） | `suse` | 18.0s：38 合规 / 13 变更（8 确认 + 5 自动）/ 6 人工 / 1 检查 / 1 禁止 | 5 项（ACCT-009/011、SSH-002/004、FW-001），12.2s 成功 | 6.1s，`still_bad=0`，达标 21/24 |
| `106.227.89.110` | CentOS 6.8（kernel 2.6.32、OpenSSH 5.3p1、SysV init、无 `os-release`） | `rhel` | 11.3s：31 合规 / 18 变更（10 确认 + 8 自动）/ 6 人工 / 3 检查 / 1 禁止 | 5 项（ACCT-009/011、SSH-002/004/007），8.4s 成功 | 4.1s，`still_bad=0`，达标 20/24 |

本轮暴露并修复的问题（详见 `CHANGELOG`）：

1. **OpenSSH 5.3 老服务器连不上**：现代客户端默认禁用 `ssh-rsa` 主机密钥/用户签名，握手报
   `no matching host key type`。执行器参数追加 `HostKeyAlgorithms=+ssh-rsa`、
   `PubkeyAcceptedAlgorithms=+ssh-rsa`（`+` 只追加到末尾，新服务器仍优先 rsa-sha2/ed25519；
   主机身份仍由人工核对的 known_hosts 固定）。测试时给 CentOS 6 单独注入临时 RSA 公钥。
2. **openSUSE 16 无适用规则**：`suse` 不在任何规则 `applies_to` 内，计划被 blocker 拦下。
   规则包把 `suse` 纳入通用规则与 `FW-001`（firewalld）/`FW-004`（AppArmor），蓝图 `applies_to`
   同步；规则仍为 61 条。`bp-check-linux` 的 `applies_to` 去重。
3. **Windows 下 stdin 换行被翻成 CRLF**（真机首次写入后在 openSUSE 上 `chage` 报
   `configuration error - cannot parse PASS_WARN_AGE value: '7\n'`）：`_run` 用文本模式传 `input` 时
   Windows 会把 `\n` 转成 `\r\n`，写出的 `login.defs` / `pwquality.conf` / `sshd_config` 全带 CRLF。
   改为显式 UTF-8 字节发送；重跑后目标文件 `\r` 计数为 0，`chage -l` 正常显示 Maximum 90。
4. **openSUSE 16 的配置路径差异**：`/etc/login.defs` 默认不存在，shadow 读包自带的
   `/usr/etc/login.defs`；检查改为读取实际生效的 vendor 文件，写入时从 `/usr/etc/login.defs`
   拷贝 325 行完整底稿再改 `PASS_MAX_DAYS`，避免只写一行把其它默认值冲掉。`/etc/security` 目录
   也不存在（安全配置在 `/usr/etc/security`），但 libpwquality 编译路径仍是
   `/etc/security/pwquality.conf`：目录缺失但 `/usr/etc` 下有同名目录时按「缺配置」可补写，写入前
   `mkdir -p`。
5. **SysV 老系统（无 systemd）**：探测 `systemctl` 不存在时，`service_state` 走 `chkconfig --list`、
   `reload_service` 走 `service sshd reload`、启停服务走 `chkconfig on/off` + `service start/stop`、
   `firewall_state` 按 rpm/dpkg 判 `not-installed`；`probe` 在无 `/etc/os-release` 时回退读
   `/etc/redhat-release`；`install_packages` 无 `dnf` 回退 `yum`，`suse` 用 `zypper`；
   `timezone` 无 `timedatectl` 时读 `/etc/sysconfig/clock`，设置改 `ln -sf /etc/localtime`。
6. **`not-installed` 的防火墙启用项未降级**：CentOS 6 没装 firewalld，`FW-001`（confirm）仍进入
   一键修复会在执行时失败并整机回滚；`planner` 把 `not-installed` 与 `not-found` 一样降级为人工。
7. **远程命令退出码 255 被误报为 SSH 连接失败**：CentOS 6 上读 `kernel.yama.ptrace_scope`（内核 2.6.32
   无 Yama）时 sysctl 自己以 255 退出，`_fail_reason` 一律当 SSH 失败。只有 stderr 命中连接类错误才
   报 SSH 失败；sysctl 的 `unknown key` 记为未知状态（`check`，不自动修）。

实测生效：openSUSE 上 `/etc/login.defs` 325 行（Tab 保留、LF）、`chage` 显示最大 90 天，
`/etc/security/pwquality.conf` `minlen = 8`，`sshd -T` 为 `passwordauthentication no`/`maxauthtries 4`/
`x11forwarding no`，`firewalld` active+enabled；CentOS 6 上 `sshd -T` 同样生效，`service sshd reload`
成功，`/etc/security/pwquality.conf` 已建（注意 CentOS 6 默认 PAM 用 `pam_cracklib`，该文件实际
生效还需 `pam_pwquality`，规则 note 已说明），`FW-001` 显示 `not-installed` 人工项。CentOS 6 的
`ACCT-008` 报 `syslog` 账户 shell 为 `/bin/bash`（系统原始配置，仅检查项不自动修）。

收尾：两台恢复基线（openSUSE 删除 `/etc/login.defs`、`pwquality.conf`、`00-chsm.conf`，`firewalld`
回 inactive+disabled；CentOS 6 恢复 `login.defs`/`sshd_config` 备份，`sshd -T` 回到初始值），
`/var/backups/chsm` 与临时公钥已清理，两台口令登录复核正常。
