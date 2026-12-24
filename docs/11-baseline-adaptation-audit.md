# 基线加固 / 漏洞扫描 · 发行版适配审计与修补记录

> **状态**：审计与修复记录，**不是规范**；规范以 `docs/10-baseline-standards.md`、`CONSTRAINTS.md` 与规则包为准。
> 本文只整理既有审计原文（`audit_extract.txt` / `imagelist_extract.txt` / 2026-12-23 工作记忆）并标注各项现状，
> 不新增未经核实的结论；"已实测 / 未验证"逐项标注。最后更新：2026-12-24（第二轮复核修补）。

## 1. 输入与镜像来源

- 审计对象：天翼云 **南昌5**（`regionID=200000002527`）ECS 公共镜像清单，接口 `GET /v4/image/list`
  （`https://ctimage-global.ctapi.ctyun.cn`，`visibility=1`，字段 `osDistro / osVersion / osType / architecture / imageName`）。
  `GET /v3/systemImage/describe` 属于天翼云电脑（政企版），网关 `ecpc-global.ctapi.ctyun.cn` 对南昌5 返回
  `unknown region`，不能用于 ECS 公共镜像。
- 统计：共 **137 条**公共镜像（`visibility=public`、`status=active`、`imageClass=ECS`，分 3 页 50+50+37，按 `imageID` 去重）；
  `osType=linux` **122 条**，Windows Server 15 条排除；122 条去重后为 **104 个「发行版×版本×架构」**、**77 个「发行版×版本」**。
  `platform` 字段在该接口中全部返回 `null`，以 `osDistro + osVersion + architecture` 替代。
- **勘误**：原汇总写"14 个发行版族"是**计数错误**，表内实际 **13 个族**：AlmaLinux、Anolis、CentOS、CentOS Stream、
  CTyunOS、Debian、KylinOS、OpenCloudOS、Rocky Linux、Ubuntu、UnionTechOS、openEuler、openSUSE。
  各族镜像数 10+11+19+2+12+11+9+3+10+13+8+12+2 = **122**，可校验。

## 2. 系统族口径（`bp-hardened-linux` + `rp-2026.12.4`，当前 70 条）

| 族 | 归类 token（`ssh.py` `os_family_of`） | 命中/跳过（70 条） | 装包命令 | 关键差异 |
|---|---|---|---|---|
| rhel | rhel/centos/rocky/almalinux/fedora/oracle/ol/anolis/opencloudos/tencentos/hce/euleros/ctyunos | **68 / 2**：跳过 FW-002、FW-004 | dnf，失败回退 yum | ACCT-014/015、FW-001 适用 |
| debian | debian/ubuntu/linuxmint/raspbian/deepin/**uos** | **67 / 3**：跳过 ACCT-014、ACCT-015、FW-001 | `apt-get` | FW-002/FW-004 manual；**无 PAM 复杂度/锁定规则** |
| openeuler | openeuler* | **68 / 2**：跳过 FW-002、FW-004 | dnf→yum | ACCT-014/015、FW-001 适用 |
| kylin | kylin/neokylin/kylinsec | **68 / 2**：跳过 FW-002、FW-004 | dnf→yum | ACCT-014/015、FW-001 适用 |
| suse | opensuse*/sles/sled/suse | **67 / 3**：跳过 ACCT-014、ACCT-015、FW-002 | `zypper` | FW-001、FW-004 适用 |
| other | 未命中以上 token | **0 / 70**：不静默通过，`planner.precheck` 直接 blocker | — | — |

> 判定图例：**真机** = 有 `docs/09` 真机记录（均为 x86_64）；**代码** = 仅代码/单测支持；**待核实** = 实际 os-release 未确认。
> aarch64 镜像均无真机记录。

> **2026-12-24 基线调整**：按用户要求，`FW-003`（SELinux 强制模式）与 `LOG-004`（journald 日志持久化）已从规则包与蓝图移出，上表命中/跳过数已按 70 条重算（原 72 条口径见文末 §10）；`ACCT-007` 现将发行版默认 GID 0 系统账户（halt/operator/shutdown/sync）视为正常。

## 3. 发行版 / 版本适配矩阵（原文整理 + 准入现状）

第 ⑥ 列为本轮 P0-2 真机白名单（`assets.VERIFIED_WHITELIST`）下的实际初始兼容性结论；平台保存的 `os_version`
取自 `/etc/os-release` 的 `VERSION_ID`（无 os-release 时取 `redhat-release` 版本号）。

| 发行版 / 版本 | ① 映射族与依据 | ② 命中/跳过 | ③ 装包 / SSH drop-in | ④ 漏洞库映射与降级 | ⑤ 判定 | ⑥ P0-2 后初始兼容性 |
|---|---|---|---|---|---|---|
| AlmaLinux 8.10 | rhel（`almalinux`） | 70/2 | dnf；drop-in 自动 | almalinux 8 已收录 | 代码 | pending |
| AlmaLinux 9.4/9.5/9.6 | rhel（同上） | 70/2 | dnf；drop-in 自动 | almalinux 9 已收录 | 代码 | pending |
| AlmaLinux 10.0/10.1 | rhel（同上） | 70/2 | dnf；drop-in 自动 | almalinux 10 已收录 | 代码（10.x 新，未实测） | pending |
| Anolis 7.9 GA | rhel（`anolis`） | 70/2 | dnf→yum；drop-in 自动 | 未收录→dnf 通告降级 | 代码 | pending |
| Anolis 8.4 GA / 8.6 QU1 | rhel（同上） | 70/2 | dnf→yum；drop-in 自动 | 未收录→dnf 通告降级 | 代码 | pending |
| Anolis 8.9 GA / 8.10 GA（RHCK/ANCK） | rhel（同上） | 70/2 | dnf→yum；drop-in 自动 | 未收录→dnf 通告降级 | 代码 | pending |
| CentOS 6.8 | rhel（`centos`） | 70/2 | yum（无 dnf 回退）；主配置已实测 | rhel 6 已收录 | **真机**（`docs/09` §10） | **verified**（`os_name='CentOS'` 仅 6.8 放行） |
| CentOS 7.0/7.2/7.3/7.4/7.5/7.6/7.7/7.8/7.9 | rhel（`centos`） | 70/2 | dnf→yum；drop-in 自动 | rhel 7 已收录 | 代码（7.x 未上机） | pending |
| CentOS 8.0/8.1/8.2/8.4 | rhel（`centos`） | 70/2 | dnf；主配置（CentOS 8 无 drop-in 目录） | rhel 8 已收录 | **真机**（`docs/09` §8 记录"CentOS Linux 8"，未注明小版本） | **verified**（`NAME="CentOS Linux"`，按 8、8.x 放行） |
| CentOS Stream 8 | rhel（`centos`） | 70/2 | dnf；drop-in 自动 | 映射 rhel 8（风险见 P1-4） | 代码 | pending |
| CentOS Stream 9 | rhel（`centos`） | 70/2 | dnf；drop-in 自动 | 映射 rhel 9（同上） | 代码 | pending |
| CTyunOS 2.0.1 / 22.06 / 23.01 / 25.05 | rhel（`ctyunos`） | 70/2 | dnf；drop-in 自动 | 未收录→dnf 通告（23.01 已实测） | 代码（25.07 单独列） | pending（存量 verified 由迁移 v14 降回） |
| CTyunOS 25.07 | rhel（`ctyunos`） | 70/2 | dnf；drop-in 已实测 | 未收录→dnf 通告 | **真机**（`docs/09` §8） | **verified**（`VERSION_ID=4` 或 `25.07`） |
| Debian 9.0/10.0/11.1/12.7/12.8/12.12/13.1/13.3/13.4 | debian（`debian`） | 68/4 | apt-get；drop-in 自动 | Debian 9-13 已收录（库 meta） | 代码（Debian 全系未上机） | pending |
| KylinOS V10 SP1 / SP2 / SP3 / V10-SP3 | kylin（`kylin`） | 70/2 | dnf→yum；drop-in 自动 | 未收录→dnf 通告降级 | 代码；ACCT-014/015 未上机 | pending |
| KylinOS V11 | kylin（`kylin`） | 70/2 | dnf（V11 待核实）；drop-in 自动 | 未收录→dnf 通告降级 | 代码 / 待核实 | pending |
| OpenCloudOS 7.9 / 8.10 / 9.4 | rhel（`opencloudos`） | 70/2 | dnf→yum；drop-in 自动 | 未收录→dnf 通告降级 | 代码 | pending |
| Rocky Linux 8.10 | rhel（`rocky`） | 70/2 | dnf；drop-in 自动 | rocky 8 已收录 | 代码 | pending |
| Rocky Linux 9.0/9.4/9.5/9.6/9.7 | rhel（`rocky`） | 70/2 | dnf；drop-in 自动 | rocky 9 已收录 | 代码 | pending |
| Rocky Linux 10.0/10.1 | rhel（`rocky`） | 70/2 | dnf；drop-in 自动 | rocky 10 已收录 | 代码（10.x 未实测） | pending |
| Ubuntu 16.04 | debian（`ubuntu`） | 68/4 | apt-get；drop-in 自动 | 未收录→已降级（P1-1） | 代码 | pending |
| Ubuntu 18.04 | debian（`ubuntu`） | 68/4 | apt-get；drop-in 自动 | 未收录→已降级（P1-1） | 代码 | pending |
| Ubuntu 20.04 | debian（`ubuntu`） | 68/4 | apt-get；drop-in 自动 | ubuntu 20.04 已收录 | 代码 | pending |
| Ubuntu 22.04 | debian（`ubuntu`） | 68/4 | apt-get（chrony 实测）；drop-in 与 `00-ctims.conf` 共存已实测 | ubuntu 22.04 已收录 | **真机**（`docs/09` §9） | **verified** |
| Ubuntu 24.04 | debian（`ubuntu`） | 68/4 | apt-get；drop-in 自动 | ubuntu 24.04 已收录 | 代码 | pending |
| Ubuntu 26.04 | debian（`ubuntu`） | 68/4 | apt-get 实测；drop-in 实测 | ubuntu 26.04 已收录 | **真机**（`docs/09` §1/§7） | **verified** |
| UnionTechOS V20 1050u1e / 1060a / 1070a / 1070e | **待核实**：`ID=uos`→debian（`os_family_of` 中 `uos` 在 debian 分支且先于 rhel）；`ID=uniontech`+`ID_LIKE=rhel`→rhel；否则 other | 若 debian：68/4；若 rhel：70/2 | 若 debian→dpkg/apt（RPM 系统会错配）；实际包体系待核实 | 未收录→若为 rpm 且有 dnf 走 dnf 通告；否则降级提示 | **待核实（P0-1）** | pending |
| openEuler 20.03 SP4 | openeuler（`openeuler*`） | 69/3 | dnf；drop-in 自动 | openEuler 20.03-SP4 已收录 | 代码 | pending |
| openEuler 22.03（x86 镜像名含 SP3）/ 22.03 SP3 | openeuler（`openeuler`） | 69/3 | dnf；drop-in 已实测 | openEuler 22.03-SP3 已收录 | **真机**（`docs/09` §9 "22.03 LTS-SP3"；元数据标 22.03 的 x86_64 镜像是否同一 SP3 待确认） | **verified**（按主版本 22.03） |
| openEuler 22.03 SP2 | openeuler（`openeuler`） | 69/3 | dnf；drop-in 自动 | openEuler 22.03-SP2 已收录 | 代码 | **verified（已知过宽：`VERSION_ID` 同为 22.03，SP 未区分）** |
| openEuler 22.03 SP4 | openeuler（`openeuler`） | 69/3 | dnf；drop-in 自动 | openEuler 22.03-SP4 已收录 | 代码 | **verified（同上）** |
| openEuler 24.03 SP1 / SP3 / SP4 | openeuler（`openeuler`） | 69/3 | dnf（24.03 新，待核实）；drop-in 自动 | 24.03-SP1/SP3/SP4 已收录 | 代码 | pending |
| openSUSE 15.6 | suse（`opensuse-leap`） | 68/4 | zypper；drop-in 自动 | opensuse 15.6 已收录 | 代码 | pending |
| openSUSE 16.0 | suse（`opensuse-leap`） | 68/4 | zypper（未触发）；drop-in 与 `/usr/etc/login.defs` 适配已实测 | opensuse 16.0 已收录 | **真机**（`docs/09` §10） | **verified** |

**待核实项**：① UnionTechOS 实际 `ID` / `ID_LIKE` 与包体系（P0-1）；② openEuler 元数据标 `22.03` 的 x86_64 镜像
（`openEuler-22.03_SP3-x86_64`）与 `22.03 SP3` 是否同一镜像；③ KylinOS V11 的包管理器；④ openEuler 24.03 包管理器；
⑤ UEFI / vGPU / TESLA 驱动镜像是否纳入加固适配范围；⑥ `KylinOS V10 SP3` 与 `V10-SP3`（仅 GPU 镜像，`osDistro` 写法不同）是否合并。

## 4. P0 / P1 差距清单与逐条现状

### P0（修复前不建议在这些系统上执行 L1/L2 变更）

| 编号 | 原始问题 | 现状（2026-12-24） |
|---|---|---|
| P0-1 | UnionTechOS 族归属待核实；若 `ID=uos` 会被确定性地归入 debian，套用 68 条并用 `dpkg-query`/`apt-get`，RPM 体系可能读失败/装包失败 | **未修 / 待核实**：需南昌5 UOS 镜像的实际 `/etc/os-release` 与 `rpm/dnf/apt-get` 可用性；当前 UOS 不在白名单 → `pending`，只允许只读体检蓝图，不会进入 L1/L2 变更 |
| P0-2 | 兼容性"已实机验证"按系统族一刀切（`VERIFIED_FAMILIES`），Debian/Kylin/Rocky/Alma/Anolis/OpenCloudOS/UOS 等首次纳管即可跑 L1/L2 | **已修**：`assets.py` 改为 `VERIFIED_WHITELIST`（发行版+版本+架构，8 条覆盖 `docs/09` 7 套 x86_64 系统），其余 pending；`recommend` 给 `bp-check-linux`，`planner.precheck` 隔离（`planner.py:146-147`）；**存量 `compat='verified'` 资产由迁移 v14（`core/db.py`）按同一白名单语义降回 pending** |

### P1（覆盖缺口或验证声明不实）

| 编号 | 原始问题 | 现状（2026-12-24） |
|---|---|---|
| P1-1 | Ubuntu 16.04/18.04 漏洞库未覆盖，却显示"发行版修复版本库" | **已修**：`vulnver.SUPPORTED_SERIES` + `synced_release_supported` 双重校验（静态白名单 + 同步库 `meta.distros`）；`vulnscan._host_scope` 降级为"已同步库未收录，仅检查端口"并列出已覆盖 series；`evaluate_synced` 不参与匹配。本轮追加 `synced_release_key` 版本归一（Alpine 3.19.1→3.19、Ubuntu 24.04.1→24.04、Debian 12.7→12），修复 Alpine 3.19.x 被误降级 |
| P1-2 | Debian/Ubuntu/SUSE 缺 PAM 生效链路规则（ACCT-014/015 仅 rhel/openeuler/kylin）；`set_pam_policy` 不同步 `password-auth` | **部分修复**：代码侧已修（`set_pam_policy` 同步存在且已引用同模块的 `password-auth`；`rollback_ref` 为 `{路径: 备份}` JSON 映射并兼容旧单路径；sibling 读取失败先中止、恢复失败如实报告；备份改 `cp -aL`）；**规则包侧未修**：`applies_to` 扩围与 Debian/Ubuntu/SUSE PAM 路径映射（`common-password`/`common-auth` 等）仍待南昌5真机采集验证，规则包 `rp-2026.12.4` 未改 |
| P1-3 | 多条修复路径仅单测/仿真，无真机记录（dnf/zypper 装包、ACCT-014/015、`disable_module`、Debian/Kylin/Rocky/Alma/Anolis/OpenCloudOS/UOS 及 aarch64） | **保留为已知缺口**（见 `CONSTRAINTS.md`、`docs/10` §7、`docs/09` §4）；未真机验证路径不删除、不声称已验 |
| P1-4 | CentOS / CentOS Stream 映射 RHEL 同步库存在版本语义差风险 | **已做风险标注，未改映射**：`vulnver.CENTOS_STREAM_RISK_NOTE` / `centos_stream_risk`；`vulnscan._host_scope` 的比对基线（含版本号缺失分支）与同步库命中项 `note` 标注误报/漏报风险；`host_target` 映射保持 `centos→rhel` 不变 |
| P1-5 | 不适用规则被静默过滤，报告不可见 | **已修**：`planner.split_rules_for_asset` / `_not_applicable_payload`，`precheck` 每台主机输出 `not_applicable={count,codes}`，`build_plan` 透传；`reports` 主机清单新增"不适用规则数"列，变更明细逐台列出条数与编号；旧计划缺该字段时报告写"未记录"而非 0 条 |

## 5. 复核修补记录（第二轮）

| 裁决项 | 修复内容 | 位置 |
|---|---|---|
| C1 | 审计矩阵/清单落盘为本文件（含统计勘误：实际 13 个发行版族，镜像数合计 122） | `docs/11-baseline-adaptation-audit.md` |
| C2 | 迁移 v14：存量 `compat='verified'` 但不在真机白名单的资产降回 `pending`（纯 SQL，语义对齐 `assets._initial_compat`） | `backend/app/core/db.py`（MIGRATIONS v14） |
| C5 / C6 | 新增 `vulnver.synced_release_key`（alpine/ubuntu `^\d+\.\d+`、debian `^\d+`、其它原样）；`synced_release_supported` 与 `evaluate_synced` 索引查询使用归一后的 series；`host_target` 不变；单测绑定 `SUPPORTED_SERIES["ubuntu"] == vulnsync.UBUNTU_SERIES` | `backend/app/services/vulnver.py`、`vulnscan.py` |
| C7 | `_backup_file` 的 `cp -a` 改为 `cp -aL`（符号链接备份被指向的目标内容）；**未在真机符号链接环境复现** | `backend/app/executors/ssh.py` |
| C8 | 报告新增 `_na_info` / `_na_cell` / `_na_line`：旧计划缺 `not_applicable` 键写"未记录（旧计划缺少 not_applicable 字段）"，显式 0 条仍写 0 | `backend/app/services/reports.py` |
| C9 | `set_pam_policy`：先 `test -e password-auth`，存在但 `cat` 失败在任何写入前中止；写入/回读失败后的恢复逐文件检查返回码，失败时列出"恢复失败：路径"，不声称已恢复 | `backend/app/executors/ssh.py` |
| C11 | `parse_os_release` 保留 `name`；`centos_stream_risk` 的标记纳入 `name`；`_host_scope` 的 `not distro or not rel` 提前返回分支同样追加风险提示 | `vulnver.py`、`vulnscan.py` |
| C3 / C15 / C17 | `docs/10` ACCT-014 行补 `password-auth` 同步说明；`CHANGELOG` P1-2 标题/正文"映射回滚"改为"多文件回滚（`rollback_ref` 为 路径→备份 的 JSON 映射，并兼容旧单路径）"；`CONSTRAINTS.md` 补 PAM 托管工具覆盖、openEuler SP 过宽、v14 存量回填、`cp -aL` 未真机验证等缺口 | `docs/10`、`CHANGELOG.md`、`CONSTRAINTS.md` |

## 6. 仍存疑 / 未验证

1. **openEuler 22.03 SP 放行过宽**：白名单按主版本 `22.03` 放行，`VERSION_ID` 同为 `22.03` 的 SP1/SP2/SP4 与真机 SP3 不可区分（真机仅 `docs/09` §9 的 SP3）；属已记录缺口，待按镜像实际 `VERSION` 字段区分。
2. **PAM 符号链接场景未真机复现**：`cp -aL` 仅做了逻辑修正与命令断言；本机无法创建符号链接环境，RHEL 系 `/etc/pam.d/system-auth` / `password-auth` 为 authselect 符号链接时的备份/恢复未实机验证。
3. **PAM 托管工具覆盖风险**：RHEL 系 `authselect`、Ubuntu `pam-auth-update`、SUSE `pam-config` 可能覆盖平台直接写回的 PAM 文件；待南昌5真机采集验证。
4. **PAM 括号 control 解析限制**：`parse_pam_options` / `pam_set_line` 按空白切分 token，`[default=die]` 这类带空格的括号 control 会被拆成多个 token；当前规则只针对 `password ... pam_pwquality.so` 单行控制，未做通用解析（记为已知限制）。
5. **vulnsync 单 series 失败**：同步循环中某个 Ubuntu series 失败会中断后续源（已记录，待后续修复）。
6. **UnionTechOS 族归属**：P0-1 未修，需真机 `/etc/os-release` 与包体系信息。
7. **authselect 之外**：`set_pam_policy` 只同步 `password-auth` sibling；`system-auth-ac` / `password-auth-ac` 等在 authselect 生效时可能被重生成，待真机验证。

## 7. 验证方式（可复跑）

- `python tests/test_units.py`（含白名单 8 条、pending 准入、迁移 v14 逐行回填、Alpine series 归一、CentOS Stream 标记、
  报告不适用规则三种情况、PAM 双文件同步/回滚/备份命令/读取失败/恢复失败断言）
- `python tests/api_flow.py`（pending 主机指定 L2 被隔离、只读体检蓝图可执行；报告列出不适用条数与编号）
- `python tests/regression.py --full`（静态契约 63 项 + 串跑以上两套并核对文档计数）

## 8. 第三轮用户实测修复：漏洞库落地与页面精简（2026-12-24）

本节只记录本机实测到的数据与改动，不含推断。

| 项 | 落地 / 实测结果 | 位置 |
|---|---|---|
| 系统漏洞同步库（本实例） | `var/vuln/vuln-db.jsonl.gz` 24,944,823 字节（23.8 MB），`vulnscan.load_synced_meta()` 读到 `db_version=v2026.12.16`、`records=652,489`、`distros` 8 个（almalinux / alpine / debian / openeuler / opensuse / rhel / rocky / ubuntu，合计 79 个版本系列）；`db_info()["mode"] == "synced"`。沿用既有同步产物，**未重跑**全量同步 | `var/vuln/`（数据目录，不入库） |
| 系统漏洞可命中（Ubuntu 26.04 样例事实） | 6 个包（openssh-server `1:10.0p1-1ubuntu1`、openssl / libssl3t64 `3.5.1-1ubuntu1`、curl `8.18.0-1ubuntu1`、sudo `1.9.17p2-1ubuntu1`、libpam0g `1.7.0-5ubuntu1`）命中 150 条（高危 44 / 中危 95 / 低危 11）；已装 = 修复版本 0 条；Ubuntu 18.04 0 条且基线为「已同步库未收录，仅检查端口」 | `vulnscan.evaluate_facts` / `_host_scope` |
| 应用漏洞库（本实例） | `var/appvuln/app-vuln-db.json.gz` 551,833 字节，57 个产品 / 8,988 条 CVE（原 24 产品 / 4,669 条 / 280,669 字节） | `var/appvuln/` |
| 应用漏洞库扩容 | `library_products` 24 → 57（+33 个产品，均先经 NVD API 2.0 `virtualMatchString` 实测 `totalResults > 0`；`kong` 实测 0 条未收录）；增量同步 `appvulnsync.sync(products=[...33])` 耗时 241.2 s，`failed={}`，逐产品 CVE 数：vsftpd 2、proftpd 33、pure-ftpd 11、sendmail 33、gunicorn 1、uvicorn 2、werkzeug 14、envoy 127、tengine 1、bind 193、samba 214、dnsmasq 39、haproxy 36、squid 111、kafka 17、zookeeper 16、nacos 5、minio 23、weblogic 364、wildfly 18、struts 107、phpmyadmin 277、wordpress 353、drupal 277、gitlab 1570、gitea 81、grafana 104、keycloak 5、traefik 84、solr 47、couchdb 20、activemq 75、openldap 59 | `rules/appvuln/app-vuln.json`、`appvulnsync.py` |
| OSV 生态实测（系统库扩源评估） | `HEAD https://osv-vulnerabilities.storage.googleapis.com/<Eco>/all.zip`：SUSE 200（53.7 MB）、Mageia 200（6.6 MB）、Wolfi 200（340 MB）、Chainguard 200（1.36 GB）、Ubuntu 200（975 MB）、Azure Linux 在 `ecosystems.txt` 中；Photon OS / Amazon Linux / Fedora / Oracle Linux / Gentoo / Arch Linux / Deepin / Kylin / OpenWrt / Anolis OS / CTyunOS / UOS 均 404。因 `host_target` / `DISTRO_LABEL` 未映射 SUSE、Mageia 等，Ubuntu 已由 Canonical OVAL 覆盖，本轮**不并入**，列为后续 | `vulnsync.py`（未改） |
| 内置基础规则库措辞 | `rules/vulnerability/vuln-db.json` 的 `notes` 改为「内置基础规则库…覆盖有限；命中项属于疑似，需人工复核」；未新增条目（数值版本解析无法准确表达 patch 级边界，且同步库已落地） | `rules/vulnerability/vuln-db.json` |
| 页面精简与美观 | 系统 / 应用两页共用 `.vuln-lib` 状态条 + `.vuln-stat` 统计栅格 + `<details>` 折叠（覆盖明细 / 内置条目 / 覆盖产品 / 边界说明）；删除整段 notes banner、第二条 warn banner、info banner 与标签墙；0 命中分支按同步库 / 未收录 / 仓库通告 / 内置基础规则分别说明；底部说明压缩为一行 + 折叠详情；`index.html` 资源版本 `?v=20261224a` | `frontend/assets/app.js`、`style.css`、`index.html` |
| 回归 | 单测 426/0（原 411，新增 15 条）、端到端 151/0、`regression.py --full` 70/0（静态契约 63 未减） | `tests/test_units.py` |

**本节未验证 / 未做**：① 未重跑系统库全量同步，也未在真机上重新执行 `/api/v1/vuln/scan`（禁止连接真实主机；同步模式命中由 `evaluate_synced` + 既有 `api_flow` 临时实例用例覆盖）；② 新增应用库产品中 bind / samba / dnsmasq / haproxy / squid / kafka / zookeeper / nacos / minio / weblogic / wildfly / struts / phpmyadmin / wordpress / drupal / gitlab / gitea / grafana / keycloak / traefik / solr / couchdb / activemq / openldap 暂不在 `netprobe` 指纹识别范围内，扫描不会命中这些产品；③ vsftpd / gunicorn / tengine 等旧 CVE 的 NVD 区间为精确版本，常规版本可能 0 命中；④ 未做真实浏览器截图验收，仅 `node --check` 语法检查与静态契约。

## 9. 第三轮复核修补：NVD 解析误报 / 增量同步保留旧记录 / 0 命中口径（2026-12-24）

> §8 中「应用库 57 产品 / 8,988 条 / 551,833 字节」是第一轮增量同步的结果，已被本节全量重同步（8,853 条 / 542,343 字节）取代；§8 其余数据（系统同步库、页面精简）未变。

### 9.1 NVD 解析修复（`backend/app/services/appvulnsync.py`）

- **无界区间丢弃**：`_range_from_match` 对 criteria 版本为 `*` / `-` 且无 `versionStart*` / `versionEnd*` 的 cpeMatch 返回 `None`，不再生成 `["", true, "", true]`（旧逻辑会让 openssh `*` 等历史条目命中任意新版本）；带起止版本的 `*` 区间照常解析。
- **平台限定（AND）保守跳过**：`parse_nvd_records` 按 NVD operator 语义处理——`configurations[].operator=AND` 且存在含 OS / 硬件（非 application CPE，vulnerable 真 / 假均计）的节点，或 `nodes[].operator=AND` 内同时含目标产品与平台 / 其它应用条件 → 跳过该配置；`OR` 节点 / `OR` 配置下的平台节点只是并列可选匹配项，不构成平台限定（不误杀）；既有「其它应用 AND / 多目标产品节点跳过」保持不变。
- **全量重同步（本实例）**：`appvulnsync.sync()` 57 个产品 / 61 个 CPE，耗时 **514.7 s**，`failed={}`，`generated_at=2026-12-24T07:40:02Z`；库为 **57 产品 / 8,853 条 CVE**（原 8,988，减少 135 条；57 个产品均有记录），`var/appvuln/app-vuln-db.json.gz` **542,343 字节**（原 551,833），库内含无界区间的记录 **0 条**（原 46 条记录含无界区间）。
- **回放 `ASCAN-20261224-0001` 的 `open_ports`**（22 OpenSSH 10.2p1 / 80 nginx 1.28.3 / 6379 Redis 8.0.5，`appvuln.evaluate_probe` + 新库）：**42 → 31** 条 findings（端口 22：34 → 25 条 appcve；端口 80：1 条 `APPCFG-HTTP-HEADERS-80` 不变；端口 6379：7 → 5 条 = `APP-EXPOSE-6379`、`APP-UNAUTH-REDIS` + 3 条 redis appcve）。减少的 11 条：`CVE-2008-3844`、`CVE-2007-2768`、`CVE-2014-9278`、`CVE-2023-51767`、`CVE-2026-3497`、`CVE-2022-0543`（要求不再命中的 6 条，已不在新库记录中）＋ `CVE-2022-3734`（redis `-` + Windows 平台 AND）、`CVE-2026-55653/55654/55655`（openssh `-` 与 Red Hat 产品 / OS 同处一个 OR 节点）、`CVE-2026-123158`（openssh <10.6 AND Alpine Linux <3.24.4，平台限定）；新增 0 条。
- **剩余 31 条摘要**：25 条 OpenSSH appcve 均为 NVD 上游有界区间——before 10.3（CVE-2026-35385/35386/35387/35388/35414）、before 10.4（CVE-2026-59995~60002）、before 10.5（CVE-2026-73281/73282/73283）、before 10.6（CVE-2026-106552/106553/106555/106582~106587）；3 条 Redis appcve（CVE-2026-23479 / 23631 / 25243，上游修复提示 8.6.3）；1 条 HTTP 安全响应头配置项；2 条 Redis 暴露 / 未授权项。仍为「上游版本区间、未考虑发行版回移植补丁」的疑似项，需人工复核。

### 9.2 增量同步保留失败产品旧记录

- `sync(products=[...])` 合并旧库时不再跳过「已选中但本次失败（未进入 `final_records`）」的产品：仅 `prod in final_records` 才跳过，其余旧记录（含 `products` 元数据）原样保留；成功产品照常覆盖，全部失败仍抛错且不写文件。
- 单测（mock fetch）：先全量同步 57 产品（openssh 2 条、nginx 1 条、其余 0 条），再增量同步 openssh（成功 1 条）+ nginx（抛错），断言 `nginx` 旧记录 `CVE-2099-0101` 仍在、`openssh` 更新为 `CVE-2099-0002`、`product_count=57`、`record_count=2`、新库可被 `appvuln.load_library()` 读取。

### 9.3 0 命中头部标签、文案动态化与可探测范围

- `frontend/assets/app.js` 新增两个纯函数（`@pure:vuln-zero` 区块）：`vulnZeroHeadTag(v, h)`——仓库安全通告或「同步库模式且发行版已收录」→ `无命中`（info），未同步（内置基础规则库）或「已同步库未收录」→ `未比对`（`sev medium`）；`appZeroState(meta, h)`——NVD 应用漏洞库已同步 → 标签 `无命中`（info）/ banner `ok`；未同步 → 标签 `未比对`（medium）/ banner `warn`（文案：已扫描端口、未发现高危暴露项；NVD 应用漏洞库未同步，版本漏洞仅比对内置 N 条规则，覆盖有限）。
- 未同步文案动态化：系统页 `libLine` 写实际 `db.cve_count` 条 CVE 特征 + `db.port_count` 条端口规则；应用页 `libLine` 写实际 `meta.rule_count` 条版本规则。
- 应用库覆盖与可探测范围如实：`netprobe.RECOGNIZED_PRODUCTS`（31 个产品 id，含不在库内的 kestrel）登记引擎实际会写入 `product` 的识别结果；`appscan.meta()` 新增 `library_detectable_products` / `library_detectable_count`；57 个 NVD 映射产品中引擎当前可自动识别 **30** 个（openssh、dropbear、nginx、openresty、tengine、apache、tomcat、iis、lighttpd、caddy、jetty、gunicorn、uvicorn、werkzeug、envoy、php、jenkins、docker、elasticsearch、vsftpd、proftpd、pure-ftpd、postfix、exim、sendmail、opensmtpd、mysql、mariadb、redis、memcached），其余 **27** 个（bind、samba、dnsmasq、haproxy、squid、kafka、zookeeper、nacos、minio、weblogic、wildfly、struts、phpmyadmin、wordpress、drupal、gitlab、gitea、grafana、keycloak、traefik、solr、couchdb、activemq、openldap、postgresql、mongodb、rabbitmq）仅同步 NVD 记录、本轮未扩展指纹，不会产生对应命中。应用页「覆盖产品」折叠区与 `docs/10` §7 已写明。
- 资源版本 `frontend/index.html` 由 `?v=20261224a` 升为 `?v=20261224b`。

### 9.4 库交付可追溯与重建

| 库 | 文件（`var/` 已被 `.gitignore` 第 57 行忽略，不入库） | 大小 | 记录 / 产品 | 版本 / 生成时间 | sha256 |
|---|---|---|---|---|---|
| 系统发行版同步库 | `var/vuln/vuln-db.jsonl.gz` | 24,944,823 字节 | 652,489 条 / 8 个发行版、79 个版本系列 | `chsm-vulndb` v2，`db_version=v2026.12.16`，`built_at=2026-12-16T03:49:59Z` | `abf6108925466debeb46f5cbbea1a348d01d0ef6b4b9bb329e620773b67f644a` |
| 应用漏洞库 | `var/appvuln/app-vuln-db.json.gz` | 542,343 字节 | 8,853 条 / 57 个产品 | `chsm-appvulndb` v1，`generated_at=2026-12-24T07:40:02Z`（NVD API 2.0） | `82225dd09c4e931cfeeb8ea3c87736927d73fd4232abfded8bb01ad7d0882a19` |

重建方式（重装 / 换机后 `var/` 为空时）：

- 系统库：`python tools/vuln_sync.py`（在线从 OSV.dev / Canonical OVAL 生成 `var/vuln/vuln-db.jsonl.gz`）或 `python tools/vuln_sync.py --from-dir <缓存目录>`（用本地已下载原始文件）；`python tools/vuln_sync.py --list` 查看源。重建后 sha256 随上游更新而变化，上表为本实例 2026-12-24 的值。
- 应用库：管理员在「漏洞扫描 → 应用漏洞」点「同步应用漏洞库」（`POST /api/v1/appscan/sync`，约 8~10 分钟），或命令行 `python -c "import sys; sys.path.insert(0,'backend'); from app.services import appvulnsync; r=appvulnsync.sync(); print(r['product_count'], r['record_count'], r['failed'])"`（本实例实测 514.7 s / 57 产品 / 8,853 条 / `failed={}`）。未同步时应用页与扫描回退内置 6 条版本规则 + 29 条端口 + 4 类未授权规则。

### 9.5 测试与回归

- 新增 13 条单测（原 426 → **439**；其中 1 条为 UI 微调补的统计卡栅格断言）：NVD 解析 3 条（`*`/`-` 无界区间丢弃；OS 平台 AND 配置级 / 节点级跳过且 OR 不误杀；正常 versionStartIncluding/versionEndExcluding 区间）；同步 2 条（全量 mock 同步 57 产品；增量失败保留旧记录）；探测引擎可识别产品实测 1 条（合成横幅 / 响应经 `netprobe` 真实解析得到 31 个产品）；`appscan.meta()` 可识别 30 / 57 与 27 个未识别 1 条；前端 5 条（动态未同步文案、覆盖产品说明、系统页 0 命中标签、应用页 0 命中状态、头部标签改调纯函数）。其中前端 0 命中 2 条通过 `node` 执行 `app.js` 的 `@pure:vuln-zero` 区块验证真实返回值（无 node 时判失败）。同时更新 3 条旧断言：NVD 解析（`CVE-2099-0006` 无界不再收录、新增平台限定样本）、10.2p1 命中集合、部分同步失败（失败产品现保留在 `products` 中，新增断言核对旧记录）。
- 三套回归：`tests/test_units.py` **439/0**、`tests/api_flow.py` **151/0**、`tests/regression.py --full` **70/0**（静态契约 63 未减）；`node --check frontend/assets/app.js` 通过。
- **UI 栅格微调（主会话 800px 截图复核）**：`.vuln-lib-stats` 列宽 `minmax(128px, 1fr)` → `minmax(118px, 1fr)`（800px 视口可用宽约 654px，5 卡需 5×118+4×8=622px 正好一行；≤600px 仍 2 列）；系统页「覆盖范围」改为 `8 个发行版 / 79 个系列`（`<span class="nw">` 段内不折行，只在 ` / ` 处换行）；应用页统计卡 6 → 5（去掉「更新时间」卡，改为 `libLine` 末尾 `· 更新于 2026-12-24 07:40`，无值不显示），「覆盖产品」卡显示 `57 个已同步 · 30 个可识别`（`meta.library_detectable_count`，缺省回退 `library_detectable_products.length`）；`index.html` 资源版本 `?v=20261224c`。

**本节未验证 / 未做**：① 未连真实主机重扫，回放基于 `var/chsm.db` 中 `ASCAN-20261224-0001` 已存的 `open_ports`；② 剩余 25 条 OpenSSH / 3 条 Redis 命中未逐条对照 Ubuntu 安全通告核实回移植情况（属「疑似」，需人工复核）；③ 应用库全量重同步依赖 NVD 在线接口，NVD 数据后续更新会使记录数与 sha256 变化；④ 27 个暂不可识别产品未扩展 `netprobe` 指纹（本轮明确不做）；⑤ 未做真实浏览器截图验收。

## 10. 2026-12-24 基线调整：GID 0 默认账户与移出两条检查项

- **ACCT-007（GID 0 账户唯一）**：`backend/app/executors/ssh.py` 新增 `GID0_STD_ACCOUNTS = {root, halt, operator, shutdown, sync}` 与 `parse_gid0_accounts()`；`/etc/passwd` 主组 GID 0 的默认系统账户视为正常，只报出额外账户；`/etc/group` 中 GID 0 的组仍只允许 root。正常 Ubuntu/Debian/CentOS 主机不再出现「GID 0 账户：halt,operator,root,shutdown,sync」误报；存在额外账户（如 `ops2`、`backdoor`）或额外 GID 0 组时仍判不合规。
- **移出 FW-003 / LOG-004**：`rules/packs/rp-2026.12.4/rules.json` 由 72 条减至 70 条（L1 仍 32 条，L2 与只读核查 70 条），`bp-hardened-linux` 同步删除这两个编号；`scripts/build_baseline_pack.py` 已同步删除对应规则定义与 ISO 映射，重新生成结果与仓库一致。规则库、蓝图与后续体检报告不再包含 SELinux 强制模式、journald 日志持久化两项（历史体检记录中的旧快照保持原样）。
- **影响**：各系统族适用条数 rhel 68/2、debian 67/3、openeuler 68/2、kylin 68/2、suse 67/3；执行模式 manual 8 → 6，其余不变（auto 32 / confirm 24 / check 7 / forbidden 1）。
- **应用漏洞探测回退（同日）**：业务私网 IP 扫描全部端口 filtered（无响应）且资产另登记了不同的合法管理 IP 时，`appscan.scan` 自动用管理 IP 重试一次；成功则结果 `target_ip` 改为管理 IP、`target_source=管理 IP（业务私网 IP 无响应回退）`、`fallback_from=原业务 IP`；两者均无响应时保留业务 IP 结果并记录 `fallback_tried_ip`。前端在结果卡片提示回退来源；单测新增 3 条（回退目标纯函数、成功回退、均无响应）。
- **测试**：`test_units.py` 新增 4 条（默认 GID 0 账户合规、混有默认账户时识别额外账户、额外 GID 0 组不合规、规则包不含 FW-003/LOG-004）；`api_flow.py` 规则库断言改为 70 条且不含这两个编号。三套回归实测：`test_units.py` **446/0**、`api_flow.py` **151/0**、`regression.py --full` **70/0**（静态契约 63 未减）。
