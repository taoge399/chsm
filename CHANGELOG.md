# Changelog

本文件面向使用者，按影响策展，分组使用 Added / Changed / Fixed / Deprecated / Removed / Security，最新在上。它不是 `git log` 的导出。

版本遵循 SemVer，来源为签名 tag；格式参考 Keep a Changelog。

## [fail2ban 内置脚本：发行版源无包时回退官方源码安装 2026-12-24]

### Fixed
- **内置 fail2ban 模板在 CTyunOS 4 等厂商源上部署失败**：`dnf/yum` 分支原先只做
  `install epel-release` → `install fail2ban`，在 CTyunOS 4 25.07 上厂商源既无 `epel-release` 也无
  `fail2ban`/`fail2ban-server`（只读核实：仅启用 ctyunos 厂商源；EPEL9 的 `fail2ban-server` 依赖
  `python(abi)=3.9`、EPEL10 依赖 python3.12，与本机 python3.11 不兼容；openEuler 24.03 主源/EPOL 亦无该包），
  脚本直接以退出码 1 结束。现改为：常规源路径失败后自动回退**官方源码安装**（`python3 setup.py install
  --prefix=/usr --sysconfdir=/etc --localstatedir=/var --without-tests`），版本默认 `1.1.1`、可用环境变量
  `F2B_SOURCE_VERSION` / `F2B_TARBALL_URL` 覆盖；下载走 codeload → github archive 双地址并按轮次重试
  （每轮 `gzip -t` 校验完整性，兼容 GitHub 偶发 curl 56 中断）；安装后优先安装源码包生成的
  `build/fail2ban.service` 并 `daemon-reload`。
- **源码回退时的 jail 日志路径**：上游源码默认按 `paths-debian.conf` 取 `/var/log/auth.log`，在 RHEL 系
  （`/var/log/secure`）会找不到日志；源码安装分支按本机实际存在的 `/var/log/secure` → `/var/log/auth.log`
  在 `jail.local` 的 `[sshd]` 显式写入 `logpath` 与 `backend = polling`（发行版包路径保持原样不改）。
- **脚本尾部校验 sshd jail 就绪**：原先循环 10 秒查询 `fail2ban-client status sshd` 后无论是否就绪都打印
  「部署完成」；现未就绪时输出排查命令（`journalctl -u fail2ban -n 50 --no-pager`）并以退出码 1 结束。

### 测试
- 单测新增 3 条：源码回退（安装命令/版本与镜像地址环境变量/codeload 地址/gzip 校验/systemd 单元）、
  源码回退时显式 logpath 与 polling、jail 未就绪返回非零。`bash -n` 语法检查通过。
- 三套回归：`test_units.py` **449/0**、`api_flow.py` **151/0**、`regression.py --full` **70/0**（静态契约 63 未减）。
- **真机部署未完成**：只读诊断在主机 ecm-99e2 上完成；随后用户删除该主机，源码回退路径与登录后重跑均未在真机验证
  （原因：目标主机已删除）。等待新 RHEL 系/CTyunOS 主机复测。

## [基线调整：GID 0 默认账户视为正常 / 移出 SELinux 与 journald 持久化检查 2026-12-24]

### Changed
- **ACCT-007（GID 0 账户唯一）**：`backend/app/executors/ssh.py` 新增 `GID0_STD_ACCOUNTS = {root, halt, operator, shutdown, sync}`
  与 `parse_gid0_accounts()`；`/etc/passwd` 中主组 GID 为 0 的发行版默认系统账户视为正常，只有额外 GID 0 账户或
  `/etc/group` 中非 root 的 GID 0 组才判不合规。修复 Ubuntu/Debian/CentOS 正常主机误报
  「GID 0 账户：halt,operator,root,shutdown,sync」。规则说明同步更新。
- **规则包 `rp-2026.12.4` 由 72 条减至 70 条**：L1 仍 32 条，L2 与只读核查 70 条（`bp-hardened-linux` 同步移除编号）。

### Removed
- **FW-003（SELinux 强制模式）与 LOG-004（journald 日志持久化）**：按用户要求移出基线，规则包、蓝图、规则库与后续体检/报告不再包含这两项
  （历史体检记录中的旧快照保持原样）；`scripts/build_baseline_pack.py` 同步删除对应规则与 ISO 映射并重新生成，输出与仓库一致。
  执行模式分布变为 auto 32 / confirm 24 / manual 6 / check 7 / forbidden 1；各族适用条数 rhel 68/2、debian 67/3、
  openeuler 68/2、kylin 68/2、suse 67/3。

### Fixed
- **应用漏洞扫描「无响应」误判**：业务私网 IP（如云主机登记的 VPC 私网 IP `172.16.0.7`）在平台所在网络不可达时，
  旧逻辑直接判「目标无响应」；现 `appscan.scan` 在业务模式探测全为 filtered 且资产另登记了不同的合法管理 IP 时，
  自动用管理 IP 重试一次：成功则改用管理 IP 结果并标注 `target_source=管理 IP（业务私网 IP 无响应回退）`、
  `fallback_from=原业务 IP`；两者均无响应则保留业务 IP 结果并记录 `fallback_tried_ip` 供前端如实提示。
  前端应用漏洞页新增回退说明条、无响应提示补充已尝试地址，目标下拉文案改为「业务私网 IP（默认，无响应回退管理 IP）」，
  资源版本 `?v=20261224d`。

### 测试
- 单测新增 7 条：默认 GID 0 账户（halt/operator/shutdown/sync）合规、混有默认账户时识别额外账户 `backdoor`、额外 GID 0 组
  `opsgrp` 不合规、规则包不含 FW-003/LOG-004，以及应用扫描回退 3 条（回退目标纯函数、业务 IP 无响应自动回退管理 IP 成功、
  两者均无响应保留业务 IP 并记录 `fallback_tried_ip`）；端到端规则库断言改为 70 条且不含这两个编号。
- 三套回归：`test_units.py` **446/0**、`api_flow.py` **151/0**、`regression.py --full` **70/0**（静态契约 63 未减）。

## [第三轮复核修补：NVD 解析误报 / 增量同步保留旧记录 / 0 命中口径 2026-12-24]

### Fixed
- **应用库 NVD 解析误报（P0）**：`appvulnsync._range_from_match` 丢弃 criteria 版本为 `*` / `-` 且无
  `versionStart*` / `versionEnd*` 的无界区间（旧逻辑生成 `["", true, "", true]`，使 openssh `*` 等历史条目命中
  任意新版本）；`parse_nvd_records` 按 NVD operator 语义处理平台限定——`configurations[].operator=AND` 且存在
  含 OS / 硬件（非 application CPE）的节点，或 `nodes[].operator=AND` 内同时含目标产品与平台 / 其它应用条件时
  保守跳过；`OR` 节点 / `OR` 配置下的平台节点不构成平台限定（不误杀）；既有「其它应用 AND / 多目标产品节点跳过」不变。
- **重同步应用库（本实例）**：`appvulnsync.sync()` 全量 57 个产品 / 61 个 CPE，耗时 **514.7 s**，`failed={}`，
  `generated_at=2026-12-24T07:40:02Z`；库由 57 产品 / 8,988 条变为 **57 产品 / 8,853 条**（-135，57 个产品均有记录），
  `var/appvuln/app-vuln-db.json.gz` 551,833 → **542,343 字节**，库内含无界区间的记录 46 → **0 条**。
- **回放验证**：用 `var/chsm.db` 中 `ASCAN-20261224-0001` 的 `open_ports`（22 OpenSSH 10.2p1 / 80 nginx 1.28.3 /
  6379 Redis 8.0.5）跑 `appvuln.evaluate_probe`，findings **42 → 31**（端口 22：34 → 25；端口 80：1 条配置项不变；
  端口 6379：7 → 5）。不再命中的 11 条：`CVE-2008-3844`、`CVE-2007-2768`、`CVE-2014-9278`、`CVE-2023-51767`、
  `CVE-2026-3497`、`CVE-2022-0543`（已不在新库记录中）＋ `CVE-2022-3734`（redis `-` + Windows 平台 AND）、
  `CVE-2026-55653/55654/55655`（openssh `-` 与 Red Hat 产品 / OS 同处一个 OR 节点）、`CVE-2026-123158`
  （openssh <10.6 AND Alpine Linux <3.24.4）；新增 0 条。剩余 31 条 = 25 条 OpenSSH 上游有界区间（before 10.3 /
  10.4 / 10.5 / 10.6 四组）+ 3 条 Redis 上游区间（修复提示 8.6.3）+ 1 条 HTTP 安全响应头配置项 + 2 条 Redis
  暴露 / 未授权项，仍属「疑似」需人工复核。
- **增量同步丢旧记录（P1）**：`appvulnsync.sync(products=[...])` 合并旧库时，已选中但本次同步失败的产品
  （未进入 `final_records`）保留旧记录与 `products` 元数据，不再被丢弃；成功产品照常覆盖，全部失败仍不写文件。
- **0 命中头部标签与正文口径不一致（P1）**：系统页新增 `vulnZeroHeadTag(v, h)`——同步库已比对或仓库安全通告 →
  `无命中`（info）；未同步（内置基础规则库）或「已同步库未收录」→ `未比对`（`sev medium`）。应用页新增
  `appZeroState(meta, h)`——NVD 应用漏洞库未同步时 0 命中不再用绿色 `banner ok` / `无命中`，改为 `warn` +
  `未比对`，文案写明「已扫描端口、未发现高危暴露项；NVD 应用漏洞库未同步，版本漏洞仅比对内置 N 条规则，覆盖有限」。
- **未同步文案写实际数量（P2）**：系统页 `libLine` 改为「当前仅 {db.cve_count} 条 CVE 特征 + {db.port_count} 条
  端口规则」；应用页 `libLine` 写实际 `meta.rule_count` 条版本规则。
- **应用库覆盖与可探测范围如实（P2）**：`netprobe.RECOGNIZED_PRODUCTS`（31 个，含不在库内的 kestrel）登记引擎
  实际会写入 `product` 的识别结果；`GET /api/v1/appscan/meta` 新增 `library_detectable_products` /
  `library_detectable_count`；57 个 NVD 映射产品中引擎当前可自动识别 **30** 个，其余 **27** 个（bind、samba、
  dnsmasq、haproxy、squid、kafka、zookeeper、nacos、minio、weblogic、wildfly、struts、phpmyadmin、wordpress、
  drupal、gitlab、gitea、grafana、keycloak、traefik、solr、couchdb、activemq、openldap、postgresql、mongodb、
  rabbitmq）仅同步 NVD 记录、本轮未扩展指纹，不会产生对应命中；应用页「覆盖产品」折叠区与 `docs/10` §7 写明。

### 库交付与重建（`var/` 不入库，`.gitignore` 第 57 行忽略；重装 / 换机后需重建）

| 库 | 文件 | 大小 | 记录 / 产品 | 版本 / 生成时间 | sha256 |
|---|---|---|---|---|---|
| 系统发行版同步库 | `var/vuln/vuln-db.jsonl.gz` | 24,944,823 字节 | 652,489 条 / 8 个发行版、79 个版本系列 | `chsm-vulndb` v2，`db_version=v2026.12.16`，`built_at=2026-12-16T03:49:59Z` | `abf6108925466debeb46f5cbbea1a348d01d0ef6b4b9bb329e620773b67f644a` |
| 应用漏洞库 | `var/appvuln/app-vuln-db.json.gz` | 542,343 字节 | 8,853 条 / 57 个产品 | `chsm-appvulndb` v1，`generated_at=2026-12-24T07:40:02Z`（NVD API 2.0） | `82225dd09c4e931cfeeb8ea3c87736927d73fd4232abfded8bb01ad7d0882a19` |

- 系统库：`python tools/vuln_sync.py`（在线从 OSV.dev / Canonical OVAL 生成）或 `python tools/vuln_sync.py --from-dir <缓存目录>`。
- 应用库：应用漏洞页「同步应用漏洞库」（`POST /api/v1/appscan/sync`，约 8~10 分钟），或
  `python -c "import sys; sys.path.insert(0,'backend'); from app.services import appvulnsync; r=appvulnsync.sync(); print(r['product_count'], r['record_count'], r['failed'])"`。
  未同步时回退内置 6 条版本规则 + 29 条端口 + 4 类未授权规则。

### 测试
- 新增 13 条单测（426 → **439**；含 UI 微调补的统计卡栅格断言）：NVD 解析 3 条（`*`/`-` 无界区间；OS 平台 AND 配置级 / 节点级跳过且 OR 不误杀；
  正常 versionStartIncluding/versionEndExcluding 区间）、同步 2 条（全量 mock 同步 57 产品；增量失败保留旧记录）、
  `netprobe` 合成指纹实测 1 条、`appscan.meta()` 可识别 30 / 57 与 27 个未识别 1 条、前端 5 条（动态未同步文案、
  覆盖产品说明、系统页 0 命中标签、应用页 0 命中状态、头部标签改调纯函数；其中 0 命中 2 条由 `node` 执行
  `app.js` 的 `@pure:vuln-zero` 区块验证真实返回值）。更新 3 条旧断言：NVD 解析（`CVE-2099-0006` 无界不再收录、
  新增平台限定样本）、10.2p1 命中集合、部分同步失败（失败产品现保留在 `products` 中，另加断言核对旧记录）。
- 最终单测 **439/0**（原 426）、端到端 **151/0**、`regression.py --full` **70/0**（静态契约 63 未减）；
  `node --check frontend/assets/app.js` 通过；`index.html` 资源版本 `?v=20261224c`。
- UI 栅格微调（800px 截图复核）：`.vuln-lib-stats` 列宽 `minmax(128px, 1fr)` → `minmax(118px, 1fr)`，800px 视口下系统页 5 个统计卡正好一行、窄屏不溢出；系统页「覆盖范围」改为 `8 个发行版 / 79 个系列`（段内 `nowrap`，只在 ` / ` 处换行）；应用页统计卡 6 → 5（「更新时间」并入 `libLine` 末尾 `· 更新于 …`，无值不显示），「覆盖产品」卡显示 `57 个已同步 · 30 个可识别`。

## [第三轮用户实测修复：漏洞库落地与页面精简 2026-12-24]

### Fixed
- **系统漏洞扫不出内容**：本实例数据目录部署发行版同步库 `var/vuln/vuln-db.jsonl.gz`（v2026.12.16，652,489 条，
  覆盖 8 个发行版 / 79 个版本系列，23.8 MB；沿用既有同步产物，未重跑全量同步）。用 Ubuntu 26.04 样例事实
  （openssh-server `1:10.0p1-1ubuntu1`、openssl / libssl3t64 `3.5.1-1ubuntu1`、curl `8.18.0-1ubuntu1`、
  sudo `1.9.17p2-1ubuntu1`、libpam0g `1.7.0-5ubuntu1`）跑 `vulnscan.evaluate_synced` 实测命中 **150 条**
  （高危 44 / 中危 95 / 低危 11）；已装版本等于修复版本、Ubuntu 18.04（未收录）均为 0 命中，基线分别为
  「Ubuntu 26.04 · 发行版修复版本库（dpkg）」与「Ubuntu 18.04 · 已同步库未收录，仅检查端口（当前同步库仅覆盖
  Ubuntu 20.04 / 22.04 / 24.04 / 26.04）」。
- **0 命中时页面说不清原因**：`paintVulnResult` 的 0 命中分支按「同步库已比对且不低于修复版本 / 发行版未收录于
  同步库（仅查端口）/ 仓库安全通告 / 内置基础规则」分别给出软件包数、监听端口数、比对基线与后续建议。
- **应用漏洞库偏小**：`rules/appvuln/app-vuln.json` 的 `library_products` 从 24 个扩到 **57 个**：新增 vsftpd、
  proftpd、pure-ftpd、sendmail、gunicorn、uvicorn、werkzeug、envoy、tengine、bind、samba、dnsmasq、haproxy、
  squid、kafka、zookeeper、nacos、minio、weblogic、wildfly、struts、phpmyadmin、wordpress、drupal、gitlab、
  gitea、grafana、keycloak、traefik、solr、couchdb、activemq、openldap（逐个经 NVD API 2.0 实测 totalResults
  有条目才写入；`kong` 实测 0 条，未收录）。增量同步 33 个新产品耗时 **241.2 s**、`failed` 为空，库由
  24 产品 / 4,669 条增至 **57 产品 / 8,988 条**（`var/appvuln/app-vuln-db.json.gz` 551,833 字节）；内置 6 条
  规则、29 条高危端口、4 条未授权规则未改。

### Changed
- **提示过多 → 简洁**：系统漏洞页删除 `db.notes` 整段 banner、第二条「内置兜底特征库」warn banner、成排示例
  CVE / 发行版标签墙与长页头；应用漏洞页把 warn + info 两条 banner 合并为一条库状态行，产品标签与说明折叠进
  `<details>`；两页结果底部的长说明压缩为一行 + 可折叠「覆盖边界与复核说明」（保留疑似 / 需人工复核、只读、
  未收录降级、CentOS Stream 风险、未考虑回移植补丁等关键告知）。
- **后端文案精简**：`rules/vulnerability/vuln-db.json` 的 `notes` 由「演示兜底库」改为诚实的「内置基础规则库」
  （未增删内置 CVE 条目：现有数值版本解析无法准确表达 patch 级边界，如 bash 4.3 patch 25，且同步库已落地）；
  `vulnscan` 的 docstring / 比对基线文案同步改名；`appvuln.pack_info()` 的 `notes` 精简为一行，
  `library_status()` 新增 `notes`（NVD 回移植边界）；`appvulnsync` 全量同步耗时说明更新为约 6~8 分钟。
- **美观**：`style.css` 新增 `.vuln-lib / .vuln-lib-stats / .vuln-stat / .vuln-more / .tag-wrap /
  .vuln-result-foot` 统一样式，系统 / 应用两页共用紧凑库状态条（版本、类型、记录数、覆盖、更新时间、同步按钮、
  进度行）；标签在折叠区内自动换行；600px 以下统计栅格两列、同步按钮整行。`index.html` 资源版本统一为
  `?v=20261224a`。

### 未做 / 后续
- 系统库未扩源：实测 OSV 还存在 SUSE（53.7 MB）、Mageia（6.6 MB）、Wolfi、Chainguard、Ubuntu（975 MB）等生态，
  但 `host_target` / `DISTRO_LABEL` 未映射 SUSE、Mageia 等发行版，Ubuntu 已由 Canonical OVAL 覆盖，本轮不并入。
- 应用库中 bind / samba / wordpress 等产品目前不在 `netprobe` 指纹识别范围（仅作为库数据与后续扩展）；新增产品中
  实际可被探测命中的以 vsftpd / proftpd / pure-ftpd / sendmail / gunicorn / uvicorn / werkzeug / envoy / tengine
  为主；vsftpd、gunicorn 等旧 CVE 在 NVD 的区间为精确版本，常规版本可能 0 命中。

### 测试
- 先补 15 条失败断言（内置库文案与条目完整性、Ubuntu 26.04 同步库命中 / 已修复 / 未收录 / notes 精简、应用库
  57 产品映射与 notes、前端状态条 / 0 命中分支 / 折叠说明 / 样式）再实现；最终单测 **426/0**（原 411）、
  端到端 **151/0**、`regression.py --full` **70/0**（静态契约 63 未减）。

## [第二轮复核修补：存量 verified 回填 / Alpine series 归一 / PAM 诚实性 / 旧计划报告 2026-12-24]

### Fixed
- **C2 存量 `compat='verified'` 绕过白名单**：`core/db.py` 新增迁移 **v14**（纯 SQL），把 `compat='verified'`
  但不满足真机白名单的资产降回 `pending`（语义与 `assets._distro_token` / `_norm_arch` / `_version_matches` /
  `_initial_compat` 一致：ubuntu 22.04/26.04、ctyunos 4/25.07、CentOS Linux 8（8.x）、`os_name='CentOS'` 6.8、
  openeuler 22.03、opensuse-leap 16.0；架构 x86_64/amd64/x64；版本 exact 或 `<期望>.%`）。动机：v11 迁移曾把
  CTyunOS（含 23.01）置 verified，旧 `VERIFIED_FAMILIES` 时代也按系统族把存量资产置 verified。只降不升，
  管理员仍可手工重设；`docs/07` 迁移版本数同步为 14。
- **C5/C6 Alpine 3.19.x 被误降级**：`vulnver` 新增 `synced_release_key(distro, rel)`（仅用于同步库匹配：
  alpine/ubuntu 取 `^\d+\.\d+`，3.19.1→3.19、24.04.1→24.04；debian 取 `^\d+`，12.7→12；其它原样），
  `synced_release_supported` 与 `vulnscan.evaluate_synced` 的 supported 判断及索引查询统一改用归一 key；
  `host_target`（含 centos 与 alpine 分支）保持不变。单测新增 `SUPPORTED_SERIES["ubuntu"] == vulnsync.UBUNTU_SERIES` 绑定断言。
- **C7 PAM 符号链接备份**：`ssh._backup_file` 的 `cp -a` 改为 `cp -aL`（解引用符号链接，备份被指向的目标内容；
  `tee` 写穿链接改的是目标文件，`cp -a` 只备份链接本身会导致无法还原）。仅本地逻辑与命令断言，**未在真机符号链接环境复现**。
- **C8 旧计划报告把缺失写成 0 条**：`reports` 新增 `_na_info` / `_na_cell` / `_na_line`：主机缺 `not_applicable`
  键（P1-5 之前的旧计划）时，主机清单写"未记录"、变更明细写"不适用于该系统族的规则：未记录（旧计划缺少 not_applicable 字段）。"；
  键存在且 `count=0` 仍写 0 / 0 条。
- **C9 PAM 读取与恢复诚实性**：`set_pam_policy` 先 `test -e /etc/pam.d/password-auth`，存在才 `cat`；存在但读取失败
  在任何写入前中止（"读取 password-auth 失败，已中止变更（未写入任何文件）…"）；不存在仍跳过。写入/回读失败后的
  恢复逐文件检查 `cp -a` 返回码，失败时列出"恢复失败：路径…"，不再声称"已恢复原文件"。
- **C11 CentOS Stream 识别边界**：`parse_os_release` 保留 `name`（`NAME`）；`centos_stream_risk` 标记纳入 `name`；
  `vulnscan._host_scope` 的 `not distro or not rel` 提前返回分支同样追加风险提示（版本号缺失时不再漏标）。

### Changed
- **C1 审计产出落盘**：新增 `docs/11-baseline-adaptation-audit.md`（镜像来源与统计、13 个发行版族勘误、完整矩阵与
  P0-2 后准入现状、P0/P1 逐条现状、本轮修补记录、仍存疑/未验证项）。
- **C3/C15/C17 文档**：`docs/10` ACCT-014 行补"`password-auth` 存在且已引用同模块时同步更新"；`CONSTRAINTS.md`
  补 PAM 托管工具（authselect / pam-auth-update / pam-config）覆盖风险、openEuler 22.03 SP 放行过宽、v14 存量回填、
  `cp -aL` 未真机验证等缺口。

### 测试
- 先补 11 条失败断言（C7 备份命令、C9 读取失败与恢复失败、C5/C6 归一与 Alpine 命中、C11 NAME 与空版本 scope、
  C2 迁移 v14 逐行回填、C8 报告三种情况）再实现；最终单测 **411/0**（原 399）、端到端 **151/0**、
  `regression.py --full` **70/0**（静态契约 63 未减）。

## [P1-2 代码侧：set_pam_policy 双文件同步与多文件回滚（`rollback_ref` 为 路径→备份 的 JSON 映射，并兼容旧单路径）2026-12-23]

### Fixed
- **`set_pam_policy` 只改 `/etc/pam.d/system-auth`，未同步 sshd 认证使用的 `password-auth`**：
  参照 `set_pam_lockout`，当规则 key 为 `/etc/pam.d/system-auth`、`/etc/pam.d/password-auth`
  存在且已引用同一 PAM 模块（`parse_pam_options` 非 `unset`，即适用）时一并改写；sibling 不存在或
  未引用该模块时不新建、不追加。写失败/回读失败时恢复所有已写文件。
- **回滚支持多文件（`rollback_ref` 为 路径→备份 的 JSON 映射，并兼容旧单路径）**：`set_pam_policy` 的
  `rollback_ref` 统一写为 `{路径: 备份文件}` JSON 映射；`rollback` 的 `set_pam_policy` 分支按映射逐文件
  还原，并兼容旧记录的单路径字符串 `rollback_ref`。（此处"多文件回滚"指多份 PAM 文件的备份恢复，
  与 Debian/Ubuntu/SUSE 的"PAM 路径映射"无关，后者仍待真机验证。）

### Changed
- 边界标注：Debian/Ubuntu/SUSE PAM 路径映射与 ACCT-014/015 的 `applies_to` 扩围仍待南昌5节点真机采集
  验证，规则包 `rp-2026.12.4` 未改，ACCT-014/015 仍只适用于 rhel / openeuler / kylin；本轮未改
  `os_family_of`、`applies_to`，未新增 `key_by_family`。三族主机的 L1/L2 准入仍按 P0-2 真机白名单
  （仅 Ubuntu 22.04/26.04、openSUSE Leap 16.0 等 `docs/09` 记录的 x86_64 版本为 `verified`，
  Debian、SUSE 其它版本、Ubuntu 其它版本与各 aarch64 为 `pending`，只允许只读体检蓝图）。

### 测试
- 先补 3 条失败测试（双文件同步与 `rollback_ref` 2 路径 / 双文件回滚 / 无 sibling 不误追加且兼容旧单路径），
  再实现；复核时补 1 条「第二个文件写入失败时恢复已写入的 system-auth」；最终单测 399/0（原 395）、
  端到端 151/0、`regression.py --full` 70/0。

## [基线适配 P0-2 / P1-5：真机白名单判定兼容性与不适用规则明细 2026-12-23]

### Fixed
- **P0-2 兼容性按系统族一刀切判 `verified`**：`assets.py` 去掉 `VERIFIED_FAMILIES`，改为
  `VERIFIED_WHITELIST`（发行版 token + 版本 + 架构，8 条覆盖 `docs/09` 真机 7 套 x86_64 系统：
  Ubuntu 26.04 / 22.04、CentOS 8（docs 未注明小版本，按 8.x）、CentOS 6.8、CTyunOS 4 / 25.07、
  openEuler 22.03、openSUSE Leap 16.0）；`_distro_token` 按 os_name 归一发行版，`_version_matches`
  按主版本匹配；4 个探测调用点（`probe_new_host` / `quick_add_host` / `probe_edit_host` /
  `reconnect_asset`）传入 `os_name` / `os_version` / `arch`。未命中白名单（Debian、Kylin、Rocky、
  AlmaLinux、Anolis、OpenCloudOS、CentOS Stream、各 aarch64 等）一律 `pending`：`recommend` 只给
  `bp-check-linux`，`planner.precheck` 对 `pending` 主机走 L1/L2 蓝图时写入 blocker 隔离，
  只有只读体检蓝图可执行。`docs/08` §兼容性结论同步说明。
- **P1-5 不适用规则被静默丢弃**：`planner` 新增 `split_rules_for_asset` / `_not_applicable_payload`，
  `precheck` 每台主机输出 `not_applicable = {count, codes}`；`build_plan` 把明细透传进计划（含被隔离
  主机）；`reports` 主机清单新增「不适用规则数」列，变更明细逐台列出不适用条数与规则编号。

### 测试
- 单测新增白名单命中/pending 用例与 `split_rules_for_asset` 断言；端到端新增 precheck 不适用明细与
  报告展示断言；当轮实测单测 390/0、端到端 149/0、`regression.py --full` 70/0。
- 复核补充：端到端新增 2 条 P0-2 准入断言（`pending` 主机指定 `bp-hardened-linux` 被隔离且计划无变更项；
  指定 `bp-check-linux` 可执行、带「仅做只读检查」警告且变更项为 0）。

## [基线适配 P1-1 / P1-4：同步库 series 白名单与 CentOS Stream 风险标注 2026-12-23]

### Fixed
- **P1-1 Ubuntu 16.04/18.04 误标为「发行版修复版本库」**：`vulnver` 新增同步库 series 白名单
  `SUPPORTED_SERIES`（Ubuntu 20.04 / 22.04 / 24.04 / 26.04，与 `vulnsync.UBUNTU_SERIES` 一致）与
  `synced_release_supported`（静态白名单 + 同步库元数据 `distros` 清单双重校验）；
  `vulnscan._host_scope` 对不在白名单的版本明确降级为「已同步库未收录，仅检查端口」并列出 Ubuntu 已覆盖
  series，不再显示「发行版修复版本库」；`evaluate_synced` 对白名单外版本不参与匹配。
- **P0-2 白名单边界补漏**：`_distro_token` 仅将 `NAME="CentOS Linux"` 识别为 CentOS；无 `os-release` 的
  `redhat-release` 回退样本（`CentOS`）仅按 6.8 放行，os_name 不含 `Stream` 的 CentOS Stream 8 样本不再被
  误判为 `verified`（保持 `pending`，只允许只读体检蓝图）。

### Changed
- **P1-4 CentOS Stream 套用 RHEL 数据的风险标注（不改变映射）**：`vulnver.host_target` 映射保持不变，
  新增 `CENTOS_STREAM_RISK_NOTE` / `centos_stream_risk`；扫描结果的比对基线（`scope`）与同步库命中项
  `note` 标注误报/漏报风险，提示结合目标机 `dnf updateinfo` 复核；前端漏洞扫描说明、README 与架构文档同步标注。

### 测试
- 先补 5 条失败测试复现上述缺陷，再实现；最终单测 395/0（原 390）、端到端 149/0、`regression.py --full` 70/0。

## [应用漏洞库（NVD CPE 在线同步）2026-12-23]

### Added
- **应用漏洞库同步**（`services/appvulnsync.py`）：从 NVD API 2.0 按 `rules/appvuln/app-vuln.json` 的
  `library_products`（24 个常见对外服务：OpenSSH、nginx/OpenResty、Apache HTTP Server、Tomcat、IIS、lighttpd、
  Caddy、Jetty、Dropbear、PHP、Jenkins、Elasticsearch、Docker Engine、Redis、Memcached、MySQL、MariaDB、
  PostgreSQL、MongoDB、Postfix、Exim、OpenSMTPD、RabbitMQ）拉取 CVE 与 CPE 版本区间，归一化写入数据目录
  `appvuln/app-vuln-db.json.gz`（不随软件分发）；解析 `configurations/nodes/cpeMatch` 的精确版本、左闭/右开区间，
  跳过 Rejected 记录与含其它应用产品 AND 条件的配置，取最高 CVSS 严重级并给出上游修复版本提示；单产品/单 CPE
  失败隔离，全部失败保留原有库不变。
- **扫描时自动合并 NVD 库命中**：按服务指纹产品与版本匹配（支持 `10.2p1`、多段数字版本），与内置规则同 CVE 去重
  （保留内置中文说明），每个命中项标注来源、NVD 链接、CVSS 分值、修复版本提示与「未考虑发行版回移植补丁」边界。
- **接口与界面**：`POST /api/v1/appscan/sync`（管理员，后台同步，审计 `appscan.sync`）；`GET /api/v1/appscan/meta`
  返回漏洞库状态与产品映射；应用漏洞页展示 NVD 库同步状态、产品标签与「同步/更新应用漏洞库」按钮（带进度轮询），
  探测结果记录本次使用的漏洞库；未同步时在无命中横幅与规则库卡片明确提示仅覆盖内置规则。
- **测试**：单测新增 16 项（372 → 388），端到端新增 1 项（146 → 147），静态契约新增 2 项（61 → 63），
  合计 535 项可运行断言；用真实 NVD OpenSSH 数据验证 10.2p1 命中 34 条（严重 1 / 高危 12 / 中危 14 / 低危 7）。

## [应用漏洞扫描（公网暴露面主动探测）2026-12-23]

### Added
- **漏洞扫描页新增「应用漏洞」页签**，与系统漏洞（读取主机已装包版本）互补：从网络侧主动连接目标地址，
  发现开放端口、服务指纹与已知版本漏洞，结果按端口归组展示证据、处置建议与参考通告，探测历史独立保存。
- **纯 Python 标准库探测引擎**（`services/netprobe.py`）：不依赖 nmap 二进制或 `python-nmap`（后者只是
  nmap 的命令行封装，仍需安装 nmap）。TCP connect（非阻塞 + select，区分 open / closed / filtered）
  默认扫描 141 个常用端口；服务识别覆盖 SSH / FTP / SMTP / IMAP / POP3 / MySQL / MariaDB / Redis /
  Memcached / Docker API / Elasticsearch / Jenkins 及 HTTP(S) 通用指纹；TLS 握手记录协议版本、加密套件，
  内置最小 X.509 DER 解析（主题、签发者、有效期、自签名、SAN），可选深度探测 TLS 1.0/1.1 是否仍可用；
  HTTP 解析状态、标题、Server/X-Powered-By、缺失安全响应头；Redis `INFO server`、Memcached `version`
  等只读命令判断未授权访问。不登录、不爆破、不执行漏洞利用、不修改目标主机。
- **目标地址策略**：默认探测资产登记的业务（私网）IP，未登记时回退管理 IP，界面可显式切换为管理 IP；
  请求可带自定义 `ports`（最多 512 个）与 `deep`；`POST /api/v1/appscan/scan`、`GET /api/v1/appscan/meta`、
  `GET /api/v1/appscan/scans`、`GET /api/v1/appscan/scans/{id}`，审计动作 `appscan.scan`。
- **应用漏洞规则包** `rules/appvuln/app-vuln.json`（`services/appvuln.py` 加载匹配）：6 条公开版本边界明确的
  CVE（OpenSSH regreSSHion / ssh-agent / Terrapin，Apache 2.4.49 路径穿越与修复不完整，nginx resolver 越界写）、
  29 条高危端口暴露规则、4 类未授权访问规则（Redis / Memcached / Docker API / Elasticsearch），以及 TLS 旧协议、
  证书过期/即将到期/自签名、HTTP 安全响应头缺失等配置弱项；命中项统一标注置信度与「疑似」边界。
- **数据库迁移 v13** 新增 `app_scans` 记录表；每条风险项带端口、服务、产品版本、证据与处置建议。
- **测试**：单测新增 30 项（342 → 372），端到端新增 13 项（133 → 146），静态契约新增 5 项（56 → 61），
  合计 518 项可运行断言；覆盖 HTTP/横幅/证书 DER 解析、版本区间匹配、风险项判定、本地真实套接字探测、
  端口/目标模式/深度参数校验、迁移与 API 闭环。

## [修复 CTyunOS 扫描结果展示 2026-12-23]

### Fixed
- **漏洞结果页汇总句被 flex 拆成多列**：`.vuln-host-summary` 为 flex 容器而文本与 `<b>` 直接作为弹性项目，
  整句被拆散排成多列看似乱码；现把正文包进 `.vuln-host-summary-text`（`flex:1; min-width:0`）保持单段换行。
- **仓库通告描述中的 Python 列表字面量按乱码展示**：CTyunOS 的 `dnf updateinfo info` 部分 Description 为
  `['...', '...']` 序列化文本（含字面 `\n` 与转发邮件头），此前直接截断 400 字符后显示。新增
  `services/advisory_text.py` 统一清洗：完整/被截断的列表字面量均还原为可读文本，去掉邮件头、分隔线与
  变更日志，先清洗后截断；解析新通告与读取历史扫描记录（`get_scan`）都走同一清洗，旧记录中的碎片标题
  退回「安全通告 <通告号> 的修复项（详见发行版安全公告）」。
- 单测新增 5 项（337 → 342），覆盖列表字面量/截断字面量/普通 `\n` 转义清洗、历史记录清洗与汇总条布局契约；
  文档数字同步：`CONSTRAINTS.md`（实测 475 项 = 单测 342 + 端到端 133）、`README.md`、`docs/10-baseline-standards.md`。

## [未收录 RPM 发行版读取仓库安全通告（CTyunOS）2026-12-23]

### Added
- **同步库未收录的 RPM 发行版改用目标机仓库安全通告（`dnf updateinfo`，只读）**：漏洞扫描采集事实时，
  若 `/etc/os-release` 的发行版不在同步库覆盖范围且包体系为 rpm（如 CTyunOS 23.01、麒麟等），读取
  `dnf -q updateinfo list/info --security --available`，按通告的修复版本与已安装版本比对生成命中项
  （CVE 编号、严重级 Critical/Important/Moderate/Low → critical/high/medium/low、修复版本、通告号、
  描述摘要）；同一 CVE 重复出现时保留更高严重级或更高修复版本。目标机无 dnf、仓库无 updateinfo 或读取失败时
  返回失败原因并降级为「已同步库未收录，仅检查端口」。此前 CTyunOS 23.01 主机扫描恒为「无命中」，
  而目标机仓库实际有 72 条适用安全通告（13 Critical / 31 Important / 25 Moderate / 3 Low），修复后
  实测命中 354 项、覆盖 186 个 CVE。
- 单测新增 13 项（324 → 337），覆盖 dnf 通告 list/info 解析、epoch 继承、严重级映射、合并与去重、
  SSH 读取成功/无 dnf/读取失败三条路径、未收录 RPM 主机评估与比对基线文案、前端提示。

### Fixed
- `vulnver.host_target` 未收录发行版的缺省包体系：CTyunOS 为 RPM 系却被回退成 `dpkg`，现改为 `rpm`。
- 漏洞结果页无命中横幅区分「仓库安全通告未发现适用项」与「同步库未收录」；底部说明补充未收录 RPM 发行版的比对来源。

### Changed
- 文档数字同步：`CONSTRAINTS.md`（实测 470 项 = 单测 337 + 端到端 133）、`README.md`、`docs/10-baseline-standards.md`。

## [定稿回归与输入健壮性修补 2026-12-23]

### Added
- **静态契约回归 `tests/regression.py`（56 项）**：秒级检查跨文件契约——全部 Python 源文件可编译、无 TODO/未实现桩、
  无硬编码密钥特征、路由注册唯一且位于 `/api/v1/`、规则包通过引擎校验（72 条、编码与状态键唯一、18 种检查器、
  动作与检查器匹配、每条规则映射标准且首项为 CHSM-HSB）、蓝图 3 套可展开且 L1 32 条 / L2 与只读核查覆盖全量 72 条、
  构建脚本在临时目录逐字节复现规则包与蓝图、前端 `onclick` 函数均有定义且资源版本一致、数据库迁移链连续且空库迁移幂等
  （v12 `status_detail`）、文档中的规则数/检查器数/断言数与实测一致。`--full` 模式再串跑单测与端到端回归并核对
  `CONSTRAINTS.md` 与 `docs/10` 写明的断言数（324 / 133 / 457）及 doctor 自检项数（9）。
- **端到端安全与边界回归（+30 项，103 → 133）**：未登录访问业务接口 401、安全响应头（CSP / nosniff / SAMEORIGIN /
  no-store）、Cookie 写请求缺 CSRF 或错误 CSRF 403 与 Bearer 免 CSRF、静态路径穿越被挡与前端路由回退、
  非法 JSON / 非对象 / 超过 2MB 请求体分别 400 / 400 / 413、畸形字段类型不产生 500、改密后全部旧会话失效、
  注销后令牌失效、连续 5 次登录失败账号锁定 423。

### Fixed
- 删除 `backend/app/api/routes.py` 中重复注册的第二份漏洞扫描路由（`vuln/db`、`vuln/sync`、`vuln/scan`、
  `vuln/scans`、`vuln/scans/{id}`），路由表 66 → 61 条且无重名处理函数。
- 畸形输入不再 500：`/assets/import` 的 `csv` 非字符串、`/assets/{id}/check` 的 `blueprint_id` 非字符串、
  `/assets/{id}/fix` 与 `/verify` 的 `run_id` 非字符串、新增/修改主机的文本字段与 `tags` 类型错误、
  登录与改密的非字符串口令，统一返回 422 / 401；`auth.verify_password` 对非字符串输入返回 `False`。
- HTTP 层请求体超过 2MB 返回 413 时主动关闭连接，避免未读请求体被当作下一个请求解析。

### Changed
- 文档数字同步：`CONSTRAINTS.md`（三套回归 + doctor，实测 457 项 = 单测 324 + 端到端 133，静态契约 56 项，现场自检 9 项）、
  `README.md`（测试命令增加 `regression.py`，目录说明同步）、`docs/10-baseline-standards.md`
  （18 种检查器，单测 324 项、端到端 133 项）。

## [天翼云云主机关联与云安全组只读基线检查 2026-12-22]

### Added
- **主机管理关联天翼云云主机（只读 OpenAPI）**：新增 `backend/app/services/ctyun.py`，实现天翼云 EOP 签名与只读查询
  （`list-instances`、`vpc/list`、`vpc/list-subnet`、`vpc/query-security-groups`，内置 48 个资源池）；
  数据库迁移 v9 为 `assets` 增加 `cloud_provider / cloud_region_id / cloud_instance_id / cloud_vpc_id / cloud_subnet_ids / cloud_security_groups` 等关联字段。
  主机管理新增「识别天翼云主机」与单机「关联云主机」：遍历所选资源池按实例 ID / 管理 IP / 业务 IP 自动匹配云主机，
  未匹配到已有资产的云主机自动导入主机列表（公网 IP 作管理 IP、私网 IP 作业务 IP，环境「初始交付」、兼容性待验证，
  标记「云主机」，重复识别按实例 ID 关联不重复导入；管理 IP 被占用时跳过并说明原因）；
  也可从实例列表手动关联；关联与导入仅影响平台记录，不修改云资源。
- **只读 AK/SK 配置**：系统设置新增「天翼云只读凭据（AK/SK）」卡片，AK/SK 经 `core.vault` 加密保存于 settings，
  接口只返回 AK 掩码与配置状态，不返回 SK 明文、不写入审计明文；支持测试连通性（48/48 个资源池可访问）与自定义资源池范围。
- **云侧基线规则 `CLOUD-001` / `CLOUD-002`（只读 check 模式，L1/L2）**：
  - `CLOUD-001` 检查云主机所在 VPC 的子网数是否 ≥ 2（单子网 VPC 后续扩容子网/接入防火墙易受网段重叠限制）；
  - `CLOUD-002` 检查云主机关联安全组入方向 accept 规则：禁止 22/3389 以及数据库/缓存/管理端口对 `0.0.0.0/0`、`::/0` 放行，
    禁止全端口/全协议放行；逐条列出安全组名称、ID、协议、端口范围、来源与原因；非云主机显示「不适用」。
  - 规则包 `rp-2026.12.4` 由 70 条增至 72 条（L1 32 条 / L2 72 条），蓝图版本升至 4.5.0。
- **体检与修复页「天翼云云资源只读检查」面板**：只读扫描所选资源池下的全部 VPC 与安全组（并发查询），
  列出所有单子网 VPC 与不合规安全组；即使账号下没有 ECS 实例也可检查。检查结果缓存在设置中，设置页可重新运行；
  体检结果页对已关联云主机的主机显示 `CLOUD-001` / `CLOUD-002` 明细（当前值支持多行换行展示）。

### Changed
- **CLOUD-001（VPC 子网可扩展性）判定调整**：由「子网数 ≥ 2 才合规」改为「子网数 ≥ 2，或仅 1 个子网但该子网是 VPC 网段的真子集（非全等）」即判合规（真子集说明 VPC 内仍有地址空间可继续扩子网）；仅 1 个子网且与 VPC 网段全等（如 `10.0.0.0/24` 的 VPC 内仅 `10.0.0.0/24`）或 VPC 内无子网时判不合规。`cloud_vpc_subnet` 检查值判定头统一为 `compliant` / `noncompliant`，后端 `/assets/{id}/cloud-check`、体检页与设置页账号级扫描的文案/明细同步更新；规则包与蓝图重新生成，单测与端到端用例同步更新。
- **体检结果页云项去重**：检查项表格中 CLOUD-001 / CLOUD-002 的「当前值」改为结论摘要（如「符合要求（共 2 个子网）」「不符合要求（2 个安全组，7 条违规规则）」），逐条 VPC/安全组明细统一由页面下方「天翼云云资源只读检查」面板展示，不再整段重复；后端接口与报告中的完整明细保持不变。
- 安全组检查：关联的安全组在云侧查不到时判不合规并列出缺失安全组 ID（此前仅缺失时可能按合规输出），与主机云侧检查结论保持一致。
- `assets.py` 资产返回增加 `cloud_linked` 与 `cloud` 关联信息；主机列表新增「云主机」列（显示天翼云实例/资源池/VPC/安全组）。
- 规则引擎新增 `cloud_vpc_subnet` / `cloud_security_group` 只读检查器：执行器不下发远端 SSH 命令，按资产关联信息实时读取云侧；
  云侧检查值采用「判定头|明细」编码，`display_current` 仅向界面/报告展示明细；非云主机不适用视为合规；仿真模式初始化为不适用。
- 文档同步更新：README、`docs/07`、`docs/10`（新增 §3.6 云资源安全与只读边界说明）、规则映射与蓝图计数。

- 体检页「天翼云云资源只读检查」改为按当前选中主机的实际云侧配置实时判定（新增 `GET /api/v1/assets/{id}/cloud-check`）：
  展示该主机所在资源池 / VPC / 子网数量与安全组列表，逐项标明合规 / 不合规，不合规时列出具体入方向违规规则；
  未关联云主机、未配置凭据或接口失败时明确提示不适用 / 失败原因，不按合规处理；多选时提示单选查看，刷新 60 秒缓存。
  系统设置里的账号级扫描保留并明确标注为「账号级扫描（所选资源池全部 VPC 与安全组，仅用于资产盘点）」。

### Fixed
- **漏洞扫描首次打开很慢**：`GET /api/v1/vuln/db` 原先会读取并构建 24MB gzip（65 万条记录）的发行版漏洞库全量内存索引，首次打开页面需数秒；现改为只读取 gzip 首行元数据（毫秒级），全量索引仅在真正扫描时按需加载并加锁避免并发重复构建，同时在服务启动后由后台线程预热索引。
- **漏洞扫描结果可读性差**：原先把上百条 CVE 逐条平铺，只看到「发现 N 项」难以理解。现按软件包归并：每台主机先给出一句结论（共多少项、涉及多少组、优先处理哪些包），每个软件包一行展示已装版本、严重级、漏洞数量与建议升级到的修复版本，附对应包管理器参考升级命令，点开才显示具体 CVE 明细（英文说明截断至 3 行，保留通告链接与处置建议），支持全部展开/收起。

- **不可达主机点击体检仍提示「正在检查主机连通性…」并重复探测**：主机状态「不可达」（`offline`）代表最近一次连通性探测已失败，现在点击体检直接复用该结论并弹出失败原因，不再弹「正在检查主机连通性…」提示、不再发探测请求；批量体检时不可达主机同样直接计入失败，仅「未知」状态（未检测）主机才在体检时触发连通性检查（单台与批量均如此）。
  数据库迁移 v12 为 `assets` 增加 `status_detail`，连通测试/体检预检写入最近一次探测说明（失败原因或连通说明），主机状态「未知」标签由「未检测」调整。单测 322/0，端到端 103/0。

- **ACCT-015（PAM 登录失败锁定）在 CTyunOS / RHEL 8+ 等使用 `pam_faillock.so` 的主机上修复失败**：原规则固定检查并写入 `pam_tally2.so`，目标机未安装该旧模块时修复中止并回滚。新增 `pam_lockout` 检查器与 `set_pam_lockout` 动作：按目标机实际安装并启用的 PAM 模块检查（优先 `pam_faillock.so`，旧版回退 `pam_tally2.so`），校验 `audit deny=5 unlock_time=180`，`pam_faillock` 额外要求 preauth/authfail/authsucc 三行与 account 段引用完整；修复时改写 faillock 参数（保留 even_deny_root 等原有选项），并同步更新 `/etc/pam.d/password-auth`（sshd 认证使用）中同模块配置，修改前备份、失败/回滚时从备份还原两个文件；模块未安装或文件中无对应配置行时明确拒绝写入。规则包重新生成，单测 318/0。

- **CTyunOS 被识别为「其他」系统族导致兼容性待验证**：`os_family_of` 补入 `ctyunos` 归为 `rhel`（CTyunOS 为 RHEL 系、已通过真机验证），探测到后兼容性自动置为已验证；迁移 v11 将已有 CTyunOS 资产修正为 `os_family=rhel`、`compat=verified`。
- 编辑主机改为与新增主机同一套界面：管理 IP、SSH 用户名、SSH 密码、SSH 端口、环境（必填）、备注；
  不再提供「系统兼容性」「负责人」表单项（兼容性由系统按识别到的系统族自动判定）；
  已保存过 SSH 口令的主机打开编辑时密码自动回填（新增 `GET /api/v1/assets/{id}/edit-form`，仅具备 `asset.write` 权限可读），
  修改连接参数后保存走「探测 → 核对指纹 → 写回」（`POST /api/v1/assets/{id}/probe` + `/reconnect`），只改环境等元数据无需重连。
- 主机环境改为必填项且不设默认：自动导入的云主机环境为空并显示「待补充」，新增/编辑主机必须选择环境；
  体检前置条件为「环境已补充 + 连通性正常」二者同时满足，环境待补充时前端弹窗提示并阻止进入/下发体检，后端 `orders.check` 同样拒绝。
  主机列表移除「关联云主机」「信任主机指纹」两个行内按钮（云主机识别自动导入并防重复）。
- 体检前连通性检查对状态为「在线」的主机直接复用现有连接状态：点击「体检 / 开始体检 / 批量体检」不再弹出「正在检查主机连通性…」、不再重复探测；
  仅环境待补充、状态未知或离线的主机才先探测并拦截。
- 体检前先检查主机连通性：主机管理点击「体检」/ 体检页点击「开始体检」「批量体检」时先调用连通测试，不可达、指纹未登记、
  SSH 凭据缺失等异常直接弹窗提示失败原因并停止，不再进入体检界面或下发体检；未录入 SSH 凭据的云主机提示补全凭据，
  并说明云侧只读检查不受 SSH 连通性影响。
- ECS `list-instances` 部分资源池 `pageSize` 上限为 50（传 200 会报 `Illegal request parameters: pageSize scope is [1, 50]`），
  已改为每页 50 并分页拉取，测试账号 48 个资源池全部连通。
- 安全组分析排除天翼云平台内网放行段（`100.64.0.0/10`、`198.19.128.0/20`、`fe80::/10` 及平台 IPv6 映射段），
  避免把默认安全组里的内部放行规则全部误报为公网暴露。

### Security
- 只调用天翼云查询类 OpenAPI，不修改任何云资源；AK/SK 仅管理员可配置，接口不回显 SK；测试与文档不写入真实 AK/SK 明文。

### Validation
- 单测 287 项全部通过（新增 EOP 签名、安全组/VPC 判定、云规则评估/显示/仿真初始化、实例匹配等 24 项）；`node --check` 通过；
  真实测试账号（无 ECS 实例）只读扫描 48 个资源池：11 个 VPC 中 6 个单子网 VPC、42 个安全组中 39 个不合规、
  0 个接口错误；模拟关联云主机（华东1 `vpc-d` 单子网 + `S-mini` 安全组）时 `CLOUD-001/002` 均判不合规并列出明细；
  无头 Chrome 验证设置页保存/测试/扫描、体检页云面板与 `CLOUD-001/002` 展示、主机页识别/关联弹窗无控制台错误。

## [复验进度条与 fail2ban 时钟偏差兼容 2026-12-22]

### Added
- **复验动态进度条**：新增 `GET /api/v1/assets/{id}/verify/progress`，返回复验阶段、已复验规则数/总数、百分比与耗时；
  前端点击「复验」（含修复任务完成后的自动复验）期间每 500ms 轮询并展示进度条（连接主机 → 读取状态 i/N → 汇总）。
  复验进度使用独立键 `verify:{asset_id}`，与体检进度互不影响。

### Changed
- **内置 fail2ban 默认自动封禁策略改为「1 分钟内失败 10 次封禁 1 小时」**：`jail.local` 的 `findtime`
  默认 `1m`、`maxretry` 默认 `10`、`bantime` 默认 `1h`，并可依次通过参数 `maxretry bantime findtime` 调整；
  `[DEFAULT]` 增加 `ignoreip = 127.0.0.1/8 ::1` 放行本机。脚本末尾增加「自动封禁策略」说明，以及
  `fail2ban-client get sshd maxretry|findtime|bantime` 查看生效阈值的方法。
- **内置 fail2ban 脚本末尾打印启用验证与使用示例**：脚本改为 `systemctl enable` + `systemctl restart`
  （原 `enable --now` 在服务已运行时不会重新加载 `jail.local`，改阈值后不生效），重启后最多等 10 秒确认
  `fail2ban-client status sshd` 就绪；末尾输出服务状态检查、封禁/解封命令、日志查看方式、调参方法，并附
  `fail2ban-client status sshd` 期望输出示例（`Currently banned` / `Banned IP list` 等）与端口、白名单注意事项。

### Fixed
- **脚本执行完成后界面停在「执行中」需手动刷新**：前端脚本轮询改为 `setTimeout` 串联（避免请求重叠），
  瞬时网络/接口错误不再终止轮询（每 2 秒重试，连续失败 3 次提示一次）；每次轮询同时刷新执行记录列表，
  运行结束后详情与历史列表自动变为「成功/失败」；页面刷新或切回前台时立即拉取最新状态并自动继续轮询
  运行中的记录（此前刷新页面后历史记录里的「执行中」不会自动更新）。已用无头 Chrome 验证三种场景：
  正常轮询自动变成功、运行中刷新页面后历史列表自动更新、轮询请求被阻断后恢复仍能自动更新。
- **内置 fail2ban 脚本已安装时跳过 apt，安装遇 dpkg 锁自动等待重试**：真机执行时遇 `unattended-upgr` 占用
  `/var/lib/dpkg/lock-frontend` 导致 `apt-get install` 退出码 100；改为检测到 `fail2ban-client` 已存在即跳过安装，
  未安装时安装失败后每 5 秒重试一次（最多约 60 秒），仍失败给出明确的 dpkg 锁/软件源排查提示。
- **内置 fail2ban 脚本兼容本机时钟偏差**：目标机系统时间落后于 apt 仓库签发时间时，`apt-get update` 会以退出码 100
  报 `Release file ... is not valid yet`。脚本改为先正常更新/安装，失败时自动带 `Acquire::Check-Date=false`
  `Acquire::Check-Valid-Until=false` 重试，并打印系统时间（UTC）便于排查；`ensure_builtin()` 启动时会把从未被用户
  修改过的内置脚本（`updated_at == created_at`）同步为新内容，用户改过的保持原样。
- 单测 263 项、端到端 103 项全部通过；Ubuntu 26.04 真机复验 66 项采集 50 个进度点，内置 fail2ban 脚本执行成功
  （`SR-20261222-0002`，fail2ban `active/enabled`）。

## [按操作系统安全配置规范补齐基线 2026-12-22]

按《操作系统安全配置规范》（以麒麟 V10 为例）补齐 9 条基线规则，并随后移除 `/etc/fstab` 挂载类规则；规则包 `rp-2026.12.4` 最终为 70 条（L1 30 条 / L2 70 条）：

- **弱口令防范**：新增 `ACCT-014`（`/etc/pam.d/system-auth` 的 `pam_pwquality.so`：`retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root`）、
  `ACCT-015`（`pam_tally2.so onerr=fail audit silent deny=5 unlock_time=180`），RHEL/Kylin/openEuler 适用；
  新增检查器 `pam_policy` 与动作 `set_pam_policy`（替换/追加模块行、保留原 type/control、重复行注释停用、写入前校验 PAM 模块存在、回读校验、可回滚）。
- **命令历史记录审计增强**：新增 `ACCT-016`（`/root/.bashrc` 的 `HISTTIMEFORMAT`、`HISTFILESIZE=2000`、`HISTSIZE=1000`、`shopt -s histappend`），
  新增检查器 `file_lines` 与动作 `append_lines`（只补缺行，不重复追加）。
- **资源限制与内核参数**：新增 `ACCT-017`（`limits.conf` nofile/nproc）、`SYSCTL-015/016`（`kernel.msgmax/msgmnb=65536`）、
  `SYSCTL-017/018`（`net.ipv6.conf.all/default.disable_ipv6=1`，confirm 模式）；新增 4 个 sysctl 目标值均为 L2。
- **SSH 端口规范**：新增 `SSH-012`（`Port 51958`，L2，**manual**）。平台不自动改 SSH 端口：改端口涉及防火墙放行、SELinux 端口标签与平台接入端口，自动执行失败会失联；规则说明中给出人工步骤。
- **`/etc/fstab` 不处理也不检测**：原 `MNT-001~003` 三条挂载规则已从规则包与蓝图移除，执行器删除 `mount_option`/`findmnt` 读取及快照中的 `/etc/fstab`，体检不再读取、判定或提示 fstab，也不会生成挂载类修复计划。
- **初始化基线新增高危端口暴露检查**：`PORT-001`（135/137/138/139/445 文件共享，high）、`PORT-002`（21/23/69/512/513/514 明文远程，high）、
  `PORT-003`（111/1433/2049/2375/3306/5432/5900/6379/11211/9200/27017 仅检查对外监听，medium），均属 L1、`listening_port` 检查器。
- **高危端口 L1 自动停用 / L2 仅告警**：新增动作 `disable_port_service`（`ss -lntup` 取监听进程 → `/proc/<pid>/cgroup` 关联 systemd unit，
  socket 激活端口查 `systemctl list-sockets`，逐个 `systemctl disable --now`；SSH/系统基础服务拒绝停用；关联不到 unit 或读不到进程
  交人工；中途失败恢复已停服务；回滚按原 enabled 状态 `enable --now` 或 `start`）。`bp-std-linux`（L1）中 `PORT-001~003` 为 `auto`，
  `bp-hardened-linux`（L2）中覆盖为 `manual`（只告警，需人工核对），只读核查仍为 `check`。
- **LOG-002 兼容纯 journald 系统**：新增 `log_service` 检查器，rsyslog 启用或 journald 运行且 `/var/log/journal` 持久化均判合规（Ubuntu 26.04 默认未装 rsyslog 不再误报）。
- **修复 ACCT-007 GID 0 误报**：原实现把 `/etc/group` 第 4 列（成员）当 GID，正常机器也得到 `none` 判不合规；改为同时检查 `/etc/passwd` 主组 GID 0 的账户与 `/etc/group` 中 GID 0 的组。
- 蓝图版本升至 4.4.0；单测 255 项、端到端 102 项全部通过；Ubuntu 26.04 真机以临时 445 监听服务验证 L1 自动停用成功、L2 仅告警不修复。

## [修复 SSH 加固断连与体检进度 2026-12-22]

### Added

- **体检动态进度条**：`GET /api/v1/assets/{id}/check/progress` 与 `GET /api/v1/checks/progress` 返回实时阶段、已读规则数、
  百分比与耗时；前端在体检/批量体检期间轮询并展示进度条（探测主机 → 读取配置 i/N → 判定规则 → 生成计划）。

### Fixed

- **SSH 加固导致远程断连、回滚也失败**：口令登录管理的主机不再允许自动下发 `PasswordAuthentication no`
  （降级为「需人工」，并提示先配置公钥登录）；`PermitRootLogin no` 在 root 接入时同样降级；
  `PubkeyAuthentication` / `UsePAM` / `AllowUsers` / `Port` 等接入类 SSH 项一律降级为人工处理。
  SSH 执行器增加兜底：即使绕过计划，也拒绝在口令通道上下发 `PasswordAuthentication no` 与 root 禁用登录。
- **多次 reload 风险**：同类服务（sshd_config）在所有变更写完并通过校验后只 reload 一次，不再逐条重复重载。
- **任务失败被自动复验覆盖**：前端仅在任务成功/部分成功时自动复验；主机不可达时复验接口直接报错，不再生成
  “已复验”的误导结果。

## [修复 L1/L2 体检无结果 2026-12-22]

### Fixed

- **选择 L1 / L2 体检返回 0 项**：快速纳管的主机原先固定写入 `compat=pending`，预检查会阻断所有非只读蓝图，
  导致计划为空且界面不提示原因。现在探测到规则包覆盖的系统族（debian / rhel / openeuler / kylin / suse）
  直接标记为 `verified`；体检结果被阻断时，页面明确展示阻断原因。
- **主机编辑可修改系统兼容性**：编辑主机弹窗新增「系统兼容性」（已验证 / 待验证 / 已停止维护），主机列表对
  `pending` / `eol` 显示标记；新增主机确认弹窗展示识别出的兼容性结论。

## [新增主机自动识别与口令登录 2026-12-21]

### Added

- **新增主机表单收敛为「管理 IP + SSH 用户名 + 密码」**：主机名、操作系统名称/版本、系统族、架构、提权方式
  全部由平台连接主机后自动识别（读取 `/etc/os-release` 或回退 `redhat-release`、`hostname`、`uname -m`），
  环境可在新增时选择（默认「初始交付」，可选测试/预生产/生产），纳管后也可在主机列表点「编辑主机」修改；
  `POST /api/v1/assets/probe` 完成探测并返回指纹，`POST /api/v1/assets/quick` 核对指纹后完成纳管。
- **主机列表「编辑主机」**：可修改环境、负责人、备注；环境决定体检默认推荐的蓝图（生产/预生产 → L2 加固，
  测试/初始交付 → L1 基础合规）与修复并发策略（生产逐台执行）。
- **SSH 口令登录通道**：执行器（体检/修复/复验/脚本/漏扫）在资产保存了口令时自动改用 paramiko 口令连接，
  仍严格校验已登记的主机指纹；提权方式自动判定为 `none` / `sudo`（免密 NOPASSWD）/ `sudo`（口令 `sudo -S`）。
- 主机口令经 `core/vault.py` 加密后存入 `assets.ssh_password`（密钥在 `var/.vault-key`），接口仅返回 `has_password`，
  不回显明文；数据库迁移 v8 增加 `ssh_password` / `sudo_mode` 两列。
- Docker 镜像安装 `paramiko`；裸机使用口令登录时需 `pip install paramiko`（公钥方式仍零第三方依赖）。

### Fixed

- 所有 API 响应增加 `Cache-Control: no-store`，前端 GET 请求显式 `cache: 'no-store'`，
  避免新增主机等操作后重新拉取列表时读到浏览器缓存的旧数据。

## [单管理员与清理演示 2026-12-21]

### Changed

- **账号收敛为单管理员**：平台只保留 `admin`（管理员）一个角色与账号，拥有主机管理、体检、修复、复验、
  漏洞扫描、脚本部署、报告、系统设置等全部功能权限；移除 `ops`（操作员）与 `viewer`（只读）角色定义。
- **首次初始化**：首次启动（`users` 表为空）只创建 `admin`，默认初始口令 `Chsm@2026`（可用 `CHSM_ADMIN_PASSWORD` 覆盖）；
  不再生成 `var/initial-admin.txt`，登录页也不显示任何初始口令提示。移除 `CHSM_DEMO` / `CHSM_DEMO_PASSWORD`。
- **默认执行通道改为 `ssh`**（真实下发）；仿真通道仅通过 `CHSM_EXECUTOR=simulate` 显式启用（演练与回归测试用）。
- 数据库迁移 v7：删除旧版演示账号（`zhangwei` / `viewer` 等非 `admin` 账号）及其会话，`admin` 统一为管理员。

### Removed

- 移除登录页演示账号一键登录与 `GET /api/v1/auth/demo` 接口；移除 `/api/v1/demo/reset`、`/api/v1/demo/drift`
  演示接口及 `assets.drift()`；移除启动时自动写入 7 台演示主机（`seed_assets`）、CLI `seed-demo` 与 `scripts/seed_demo.py`。
- 仿真执行器的扫描端口样例不再绑定旧演示主机名；部署脚本移除 `CHSM_DEMO` 生产检查，改为 `CHSM_ADMIN_PASSWORD`。

## [自研基线 CHSM-HSB 与去厂商化 2026-12-21]

### Added

- **自研主机安全基线 `CHSM-HSB v1.0`**（CHSM Host Security Baseline）：由本平台定义控制域、等级与通用阈值，
  分 `L1 基础合规级`（25 条，新机交付）与 `L2 生产加固级`（61 条，生产主机）；每条规则首项挂 `chsm-hsb#L1/L2`。
- **行业标准映射**：在自研基线之外统一挂接 `GB/T 22239-2019 等保 2.0 三级`（条款级）、`CIS Linux Benchmark`
  （章节级）与 `ISO/IEC 27001:2022 Annex A` 控制项（控制项级参考映射，人工对照、不构成认证结论）。
- **规则包 `rp-2026.12.4`**：61 条规则内容与 `rp-2026.12.3` 一致，仅重写 `standards` 标准映射；历史规则包保留。

### Changed

- **蓝图精简为 3 套中性蓝图**：`bp-std-linux`（CHSM-HSB L1 基础合规）、`bp-hardened-linux`（CHSM-HSB L2 生产加固）、
  `bp-check-linux`（只读核查）；自动推荐只看兼容性与环境，不再看云厂商。
- **资产「云厂商」字段改为「部署形态」**：取值改为公有云 / 私有云 / IDC 机房 / 虚拟化平台 / 其他；
  数据库迁移 v6 把旧厂商取值归并为对应部署形态，CSV 模板与旧调用方传旧值也会自动归并，不影响导入。
- **规则包激活**：始终生效磁盘上的最新版本规则包并记录到 `active_rules_pack`，升级后老库无需手工切换。
- 演示主机改用中性名（`prod-node-*` / `test-node-01` / `virt-web-01` 等）；文档、报告与页面不再出现云厂商名称。

### Removed

- 移除 4 套厂商专用蓝图（`bp-aliyun-linux` / `bp-huawei-linux` / `bp-ctyun-linux` / `bp-tencent-cvm`）
  与 4 项厂商基线标准 ID；历史订单在迁移 v6 中归并到 `bp-hardened-linux`，历史规则包快照保留。

### 未改变

- 漏洞扫描（外置同步库、按发行版修复版本比对、监听端口规则、同步接口）、脚本部署（含自定义脚本路径）、
  批量体检、一键修复/回滚/复验、报告与权限体系逻辑均未改动，回归测试全部通过（单测 187 项 / 端到端 102 项）。

## [漏洞库外置：按发行版修复版本比对 2026-12-16]

### Added

- **同步漏洞库**：软件本体不带漏洞数据；运行期从 OSV.dev（Debian / Alpine / Rocky / AlmaLinux / Red Hat /
  openEuler / openSUSE）与 Canonical Ubuntu CVE OVAL（focal / jammy / noble / resolute）同步，生成
  `var/vuln/vuln-db.jsonl.gz`（全量约 23.8 MB、652,489 条「发行版 × 发布版本 × 包」记录，8 个发行版）。
  原始下载文件转换后即删，只留 gzip 紧凑库；单源失败隔离，全部失败不覆盖旧库。
- **接口**：`POST /api/v1/vuln/sync`（需 `system.admin`，后台线程执行，审计 `vuln.sync`）；
  `GET /api/v1/vuln/db` 增加 `synced` 元数据与 `sync` 状态。
- **命令行**：`python tools/vuln_sync.py [--from-dir DIR] [--out-dir DIR] [--sources ...] [--list]`。
- **版本比较模块** `vulnver.py`：dpkg / rpm / apk 版本比较（含 epoch、`~`、`^`、修订号）、CVSS v3 评分换算、
  `os-release` 解析与主机目标识别。
- **前端漏洞页**：展示同步库版本、记录数、发行版标签、体积、构建时间；管理员可见「同步漏洞库」按钮与进度轮询。

### Changed

- **漏洞扫描改为按发行版修复版本比对**：采集主机 `os-release`、dpkg 源包名、rpm epoch、apk；命中条件为
  「已装版本 < 本发行版通告修复版本」，替代上游版本区间，避免回移植误报。结果新增 `scope`（比对基线）。
- 未收录发行版（麒麟、CTyunOS、Alibaba Cloud Linux 等）不再套用 Ubuntu 特征，仅做高危监听端口检查。
- 内置 `rules/vulnerability/vuln-db.json` 降级为未同步时的演示兜底；存在同步库时示例 CVE 不参与比对，端口规则始终生效。
- 仿真数据补充各发行版「落后一次安全更新」的样例包与源包映射。

### 验证与边界

- 单测 179 项（新增版本比较、CVSS、OSV/OVAL 转换、同步库命中 15 项）、端到端 99 项（新增同步权限、
  同步库模式与按修复版本命中 6 项）全部通过；仿真 9 台主机命中 118 项（严重 1 / 高危 58 / 中危 51 / 低危 8）。
- 尚未覆盖：内核 CVE、RHEL EUS/elsa 等子通道、Ubuntu ESM、语言包/容器镜像；SSH 真实主机采集的
  `parse_scan_packages` 仅有单测与仿真覆盖。

## [批量体检 / 脚本部署 / 漏洞扫描 2026-12-16]

### Added

- **一键体检支持多选主机**：体检页主机改为卡片多选（全选/清空/单选/多选），多选时调用
  `POST /api/v1/checks` 逐台执行只读体检并各自生成运行记录，单台失败互不影响；结果按台汇总展示，
  可点「查看详情」进入单机修复/复验并返回批量结果。
- **脚本部署**：新增脚本库（「内容存库」或「路径引用」，路径必须为平台服务器上存在的绝对路径，
  每次执行时重新读取；不接受 URL）、执行面板（多选主机、参数校验、超时 5–3600 秒）与执行记录
  （逐台退出码/耗时/截断输出 16000 字符、急停在当前主机结束后生效）。内置 fail2ban 示例模板与
  AnyLink 骨架模板（不含真实下载地址）。**脚本副作用不自动回滚**，前后端均有警示。
- **漏洞扫描**：离线特征库 `rules/vulnerability/vuln-db.json`（6 条 CVE 版本区间特征 + 12 条高危
  监听端口规则）；执行器只读采集已安装软件包版本（dpkg-query/rpm）、内核与监听端口
  （ss/netstat），仅对对外监听地址报端口暴露。命中项带严重级别、置信度、组件版本、修复建议与
  参考链接；支持多选主机与历史扫描回看，结果落 `vuln_scans` 表。
- 数据库 schema 升至 **v5**：新增 `scripts`、`script_runs`、`script_run_hosts`、`vuln_scans` 表。
- 审计动作：`run.batch_checked`、`script.created/updated/deleted/run_started/run_finished/run_stopped`、
  `vuln.scan`。
- 前端导航新增「漏洞扫描」「脚本部署」两页。

### 验证与边界

- 单测 164 项（新增漏洞版本区间/端口解析 11 项、脚本字段校验 3 项）、端到端 94 项（新增批量体检、
  脚本库/执行、漏洞扫描断言）全部通过；已在本地仿真服务完成三个页面的浏览器冒烟验证。
- **尚未真机验证**：SSH 执行器的 `run_script` 与 `collect_scan_facts` 目前只在单元测试
  （输出解析）与仿真执行器下验证，尚未在真实 Linux 主机上执行；AnyLink 模板仅为骨架，真实部署前
  需按实际安装包与配置补全。

## [真机复核（openSUSE Leap 16 / CentOS 6.8） 2026-12-16]

两台主机再次重装后复跑（openSUSE Leap 16.0 与 CentOS 6.8），暴露并修复 7 个兼容性问题，测试后两台均恢复基线。

### Added

- **支持 `suse` 系统族**：`suse` 纳入 57 条通用规则及 `FW-001`（firewalld）、`FW-004`（AppArmor）的
  `applies_to`，各蓝图同步；规则包仍为 61 条（`scripts/build_baseline_pack.py` 重新生成）。
- **无 systemd 的 SysV 主机兼容（CentOS 6）**：`service_state` 走 `chkconfig --list`、
  `reload_service` 走 `service sshd reload`、启停服务用 `chkconfig on/off` + `service start/stop`，
  `firewall_state` 在无 systemd 时按包是否安装返回 `not-installed`，时区读 `/etc/sysconfig/clock`、
  设置用 `ln -sf /etc/localtime` 并同步该文件。
- **`probe` 无 `/etc/os-release` 时回退读 `/etc/redhat-release`**（CentOS 6 显示为
  `CentOS release 6.8 (Final) (x86_64)`）。
- **装包动作补全**：RHEL 系无 `dnf` 时回退 `yum`；`suse` 族用 `zypper --non-interactive install -y`。

### Fixed

- **Windows 平台上远端配置文件被写成 CRLF**：`_run` 以文本模式传 `stdin` 时，Windows 的
  `subprocess` 会把 `\n` 翻成 `\r\n`，导致 `tee` 写出的 `login.defs`、`pwquality.conf`、`sshd_config`、
  `sysctl.d` 等全部带 CRLF（此前 Ubuntu/CentOS 真机上也存在，只是被 sshd 等宽容解析掩盖）。
  openSUSE 的 shadow 直接报 `configuration error - cannot parse PASS_WARN_AGE value`。改为显式按
  UTF-8 原始字节发送 `stdin`，重跑后目标文件 `\r` 计数为 0。
- **连不上 OpenSSH 5.3 老服务器**：现代客户端默认禁用 `ssh-rsa` 主机密钥/用户签名，握手失败
  `no matching host key type found`。`_ssh_argv` 追加 `HostKeyAlgorithms=+ssh-rsa` 与
  `PubkeyAcceptedAlgorithms=+ssh-rsa`（只追加到默认列表末尾，新服务器仍优先 rsa-sha2/ed25519，
  主机指纹仍由按资产隔离的 known_hosts 强校验）。
- **openSUSE Leap 16 配置路径**：`/etc/login.defs` 默认不存在，shadow 读取 `/usr/etc/login.defs`
  （`strace` 实测），且 `/etc/security` 整个目录不存在（安全配置在 `/usr/etc/security`）。
  `config_value` 对缺少的 `login.defs` 回退读 vendor 文件；`/etc/<dir>` 缺失但 `/usr/etc/<dir>`
  存在时按 `missing`（可补写）而非 `missing-dir`；`set_config` 写入 `/etc/login.defs` 时先拷贝
  325 行 vendor 文件作底稿再改参数（避免新建单行文件冲掉其它默认值），缺目录时 `mkdir -p`。
- **`not-installed` 的防火墙项未降级**：CentOS 6 没装 firewalld 时 `FW-001` 仍为 `confirm`，一键
  修复会失败并触发整机回滚；`planner._downgrade_unfixable` 把 `not-installed` 与 `not-found`
  同等降级为 `manual`。
- **远程 exit 255 被误报为 SSH 连接失败**：CentOS 6 上读 `kernel.yama.ptrace_scope`（2.6.32 内核
  无 Yama）时 sysctl 自身以 255 退出，`_fail_reason` 一律判为连不上。现在只有 stderr 命中连接类
  错误才报 SSH 失败，其余按命令错误返回；sysctl 的 `unknown key` / `not supported` 记为未知
  状态（只检查、不自动修）。

### Verified

- **openSUSE Leap 16.0**（`suse`、OpenSSH 10.0p2、systemd 249）：`bp-hardened-linux` 59 条 18.0s
  （38 合规 / 13 变更 / 6 人工 / 1 检查 / 1 禁止）；`bp-std-linux` 一键修复 5 项 12.2s 成功，复验
  6.1s、`still_bad=0`、达标 21/24。`chage -l` 确认 `PASS_MAX_DAYS 90` 对新建用户生效；
  `sshd -T` 为 `passwordauthentication no`/`maxauthtries 4`；`firewalld` 启用前已手工验证 SSH 可达。
- **CentOS 6.8**（`rhel`、OpenSSH 5.3p1、kernel 2.6.32、SysV init）：`bp-hardened-linux` 59 条 11.3s
  （31 合规 / 18 变更 / 6 人工 / 3 检查 / 1 禁止）；`bp-std-linux` 一键修复 5 项 8.4s 成功（`set_config`
  改 `login.defs` 保留 Tab、新建 `pwquality.conf`、`set_sshd` 改主配置并经 `service sshd reload`），
  复验 4.1s、`still_bad=0`、达标 20/24。`FW-001` 因未装 firewalld 显示 `not-installed` 归人工；
  `SYSCTL-014` 因老内核无 Yama 显示未知（仅检查）。
- 单测 150 项（新增 16 项：ssh-rsa 参数、无 os-release probe、SysV 服务/时区/防火墙/启停、reload、
  vendor login.defs、`/usr/etc/security`、login.defs 底稿、yum/zypper 回退、stdin 字节发送等）
  + 端到端 64 项全绿。测试后两台已恢复基线、移除临时公钥，口令登录复核正常。

## [真机复核（Ubuntu 22.04 / openEuler 22.03） 2026-12-16]

同一批主机更换系统后复跑标准流程，未暴露新问题：

### Verified

- **Ubuntu 22.04.5 LTS**（systemd 249、OpenSSH 8.9p1）：`bp-hardened-linux` 59 条 15.0s；
  `bp-std-linux` 一键修复 6 项 15.3s 成功、复验 `still_bad=0`、达标 19/24。`00-chsm.conf` 在
  `00-ctims.conf`/`50-cloud-init.conf` 之前按"先出现者生效"正确压掉 `PasswordAuthentication yes`；
  `PASS_MAX_DAYS` 90 保留 Tab/CRLF；**`install_packages`（apt-get）首次真机验证**（装 `chrony`）；
  `set_config` 新建 `pwquality.conf`。
- **openEuler 22.03 LTS-SP3**（systemd 249、OpenSSH 8.8p1、SELinux Disabled）：`bp-ctyun-linux`
  58 条 14.1s；`bp-std-linux` 一键修复 4 项（ACCT-009、SSH-002/004、FW-001）8.0s 成功、复验
  `still_bad=0`、达标 21/24；`firewalld` 启用前手工验证过 SSH 可达。
- 两台测试后均已恢复基线并移除临时验证公钥，口令登录正常。

## [真机复核与修复（RHEL 系） 2026-12-16]

在 CentOS Linux 8（`106.227.90.146`）与 CTyunOS 4 25.07（`106.227.89.110`）两台真机（SSH 通道，
root 账号）上跑通「体检 → 一键修复 → 复验」，并修复 RHEL 系暴露的问题。两台目标机验证后已恢复原状
（配置文件哈希与测试前一致，firewalld 回到 inactive，临时公钥已移除、口令登录正常）。

### Fixed

- **`probe` 多行 os-release 解析错误**：CentOS 7/8 的 `/etc/os-release` 把 `PRETTY_NAME` 拆到多行，
  原解析把 `VERSION="8 ...` 当发行版名、把整段当架构。改为取最后一行作 `uname -m`，其余行找
  `PRETTY_NAME`（`ssh.py`）。
- **老 systemd（239）`is-enabled` 对不存在 unit 把错误写 stderr**：`service_state` 读到空输出即判
  `unknown`，导致 `SVC-001/002/003` 全是「读取失败」。改为识别 `no such file` / `not-found` /
  `failed to get unit file state` 为 `not-found`（`ssh.py`）。
- **RHEL 系 `PKG-001` 误报 `vim` 缺失**：`rpm -q vim` 不认被 `vim-enhanced` 提供的情况。`rpm` 路径
  对缺失包追加 `rpm -q --whatprovides <pkg>` 二次确认（`ssh.py`）。
- **`pwquality.conf` 参数全被注释（`unset`）被判未知不可修**：`config_value` 的 `unset` 视为确定
  状态（不合规、可补写），不再落入 `UNKNOWN_VALUES`（`engine.py`）。
- **root 账号接入时一键修复下发 `PermitRootLogin no` 会锁死管理通道**：`planner` 在
  `credential_ref == root` 且动作是 `set_sshd` 关闭 root 登录时降级为 `manual` 并说明原因（仅
  对禁用 root 登录生效，不影响 `PermitRootLogin yes` 等其它动作）。
- **`trust-host` 两次扫描同一台 RHEL 主机指纹不一致**：`ssh-keyscan` 返回多把主机密钥的顺序不固定，
  改为去重后排序再计算指纹（`ssh.py`）。

### Verified

- 只读体检：CentOS 8 `bp-hardened-linux` 59 条适用规则 12.1s（34 合规 / 17 变更 / 6 人工 / 1 检查 /
  1 禁止）；CTyunOS 4 `bp-ctyun-linux` 59 条适用规则 13.3s（41 合规 / 10 变更 / 6 人工 / 1 检查 /
  1 禁止）。
- 一键修复 `bp-std-linux`：CentOS 8 首次在 `sshd -t` 步骤遇公网瞬时 `Connection reset`，任务失败并
  完整回滚（基线哈希全部校验通过），重试 10.5s 成功；CTyunOS 4 8.0s 成功（写入 drop-in
  `/etc/ssh/sshd_config.d/00-chsm.conf`）。
- 复验：两台均 `still_bad=0`、达标 21/24，遗留 `SSH-001`（root 防锁死降级人工）、`MNT-001`（人工）、
  `KERN-001`（禁止）。
- 单测 134 项（本轮新增 15 项：probe 多行 os-release、老 systemd stderr、rpm `--whatprovides`、
  `unset` 语义、root 防锁死降级、指纹排序去重等）+ 端到端 64 项全绿。

## [真机复核与修复 2026-12-16]

在 Ubuntu 26.04.1 真机（SSH 通道，普通账号 + `sudo -n`）上复核 `rp-2026.12.3` 的 61 条规则与全部新增
检查器/动作，并修复暴露的问题。目标机验证后已恢复原状（文件哈希与测试前一致）。

### Fixed

- **仿真修复在 `op=in` 规则上修完仍不合规**（如 SSH-011 LogLevel）：`simulate.apply` 直接写入
  `check.expect` 的集合字符串 `"INFO,VERBOSE"`，不满足规则自身判定。改为优先取满足判定的
  `remediate.value`，没有则取集合首个候选。
- **未安装的服务被算进一键修复，导致整机失败回滚**（如 Ubuntu 默认未装 `auditd` / `rsyslog` 时的
  LOG-001 / LOG-002）：计划阶段把 `service_state=not-found` 的 `enable_service` / `enable_firewall`
  项降级为 `manual` 并附说明；执行器仍保留"未安装则拒绝执行"的兜底。
- **缺失/未挂载状态被显示成「读取失败」**：`read_states` 不再用 `unknown` 覆盖确定状态——文件不存在
  返回 `missing`（文件权限类规则按"不适用"视为合规，如未装 cron 的 `/etc/crontab`）；挂载点不存在
  返回 `unmounted`（如未单独挂载的 `/var/tmp`）；配置文件与所在目录都不存在返回 `missing-dir`
  （如未装 auditd 的 `/etc/audit/auditd.conf`），按未知处理、只提示不自动新建孤立配置。
- **`set_config` 改写已有配置行时丢失原分隔符**：`PASS_MAX_DAYS<Tab>99999` 被改成空格；改为沿用
  原行缩进与分隔符（Tab / ` = `）。
- **失败任务残留「等待中」步骤、回滚详情缺分隔**：失败后后续 pending 步骤标为 skipped；回滚详情用
  「；」连接。

### Verified

- 只读体检：`bp-std-linux` 24 条适用规则 7.4s；`bp-hardened-linux` 59 条适用规则 14.9s；
  `config_value`、`kernel_module` 真机读数正常。
- `set_config` 真机实测：`/etc/login.defs` `PASS_MAX_DAYS` 99999 → 90（保留 Tab），新建
  `/etc/security/pwquality.conf` `minlen = 8`。
- 一键修复（`bp-std-linux` 全部 6 项 auto/confirm 项：ACCT-009/011、SSH-002/004/007、SYSCTL-001）
  12.4s 成功（含 sshd drop-in 回读、sysctl 持久化、通道探测），复验 5.8s、`still_bad=0`、达标 20/24，
  遗留 4 项均为人工/禁止项；随后按测试前备份恢复并校验哈希。
- `disable_module` 未在真机触发（目标机无已加载的无用文件系统模块，MOD-001 直接合规），仍只有
  单测与仿真覆盖。
- 单测 119 项（新增 18 项：缺失状态 10、未安装服务降级 4、仿真 op=in 3、Tab 保留 1）+ 端到端 64 项全绿。

## [基线规范化与护栏加固 2026-12-15]

按「主流云厂商主机安全基线 + 等保 2.0 三级 + CIS Linux Benchmark」重做基线规则与蓝图，并修复
上一轮审查列出的权限绕过、护栏缺陷、一致性与体验问题。新增测试全部通过：单测 119 项、端到端 64 项。

### Added

- **基线规则包 `rp-2026.12.3`**（61 条规则，`scripts/build_baseline_pack.py` 生成）：覆盖账户与口令（13）、
  SSH（11）、内核参数（14）、服务（5）、防火墙与强制访问控制（4）、日志审计（6）、文件系统与模块（4）、
  时区与时间同步（2）、基础软件（1）、内核补丁（1）。
  - 规则包新增 `standards` 标准目录：`djbh-2-l3`（等保 2.0 三级，条款级）、`aliyun-ecs`、`huawei-hss`、
    `ctyun-host`、`tencent-cvm`（检查域级）、`cis-linux`（章节级）；每条规则带 `standards` 依据，
    加载时校验标准目录与被引用的标准 ID。映射表与边界见 `docs/10-baseline-standards.md`。
- **检查器与动作扩展**：新增检查器 `config_value`（读配置文件参数，支持数值比较）与 `kernel_module`
  （已加载模块）；新增动作 `set_config`（备份 → 改写 → 回读校验）与 `disable_module`（写 modprobe 禁用文件）；
  运算符补齐 `eq/ne/le/ge/lt/gt/in/not_in/no_more`（`no_more` 仅用于文件权限，按八进制掩码比较）。
- **7 套蓝图**：`bp-std-linux`（交付 25 条）、`bp-hardened-linux`（全量 61 条）、`bp-check-linux`（只读全量）、
  `bp-aliyun-linux` / `bp-huawei-linux` / `bp-ctyun-linux` / `bp-tencent-cvm`（继承加固蓝图 + 厂商
  `overrides`）。资产支持 `provider = aliyun/huawei/ctyun/tencent/idc/vmware`，体检页按 `provider` 推荐对应蓝图。
- 规则库、蓝图、设置页规则包卡片、报告变更明细均展示**标准依据 / 对齐标准**；报告编号按状态指纹
  幂等（同一状态重复导出得到同一编号与同一 sha256）。
- `trust-host` 改为两段式：先返回主机指纹，带 `confirm=true` 与指纹一致才写入 `known_hosts`。
- 登录新增**单 IP 失败限流**（30 次 / 300 秒 → 429），防止恶意锁定 admin 造成可用性拒绝。
- `scripts/build_baseline_pack.py`、`docs/10-baseline-standards.md` 新增。

### Fixed

- **权限绕过**：`POST /assets` 补 `asset.write` 校验；新增主机与 CSV 导入不能再把 `compat` 直接设为
  `verified`（仅内部种子与显式受信路径允许）；`viewer` 写操作统一 403。
- **参数校验**：`ssh_port`、`lifecycle`、`environment` 枚举校验；`audit?limit=`、`demo/drift count`、
  `codes` 元素类型、`Idempotency-Key` 长度、`Content-Length` 非数字/负数由 500 改为 400/422。
- **报告护栏**：`run_id` 跨主机 422（且先校验归属再回退"最近一次"）；报告只按真实任务结果写
  "已执行 / 未执行 / 失败（已回滚）"，仿真通道不再出现"已执行"；执行通道取自冻结计划的
  `executor`/`simulated`；"已执行变更项"只列真实成功且 `changed` 的项。
- **执行一致性**：幂等键按运行记录隔离（`sha256(order_id + "\n" + key)`），同一 Key 用于另一次运行不再串单；
  修复失败且已动过配置时就地回滚该项；`ActionResult.changed=False`（如目标机没有该服务）不算失败、
  也不进 `applied`；复验每台主机只读一次状态（原先读两遍 SSH）。
- **规则引擎**：规则包按文件 `mtime/size` 签名缓存，重复查询不重写规则表；校验器不再对 `expect` /
  `remediate.note` 做误报的 Shell 元字符检查（只查会进命令的 `key/param/value`）；sysctl 持久化写入失败
  就地恢复原文件；`set_sshd` 失败（含 `sshd -T` 校验不通过）就地恢复原配置。
- **计划与排序**：SQLite 秒级时间戳同秒排序统一加 `rowid` 次级键（体检/计划/任务/运行记录）；体检
  中途失败清理孤儿 draft 记录；主机的规则包没有适用规则时列为 blocker，不再默认全过；
  计划冻结 `executor/simulated` 并纳入 `plan_digest`。
- **信息泄露与安全头**：`/health/version` 不再返回 `db_path`；CSP 增加 `frame-ancestors 'self'; base-uri 'self'; object-src 'none'`，
  `X-Frame-Options` 改为 `SAMEORIGIN`（支持报告在站内 iframe 预览）。
- **前端**：复验后检查项显示"已达标 / 仍未达标 / 遗留项"，已复验运行禁用一键修复并提示重新体检；
  信任主机指纹需二次确认；基线蓝图信息展示对齐标准。
- **兼容**：`cli.py` 去掉仅 Python 3.12 支持的嵌套 f-string，源码在 3.11 下可编译（已加测试）。

### 验证边界

- 新增检查器/动作（`config_value`、`kernel_module`、`set_config`、`disable_module`）及两段式
  `trust-host` 目前只在单测与仿真执行器中验证，**未在真实主机上实测**；真机请先用只读蓝图体检再逐项修复。
- 云厂商基线为公开检查域的通用实现与通用推荐阈值，不是厂商控制台逐字复制；安全组、云监控、快照、
  Agent 配额等控制台侧项目需人工核对（清单见 `docs/10` §5）。

## [真机复测修复 2026-12-15]

第二轮真机（Ubuntu 26.04.1，SSH 通道，普通账号 + sudo -n）跑完整流程时暴露并修复：

- **规则未按系统族过滤**：蓝图展开后把所有规则都拿去检查，Ubuntu 上出现 RHEL 专属的
  `FW-001`（firewalld，未安装），且被「一键修复」当成可执行项，导致整机回滚。
  `planner.precheck` 改为按资产 `os_family` 过滤（新增 `planner.rules_for_asset`）。
- **sysctl 回滚不还原持久化文件**：`set_sysctl` 回滚只恢复运行时值，`/etc/sysctl.d/99-chsm.conf`
  里仍留着新值，重启后重新生效（实测 `net.ipv4.ip_forward` 运行时为 1、文件里仍为 0）。
  改为应用前备份持久化文件（原先不存在则记为空引用），回滚时还原原文件或删除平台新建的文件。
- 单测新增 9 项（规则过滤 2 + sysctl 回滚 7），共 47 项；端到端 35 项不变。
- 真机实测耗时（经 SSH，12 条规则）：体检 3.4–4.1s、一键修复 4.2–5.2s、复验 6.4–9.5s、导出报告 0.15s。

## [内部精简版 slim] — 去掉交付单与审批，界面按「选主机 → 体检 → 修复 → 复验 → 报告」重做

内部团队自用，不再按"商用平台"设计。分支：`slim`。

### Changed

- **交互主线**：不再建交付单、提交审批、等待放行。在「体检与修复」页选一台主机 → 一键体检 →
  一键修复（或逐项修复）→ 复验 → 报告。后台每次操作仍生成一条运行记录，保留计划指纹、
  执行前备份、单机失败自动回滚、复验读数。
- **界面**：导航从 9 项减为 5 项（安全总览 / 主机管理 / 体检与修复 / 安全报告 / 系统设置）；
  首页是 4 个统计卡 + 5 步工作流程 + 风险主机 + 最近操作。
- **角色**：从 5 种（viewer/auditor/ops/approver/admin）减为 3 种（viewer/ops/admin）；
  内置演示账号改为 `zhangwei`(ops) / `admin` / `viewer`。
- **环境策略**：去掉"生产默认只读 + 审批 + 维护窗口"，只保留并发与灰度上限
  （生产逐台执行，失败单机回滚）。

### Added

- 单主机接口：`GET /assets/{id}/state`、`POST /assets/{id}/check`、`POST /assets/{id}/fix`
  （可带 `codes` 只修指定项）、`POST /assets/{id}/verify`、`GET /assets/{id}/report`。
- 登录页演示账号接口 `GET /api/v1/auth/demo`：仅 `CHSM_DEMO=1` 时返回演示账号与口令，供登录页一键切换；
  非演示模式不返回任何口令。
- **界面重做**：内联 SVG 图标、深色侧栏 + 浅色工作区、KPI 卡、合规环形图与环境分布条、操作时间线、
  检查项状态筛选（全部/待修复/已通过/其他）、任务步骤时间线、报告预览框、自检项卡片；
  窄屏下检查项表自动改为卡片列表、主机表合并状态列；加载态改为骨架屏，删除确认与连通测试改为弹窗。
- `tests/api_flow.py` 改为自起临时服务、跑完整主流程（35 项，含演示账号接口 2 项）；`tests/test_units.py` 重写（38 项）。

### Removed

- **交付单与审批**：`approvals` 表相关读写、`orders` 的提交/审批/驳回/取消/换蓝图/计划勾选接口、前端审批中心与交付单向导。
- **补丁体系**：`backend/app/services/patching.py`、`scripts/build_patch.py`、`chsmctl patch *` 子命令、`deployment/patches/`。
- **审计哈希链**：`audit_logs` 仍只追加（保留禁改触发器），但不再计算/校验哈希链；`chsmctl audit verify` 与 `app.cli audit verify` 移除。
- **规则包签名与灰度切换**：`POST /api/v1/system/activate-rules` 移除，只保留 `reload-rules`。

## [Unreleased] — 真机联调（Ubuntu 26.04 / OpenSSH 10.2）

首次在真实 Linux 主机上跑通「体检 → 计划 → 下发 → 复验 → 失败 → 自动回滚」，
并把只在真机上才暴露的缺陷全部修掉。以下条目按影响策展。

### Added

- **资产提权方式 `privilege`**（`none` / `sudo`）：平台不保存主机口令，`BatchMode` 下只能靠
  NOPASSWD 的 `sudo -n`；普通账号读不到 `/etc/shadow`、`sshd -T` 直接 Permission denied。
  迁移 v4 新增该列，资产详情与列表可见，CSV 导入可按需带上。
- **规则包切换接口** `POST /api/v1/system/activate-rules`：规则包是安全结论的唯一来源，换版本必须显式、
  可审计、可回退。此前新款规则包入库后永远无法生效（只能改库）。
- **`docs/08` §4 补充提权前置步骤**：NOPASSWD 配置、验证命令、失败时的预期行为。

### Changed

- **`sshd_config` 改为按生效值判定与写入**：有 `Include .../sshd_config.d/*.conf` 时写平台专属
  `00-chsm.conf`（排序在云镜像 `50-cloud-init.conf` 之前），写完用 `sshd -T` 回读确认；
  值没变就报失败并说明可能被更早的设置压过，而不是"写入成功"了事。
- **规则包升到 `rp-2026.12.2`**：`FW-001`（firewalld）不再套用到 Debian 系；新增 `FW-002`（ufw，只报告不代劳）。
  三个蓝图同步指向新包，`bp-std-linux` 纳入 `FW-002`。
- **兼容性结论受权限保护**：`compat` 变更从"有资产写权限即可"收紧为系统管理员，并写审计——
  它直接决定该发行版能不能下发变更，等于放行执行。
- `docs/07` §7 的"SSH 未联调"改为已验证清单 + 仍未验证的部分（麒麟/openEuler/CentOS 7、`dnf`、SELinux）。

### Fixed

- **`sshd` 重复项语义搞反**：sshd 取**首次出现**的值（真机实测 `MaxAuthTries 3` 后跟 `7`，`sshd -T` 输出 3），
  而解析取"后者"、写入替换"最后一条"——结果改了不生效却报成功。改为首值解析 + 替换首条并注释后续重复行。
- **`package_state` 在 Debian 系永远读不到**：`-f=${Status}\n` 里的 `\n` 是真实换行，被远端命令的换行检查
  直接拒掉，规则恒为"读取失败"。改用 `dpkg-query -W` 按行解析，并修掉"子串命中"（`libcurl4` 顶替 `curl`）。
- **服务别名误判**：`systemctl is-enabled chronyd` 在 Ubuntu 返回 `alias`，实际 `chrony.service` 已启用；
  平台据此把已启用的时间同步判成未启用。改为跟随别名解析一次。
- **服务不存在被判不合规**：没装 telnet 的机器 `telnet.socket: not-found` 被当成"未停用"。改为
  `not-found`/`masked` 视为已满足"停用"类要求。
- **advisory 型检查编造结论**：拿不到漏洞库时（`unknown`）报"不合规"，等于无依据下结论。改为 `unknown`，
  且未知值不参与自动修复判定，但保留"禁止自动执行/必须人工"这类与读数无关的策略标签。
- **服务未安装时假装修复**：`systemctl enable` 失败会让整台主机回滚。改为先查 unit 是否存在，
  给出"未安装 auditd，请先装包"这类可执行的话；`disable` 遇到不存在的 unit 则如实记为无需操作。
- **sudo 失败无提示**：新增 `sudo` 需要口令 / 不在 sudoers 的映射，避免只看到一句 `exit 1`。
- **规则包校验自相矛盾**：`MODES` 白名单缺 `check`，而校验器自己会给无 remediate 的规则注入
  `mode=check`——导致"校验通过、入库后再校验必然失败"，新包无法切换。

### Security

- 提权只走 `sudo -n`（无 TTY 也无口令输入），需要口令时**立刻失败**而不是挂住任务线程；
  目标机未配 NOPASSWD 时行为明确，不静默降级为不提权。

## [1.0.0] — 2026-12-14

从原型升级为可交付正式版。这一版的核心变化不是"功能变多"，而是**把原型里所有假的地方换成真的**：
内存 JSON → SQLite 事务库；明文口令比对 → PBKDF2 + 会话哈希 + CSRF + 登录锁定；
假检查值 → 规则引擎 + `host_states` 真实状态迁移；写死结论 → 复验重读真实状态。

### Added

- **持久化**：SQLite（WAL + `synchronous=FULL`）单库 24 张表，自研迁移（`schema_migrations` + 迁移列表，3 个版本）。
- **规则引擎**：9 种检查器 + 8 种修复动作白名单，规则内**禁止写 Shell**；规则包整包校验（未知检查器/动作、
  Shell 元字符、编号重复、通道与动作不匹配一律拒绝加载）；蓝图只引用规则编号 + `overrides`，
  消除"蓝图说 644、规则说 600"的自相矛盾。
- **执行器抽象**：`Executor`（probe / read_states / apply / validate / rollback / snapshot）
  + `SimulateExecutor`（写 `host_states`，修复→复验是真实状态迁移）
  + `SSHExecutor`（系统 `ssh`、argv + `shlex.quote`、按资产独立 `known_hosts`、
  `StrictHostKeyChecking=yes`、远端 `/var/backups/chsm` 留底、失败自动回滚）。
- **交付主线落库**：交付单状态机（10 个状态）、体检快照、计划（含 digest 指纹与 `consumed_at`）、
  审批（SoD + 过期 + digest 变化 + 维护窗口校验）、任务（逐机逐步）、复验（区分"执行后仍未达标"与"需人工处理"）。
- **治理能力**：按环境收敛策略（生产默认要审批/要窗口/并发 2/灰度 1 台）、急停、单机失败隔离、
  `Idempotency-Key` 幂等、僵尸任务心跳收敛。
- **审计**：只追加 + SHA-256 哈希链 + SQLite 触发器禁止 `UPDATE`/`DELETE`，提供链校验与导出。
- **签字交付报告**：Markdown + 可打印 HTML，含版本冻结信息、计划指纹、报告 SHA-256、
  遗留风险、仿真边界声明、客户签字栏。
- **现场运维 CLI `scripts/chsmctl.py`**：`version` / `doctor`（10 项自检，每项带处理建议）/
  `backup`（在线一致性快照）/ `restore`（先备份当前再覆盖，跨版本需 `--force`）/
  `patch list|inspect|apply|rollback` / `audit verify` / `diag`（诊断包，不含凭据）。
- **补丁体系（可承诺部分）**：清单契约校验、逐文件 sha256、`from_versions` 精确匹配、
  受保护路径禁写（客户蓝图、运行数据、审计库、`.git`）、依赖与互斥检查、
  openssl 离线验签（未签名默认拒绝）、原子替换 + 失败自动还原、安装记录与审计留痕、一键回滚。
- **部署产物 `deployment/`**：Dockerfile（非 root、只用标准库、healthcheck 走自身只读接口）、
  docker-compose（内网应用 + nginx TLS 终止）、nginx 配置（HSTS、登录限速、转发头）、`.env.example`、
  入口脚本（数据目录可写检查 + 生产三件套护栏 + 启动前自检）。
- **测试**：`tests/test_units.py`（68 项纯函数单测）、`tests/api_flow.py`（60 项 HTTP 端到端回归，
  覆盖认证越权、CSRF、SoD、维护窗口、幂等、故障隔离与回滚、急停、复验、报告、审计链、漂移重现）。
- **文档**：`docs/07`（架构与运行手册）、`docs/08`（部署与升级）、`docs/adr/0003`（SQLite 取舍）、
  `docs/adr/0004`（执行器抽象）、`deployment/patches/README.md`（补丁契约）。

### Changed

- 前端全量重写为正式版界面：侧边栏导航、七步交付向导、审批中心、任务中心（逐步详情抽屉）、
  规则库、审计、系统自检、批量导入；顶部显式标注仿真/演示模式，避免把演示当生产。
- `README.md` 重写：明确 V1.0 的边界表，不再声称"原型"。
- 环境策略未声明环境名时**按生产处理**（fail-closed），未知环境不会降级为免审批。

### Fixed

- `execute` 幂等重放会把已收敛的单据退回"执行中"，导致任务终态被覆盖、单据既不能执行也不能复验。
- `sysctl_set_line` 对 `key = value`（等号带空格）与 `key/value`（斜杠写法）漏删，同一键留两行、后者生效。
- `demo/reset` 只补缺失状态、不还原基线，导致重置后体检结论仍是"无变更"；现支持 `reset_states`。
- 计划执行时按蓝图"猜"规则，改为显式传入规则包版本对应的规则集。
- 僵尸任务收敛改为真实心跳超时比较（此前是占位实现）。

### Security

- 口令 PBKDF2-HMAC-SHA256（210000 轮、16 字节随机盐），过短口令拒绝；
- 会话 token 只存 sha256；CSRF 双提交；登录 5 次失败锁定 15 分钟且失败也审计；
- 安全响应头（CSP、X-Frame-Options、nosniff、Referrer-Policy）与静态目录穿越防护；
- 补丁通道：未签名默认拒绝、受保护路径禁写、符号链接与 `..` 越界拒绝。

### Note

- `SSHExecutor` **未做真机联调**：文本改写与输出解析有单测，但未在麒麟 V10 / openEuler 等发行版实机验证，
  首次进场必须逐条核对 `task_steps`（`docs/08` §4）。
- 容器形态不适用 `chsmctl patch`（`/app` 属镜像内容），容器升级走新镜像（`docs/08` §6）。
- 补丁体系未实现：三路合并、SBOM/组合清单校验、断电续跑分批提交。带相关字段的包会被直接拒绝。

## [0.1.0] — 2026-12-14

原型（7 步交付向导 + 护栏，仿真执行器，数据存 JSON）。逐项边界见 `docs/06-prototype.md`。
结论已被 1.0.0 取代，保留作为演进记录。

## 规划阶段（V0.2 文档）

### Added
- 项目骨架与独立 git 仓库（`main`）。
- 需求基线：商用交付版 PRD V1.1（小白化交付向导、商用性需求、验收判据、版本切分）。
- 版本与补丁体系设计：6 类版本对象、4 类变更通道、补丁 manifest 契约、升级状态机、回滚边界、兼容契约、升级回归矩阵。
- Git 工作流与发版规范、能力地图、实施计划、质量门槛、自我批判记录。

### Changed
- 版本与补丁体系、git 规范经一轮对抗式自我批判修订至 V0.2：tag 命名空间与不可变、PONR 后前滚修复、恢复域隔离、升级自身的审批与急停、禁写/可合并路径拆分、三类冻结版本重放、组合兼容门禁、检查器契约冻结、payload 路径与原子性、密钥生命周期阻断门禁、契约基线与 MAJOR 专属契约、`degraded_readonly` 恢复出口（详见 `docs/05-adversarial-review.md`）。
