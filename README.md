# CHSM — CloudHost Security Manager（内部精简版）

主机安全基线体检与修复工具，内部团队自用。一台装在内网的单机 Web 工具：
**选主机 → 一键体检 → 一键/逐项修复 → 复验 → 导出报告**。

> 分支 `slim`。相对 `main` 的 V1.0 正式版，去掉了交付单、审批/职责分离、维护窗口、补丁体系、
> 规则包签名与灰度切换、审计哈希链；平台只保留一个管理员角色（拥有全部功能权限），无演示账号与演示数据。
> 后台仍保留计划指纹、执行前备份、单机失败自动回滚、幂等键与操作日志。

## 快速开始

```bash
cd chsm
python run.py                     # http://127.0.0.1:8788
```

默认走 **SSH 真实执行**通道（`CHSM_EXECUTOR=ssh`）。首次启动（库为空）只创建一个管理员账号 `admin`：

- 默认初始口令为 `Chsm@2026`（用户名 `admin`），首登后请及时改密；
- 也可用 `CHSM_ADMIN_PASSWORD`（至少 8 位）在首次启动前覆盖初始口令。

平台仅保留管理员一种角色，主机管理、体检、修复、复验、漏洞扫描、脚本部署、报告、系统设置全部功能可用；
不预置任何演示主机、演示账号或演示入口。

**新增主机只需提供「管理 IP + SSH 用户名 + 密码」**：平台自动连接主机识别主机名、操作系统名称/版本、系统族、架构与提权方式
（root / 免密 sudo / 口令 sudo），核对并登记主机指纹后完成纳管。口令使用 `var/.vault-key` 加密后存库，接口不回显。
口令登录依赖 `paramiko`（`pip install paramiko`；Docker 镜像已内置）；走系统公钥的旧方式无需额外依赖。
仅需本地演练/回归时可显式使用仿真通道：`CHSM_EXECUTOR=simulate python run.py`。

## 界面与主流程

侧边栏 7 项：**安全总览 / 主机管理 / 体检与修复 / 漏洞扫描 / 脚本部署 / 安全报告 / 系统设置**。

1. 安全总览：4 个 KPI + 合规环形图与环境分布 + 风险主机 + 5 步工作流程 + 最近操作时间线。
2. 主机管理：新增、CSV 导入、测试连通、信任主机指纹、删除；可设环境与提权方式（`none`/`sudo`）。
3. 体检与修复：主机卡片可单选或多选（全选/清空）。单选一台 → 选蓝图 → 一键体检 → 看检查项表 →
   每项「修复此项」或「一键修复」→ 复验；体检与复验期间均显示实时进度条（阶段、已读/已复验规则数、百分比、耗时）；多选后「批量体检」逐台只读体检并各自生成记录，
   单台失败隔离，结果可按台点「查看详情」进入单机修复/复验。执行中可急停；任一主机修复失败自动回滚。
4. 漏洞扫描：**软件本体不带漏洞数据**，运行期从公开源（OSV.dev 各发行版生态 + Canonical Ubuntu CVE OVAL）
   同步生成紧凑库 `var/vuln/vuln-db.jsonl.gz`（全量约 23.8 MB，覆盖 8 个发行版 65 万条「发行版 × 发布版本 × 包」
   记录）。扫描时只读采集主机 `/etc/os-release`、已安装软件包（dpkg/rpm/apk 及 dpkg 源包名）、内核与监听端口，
   按**本发行版官方安全通告给出的修复版本**做精确版本比较（已装版本 < 修复版本才命中），规避上游版本区间导致的
   回移植误报；同步库未收录的 RPM 发行版（如 CTyunOS、麒麟、Alibaba Cloud Linux）改读目标机仓库自带的
   安全通告（`dnf updateinfo`，只读）比对，修复版本与严重级来自发行版自己的仓库元数据；仓库不提供安全通告
   元数据或无法读取时明确标注原因并只做高危监听端口检查。命中项带严重级别、
   置信度、组件版本、修复版本、比对基线与参考链接；支持多选主机、历史扫描回看。同步未进行前回退到内置基础
   规则库（`rules/vulnerability/vuln-db.json`，6 条常见组件 CVE 版本区间 + 12 条端口规则），覆盖有限、命中项仍属疑似。**内核版本与模块流 /
   ESM 等定制通道未覆盖**，结果仍需结合业务复核。
   同一页面另有**「应用漏洞」页签**（公网暴露面主动探测）：与系统漏洞互补，不读取主机内软件包，而是从网络侧
   主动连接目标地址。默认探测资产登记的业务（私网）IP，未登记时回退管理 IP；业务私网 IP 完全无响应且另登记了不同的管理 IP 时，自动回退管理 IP 重试并标注来源（也可在界面显式切换为管理 IP）；
   内置纯 Python 标准库探测引擎（`services/netprobe.py`：TCP connect + 服务横幅 + TLS/HTTP 指纹，**不依赖 nmap
   或 python-nmap**），默认扫描 141 个常用端口，识别 SSH / HTTP(S) / MySQL / Redis / Memcached / Docker /
   Elasticsearch 等服务与版本、TLS 证书与 HTTP 标题；按 `rules/appvuln/app-vuln.json`（6 条公开版本边界明确的
   CVE + 29 条高危端口 + 4 类未授权访问 + 证书/旧协议/安全响应头配置检查）生成风险项，并按端口归组展示证据与
   处置建议。只读探测：不登录、不爆破、不执行漏洞利用、不修改主机；版本横幅可能被隐藏/伪造或发行版已回移植补丁，
   命中项属于「疑似」，需人工复核。应用漏洞库可从 NVD API 2.0 在线同步（`POST /api/v1/appscan/sync`，管理员，后台执行，
   约 8~10 分钟，本实例实测 514.7 s；或命令行 `python -c "import sys; sys.path.insert(0,'backend'); from app.services import appvulnsync; print(appvulnsync.sync())"`）：
   按 `library_products` 定义的 57 个常见对外服务/中间件/Web 组件产品与 CPE 映射拉取 CVE 与版本区间（均经 NVD 实测有条目才收录），
   存为数据目录下的 `appvuln/app-vuln-db.json.gz`（数据目录不入库，重装/换机后需重新同步），扫描时与内置规则合并（同 CVE 去重）。
   探测引擎当前能自动识别这 57 个产品中的 30 个（`netprobe.RECOGNIZED_PRODUCTS`），其余 27 个产品仅同步 NVD 记录、
   引擎不会产出对应指纹（本轮未扩展指纹）；NVD 按上游版本区间匹配、未考虑发行版回移植补丁，命中项仍为「疑似」，需结合系统漏洞扫描与发行版公告复核。
   同步时丢弃无版本边界的 `*` / `-` 区间，并保守跳过与 OS / 硬件平台 AND 组合的配置，避免把「全版本」历史条目误报为新版本命中。
5. 脚本部署：执行自定义脚本部署应用（如 AnyLink、fail2ban），内置 2 个示例模板（AnyLink 为骨架模板，
   不含真实下载地址，需自行补全；fail2ban 模板安装后自动设为开机自启并重启生效，默认策略为 1 分钟内
   登录失败 10 次封禁该 IP 1 小时，末尾打印启用验证、封禁/解封命令、日志查看方法与示例输出）。脚本支持「内容存库」或「路径引用」（平台服务器绝对路径，执行时重新读取，
   不接受 URL）；解释器 bash/sh/python3，可设超时与默认参数；逐台记录退出码、耗时与截断输出（16000 字符），
   支持急停（当前主机执行结束后生效）。**脚本副作用不会自动回滚**，界面有明确警示。
6. 安全报告：按最近一次运行生成报告，支持 JSON / Markdown / HTML 预览与下载。
7. 设置：改口令、平台信息、规则包重载、自检、用户列表、操作日志。

对应接口：`GET /api/v1/assets/{id}/state`、`POST /api/v1/assets/{id}/check`、
`POST /api/v1/checks`（批量体检 `{asset_ids, blueprint_id?}`）、
`POST /api/v1/assets/{id}/fix`（可带 `codes` 只修指定项；支持 `run_id` 与 `Idempotency-Key`）、
`POST /api/v1/assets/{id}/verify`、`GET /api/v1/assets/{id}/report?format=json|md|html`、
`GET|POST /api/v1/scripts`、`GET|POST|DELETE /api/v1/scripts/{id}`、`POST /api/v1/scripts/{id}/run`、
`GET /api/v1/script-runs`、`GET /api/v1/script-runs/{id}`、`POST /api/v1/script-runs/{id}/stop`、
`GET /api/v1/vuln/db`、`POST /api/v1/vuln/sync`（管理员，后台同步）、`POST /api/v1/vuln/scan`、
`GET /api/v1/vuln/scans`、`GET /api/v1/vuln/scans/{id}`；
应用漏洞扫描：`GET /api/v1/appscan/meta`、`POST /api/v1/appscan/scan`（可带 `target_mode`、`ports`、`deep`）、
`POST /api/v1/appscan/sync`（管理员，后台同步 NVD 应用漏洞库）、
`GET /api/v1/appscan/scans`、`GET /api/v1/appscan/scans/{id}`；
天翼云只读关联：`GET|POST /api/v1/cloud/ctyun`、`POST /api/v1/cloud/ctyun/test`、`GET /api/v1/cloud/ctyun/instances`、
`POST /api/v1/cloud/ctyun/sync-hosts`、`POST /api/v1/cloud/ctyun/scan`、`POST /api/v1/assets/{id}/cloud/bind|unbind`。

## 基线标准

基线主标准是本平台自研的 **CHSM-HSB（CHSM Host Security Baseline，CHSM 主机安全基线）v1.0**，
内置规则包 `rp-2026.12.4`（70 条规则，含 2 条天翼云云主机只读检查；SELinux 强制模式与 journald 持久化检查已按用户要求移出基线）；每条规则首项挂自研基线的等级引用，同时映射公开行业标准，
报告逐项展示：

| 标准 | 说明 |
|---|---|
| **CHSM-HSB v1.0（自研主标准）** | `L1 基础合规级`（32 条，新机交付）/ `L2 生产加固级`（70 条，生产主机）；按账户口令、SSH、内核参数、服务、高危端口暴露、防火墙、日志审计、文件系统、补丁、云资源安全（VPC 子网/安全组）等控制域组织 |
| 等保 2.0 三级（GB/T 22239-2019 安全计算环境） | 条款级映射：8.1.4.1 身份鉴别 / .2 访问控制 / .3 安全审计 / .4 入侵防范 |
| CIS Linux Benchmark | 章节级映射：1 初始设置 / 2 服务 / 3 网络配置 / 4 日志审计 / 5 访问认证授权 |
| ISO/IEC 27001:2022 Annex A | 控制项级参考映射（如 A.5.15、A.5.17、A.8.5、A.8.9、A.8.15） |

蓝图 3 套（4.5.0）：`bp-std-linux`（CHSM-HSB L1，32 条）→ `bp-hardened-linux`（CHSM-HSB L2，全量 70 条）→
`bp-check-linux`（只读核查）；推荐只按兼容性与环境决定（未验证→只读核查，生产/预生产→L2，测试/交付→L1）。

> **来源声明**：CHSM-HSB 为本平台自研基线，阈值为通用推荐值；等保条款、CIS 章节、ISO 控制项均为
> 人工对照的近似映射，不构成测评或认证结论，也不承诺与任何第三方控制台检查项或评分公式一致。
> 平台/云控制台侧项目中，已关联天翼云云主机的主机支持通过只读 OpenAPI 检查 VPC 子网可扩展性（≥2 个子网，或单子网为 VPC 真子集）与安全组入方向最小化（CLOUD-001 / CLOUD-002）；其余项目（快照、密钥对、监控告警等）不在自动检查范围，需人工核对。
> 完整映射表、阈值与未覆盖边界见 **`docs/10-baseline-standards.md`**。

## 漏洞库同步（数据外置）

软件本体不含漏洞数据，`var/vuln/` 初始为空。同步方式二选一：

```bash
# 1. 页面：管理员登录 → 漏洞扫描 → 「同步漏洞库」
# 2. 命令行（可配 cron / 离线目录）：
python tools/vuln_sync.py --list
python tools/vuln_sync.py                 # 在线从 OSV.dev / Canonical OVAL 下载并生成 var/vuln/vuln-db.jsonl.gz
python tools/vuln_sync.py --from-dir D:/cache   # 用本地已下载的原始文件（*.all.zip、ubuntu-*.oval.xml.bz2）
```

- 数据源：OSV.dev 的 Debian / Alpine / Rocky Linux / AlmaLinux / Red Hat / openEuler / openSUSE 生态，以及
  Canonical Ubuntu CVE OVAL（focal / jammy / noble / resolute，即 20.04 / 22.04 / 24.04 / 26.04）。单源失败不影响其他源；全部失败不覆盖旧库。
  Ubuntu 16.04 / 18.04 不在已同步 series 白名单内，扫描结果明确降级为「已同步库未收录，仅检查端口」，不会显示为「发行版修复版本库」。
- 每个源下载、转换完成后立即删除原始文件，只保留 gzip 紧凑库（约 23.8 MB；空库首次加载约 3 秒）。
- 依赖仅 Python 标准库（`urllib` / `gzip` / `bz2` / `xml.etree` / `sqlite3`）；同步过程写审计 `vuln.sync`。
- 边界：同步库未收录的 RPM 发行版读取目标机 `dnf updateinfo` 仓库安全通告，目标机无 dnf / 仓库无 updateinfo 时仅做端口检查；内核 CVE、模块流（RHEL EUS/EUS 之外子通道）、Ubuntu ESM、代码仓库依赖包不在比对范围。
- 风险标注（P1-4）：CentOS / CentOS Stream 仍映射到 RHEL 同步库，但 CentOS Stream 的包版本与模块流可能与 RHEL 官方修复版本存在差异，**存在误报/漏报风险**；扫描结果的比对基线与命中项说明会标注该提示，建议结合目标机 `dnf updateinfo` 与发行版公告复核。

## 测试与自检

```bash
python tests/test_units.py        # 449 项纯函数单测（比较语义/配置改写/缺失状态/账户与哈希解析/rpm 提供关系/指纹去重/SysV 与 openSUSE 兼容/规则包校验/蓝图/回滚/版本比较（dpkg/rpm/apk）/同步库转换与比对/监听端口解析/脚本字段校验/NVD CPE 应用漏洞库解析与匹配/无界区间与平台限定跳过/增量同步失败保留旧记录/探测引擎可识别产品实测/0 命中口径/fail2ban 源码回退路径）
python tests/api_flow.py          # 151 项 HTTP 端到端回归（自起临时服务，跑完整主流程 + 安全与输入边界）
python tests/regression.py        # 静态契约回归（路由/规则包/蓝图/构建复现/前端/迁移/文档数字，秒级）
python tests/regression.py --full # 串跑上面两套动态回归并核对文档里写的断言数
python scripts/chsmctl.py doctor  # 现场自检，每项带处理建议
python scripts/chsmctl.py backup  # 一致性备份包
python scripts/build_baseline_pack.py  # 重新生成基线规则包 rp-2026.12.4 与 3 套蓝图
```

端到端回归覆盖：单管理员登录与 401/404、体检、单项修复、计划消费后再次修复被拒、复验、
一键修复后 `still_bad==0`、三种格式报告与报告幂等、标准依据展示、蓝图推荐与部署形态归并、幂等键
隔离、管理员重载规则与自检、操作日志、旧接口（orders/approvals）返回 404；以及安全与边界回归：
未登录 401、安全响应头、Cookie CSRF 校验与 Bearer 免 CSRF、静态路径穿越、非法/超大请求体、
畸形字段类型不产生 500、改密后旧会话全部失效、注销后令牌失效、连续失败 5 次账号锁定 423。
静态回归 `tests/regression.py` 覆盖跨文件契约：路由注册唯一、规则包与引擎白名单一致、每条规则状态键唯一、
蓝图引用与全量展开、构建脚本可逐字节复现规则包与蓝图、前端 onclick 函数与资源版本一致、迁移链连续且幂等、
文档记录的规则/断言数与实测一致。

## 零第三方依赖

Python 3.11+ 标准库 + 免构建原生 JS。`python run.py` 即可运行，无需 pip / npm。
取舍与迁移路径见 `docs/adr/0002`、`docs/adr/0003`。

## 真实主机下发

默认 `CHSM_EXECUTOR=ssh`（SSH 真实下发，不连仿真状态）。仅演练/回归时切回仿真：

```bash
CHSM_EXECUTOR=simulate python run.py
```

真机联调覆盖四个系统族、七台次主机（记录见 `docs/09`）：Ubuntu 26.04.1 / 22.04.5（debian 族）、
CentOS Linux 8 / CentOS 6.8（rhel 族，后者为无 systemd 的 SysV 老系统、OpenSSH 5.3）、CTyunOS 4 25.07、
openEuler 22.03 LTS-SP3、openSUSE Leap 16.0（suse 族）。规则包 70 条中，68 条主机侧规则具备真机只读复核与修复验证记录（其中 2026-12-22 按操作系统安全配置规范新增的 9 条已在 Ubuntu 26.04.1 真机验证
历史/资源限制/内核参数/SSH 端口检查；PAM 规则由执行器单测覆盖；原 72 条中的 FW-003 SELinux 强制模式与 LOG-004 journald 持久化已按用户要求从基线移出）；CLOUD-001/002 为云侧只读检查（不进入主机修复）。`config_value`、`kernel_module`、`sshd_config`
读取与 `set_config`（改写 `/etc/login.defs`、新建 `pwquality.conf`）已真机实测，`install_packages` 的
`apt-get` 路径已真机验证（`chrony`），`bp-std-linux` 全部可自动/确认项一键修复成功、复验 `still_bad=0`；
`bp-hardened-linux` 只读体检完成（当时另测过一套等效的厂商定制蓝图，已随去厂商化移除）。`disable_module` 因目标机均无已加载的无用模块仍未真机触发，仅有
单测与仿真覆盖；`dnf` / `zypper` 装包、SELinux 开启场景、麒麟 V10 / CentOS 7 等边界见 `docs/07` §7
与 `docs/10` §7。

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
| **`docs/10-baseline-standards.md`** | **自研基线 CHSM-HSB、70 条规则与等保/CIS/ISO 27001 映射、阈值、未覆盖边界** |
| `docs/08-deploy-and-upgrade.md` | 部署、纳管、首次变更、备份恢复（补丁章节已过时） |
| `docs/09-real-machine-validation.md` | 真机联调记录 |
| `docs/01-charter.md` ~ `docs/06-prototype.md` | V1.0 阶段的历史文档（审批/补丁/审计链已移除） |
| `docs/adr/0001~0004` | 决策记录 |
| `CHANGELOG.md` | 变更日志（最新在上） |

## 目录骨架

```
backend/app/
  core/          config / db（SQLite+迁移）/ auth / audit / errors / http（路由与安全头）
  rules/         规则引擎：检查器与修复动作白名单、规则包校验、比较语义
  executors/     Executor 接口 + SimulateExecutor + SSHExecutor
  services/      assets / blueprints / planner / execution / orders / reports / policy / system / vulnscan / vulnsync / vulnver / appscan / appvuln / appvulnsync / netprobe
  api/routes.py  全部 REST 路由（只做鉴权与参数校验）
  cli.py         后端运维命令（doctor / rules / user）
frontend/        免构建原生 JS 单页（7 导航：安全总览 / 主机管理 / 体检与修复 / 漏洞扫描 / 脚本部署 / 安全报告 / 系统设置）
tools/           vuln_sync.py（命令行同步漏洞库）
rules/           packs/（版本化规则包，当前 rp-2026.12.4）+ blueprints/（蓝图，只引用规则编号 + overrides）+ appvuln/（应用漏洞规则包 + NVD 产品 CPE 映射）+ vulnerability/（内置基础规则库）
deployment/      Dockerfile / docker-compose / nginx
scripts/         chsmctl.py（现场运维 CLI）、build_baseline_pack.py（基线规则包生成器）
tests/           test_units.py（纯函数）、api_flow.py（端到端）、regression.py（静态契约回归）
agent/           主机 Agent（V1.1，未实现，目录留空）
```

## Git 约定（摘要）

- 独立 git 仓库，trunk-based：`main` 始终可发布；短生命周期 `feature/*`、`fix/*`。
- Conventional Commits，原子提交；详见 `docs/04-git-and-release.md`。
