# 部署与升级手册 — CHSM V1.0

> **适用性说明**：本文基于 V1.0 正式版编写。`slim` 分支内部精简版已移除审批/职责分离与补丁体系，
> 文中涉及「两个账号（运维+审批）」「§6 升级与打补丁（`chsmctl patch`）」「审计链校验」的章节不再适用；
> 部署、纳管、备份恢复仍适用。当前架构与运行说明见 `docs/07-architecture-and-runbook.md`。

面向实施人员。目标：一个没参与过开发的人，照本文能在客户现场把平台装起来、纳管第一批主机、
做完一次变更、并且知道出问题时按哪个按钮。

配套：运行手册见 `docs/07-architecture-and-runbook.md`；补丁契约见 `docs/03`。

---

## 1. 部署前检查（15 分钟，别跳）

| 项 | 要求 | 怎么确认 |
|---|---|---|
| 操作系统 | Linux x86_64（Rocky/openEuler/Ubuntu/Debian/麒麟）或 Windows Server | `cat /etc/os-release` |
| Python | 3.11 及以上（**只用标准库，无需 pip 安装任何包**） | `python3 -V` |
| 磁盘 | 平台自身 ≥ 2 GB；`var/` 建议 ≥ 20 GB（审计与报告长期增长） | `df -h` |
| 端口 | 8788（应用）、8443（HTTPS） | `ss -lntp \| grep -E '8788\|8443'` |
| 时间同步 | 必须开启（审计时间戳是证据） | `timedatectl status` |
| 证书 | 生产必须有服务器证书；验收可自签 | 见 `deployment/nginx/certs/README.md` |
| 人员 | 平台仅管理员一个角色，由管理员完成核查、加固与复核；重要变更建议双人复核并留痕 | 单管理员模式的取舍 |
| 出网 | 平台不要求出网；真实下发只需能到被管主机的 22 端口 | `nc -z <主机> 22` |

> 生产三件套：`CHSM_ENV=production`、登录后立即修改默认初始口令（或在首次启动前用 `CHSM_ADMIN_PASSWORD` 覆盖）、`CHSM_COOKIE_SECURE=1`。
> 任意一项没设对，容器入口或自检会直接拦下来——这是设计，不是故障。

---

## 2. 裸机 / 虚拟机部署

```bash
# 1) 放置代码（示例路径）
sudo mkdir -p /opt/chsm && sudo chown "$USER" /opt/chsm
cp -r chsm/* /opt/chsm/ && cd /opt/chsm

# 2) 初始化（建库、建账号、校验规则包）
python3 -m venv .venv && . .venv/bin/activate
python3 scripts/chsmctl.py doctor          # 先看自检，别急着起服务

# 3) 生产参数
cat > .env <<'EOF'
CHSM_ENV=production
CHSM_ADMIN_PASSWORD=<至少 8 位的初始管理员口令>
CHSM_COOKIE_SECURE=1
CHSM_EXECUTOR=ssh
CHSM_HOST=127.0.0.1
CHSM_PORT=8788
EOF
set -a && . ./.env && set +a

# 4) 启动（先前台跑，确认无报错再交给 systemd）
python3 run.py
```

首次启动管理员账号为 `admin`，默认初始口令 `Chsm@2026`（可用 `CHSM_ADMIN_PASSWORD` 覆盖）：
登录 → 立即改密。

### systemd 单元

```ini
# /etc/systemd/system/chsm.service
[Unit]
Description=CHSM 主机安全管理平台
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=chsm
WorkingDirectory=/opt/chsm
EnvironmentFile=/opt/chsm/.env
ExecStart=/opt/chsm/.venv/bin/python /opt/chsm/run.py
Restart=on-failure
RestartSec=5
# 加固：平台只需要读写自己的 var 目录
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=/opt/chsm/var

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now chsm
sudo systemctl status chsm --no-pager
python3 scripts/chsmctl.py doctor
```

---

## 3. Docker Compose 部署

```bash
cd deployment
cp .env.example .env
vi .env                      # 至少确认 CHSM_COOKIE_SECURE=1，并设置 CHSM_ADMIN_PASSWORD 或首登后立即改密

mkdir -p nginx/certs
# 生产放入正式证书；验收可自签：
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout nginx/certs/server.key -out nginx/certs/server.crt \
  -subj "/C=CN/O=CHSM/CN=chsm.local"

# var 目录属主必须是容器内 uid 10001，否则启动即报"数据目录不可写"
mkdir -p ../var && sudo chown -R 10001:10001 ../var

docker compose --env-file .env up -d --build
docker compose ps                    # 两个容器都应是 healthy/running
docker compose logs -f chsm
```

访问 `https://<服务器>:8443`，HTTP（8080）会自动跳转。

**容器形态的三个注意点**：

1. 不要给容器 `privileged`，也不要挂宿主机 `~/.ssh`。真实下发时把只读凭据目录挂到 `/app/var/ssh`。
2. `var/` 用绑定挂载，`chsmctl backup` 在宿主机上直接跑就能备份，不需要进容器。
3. 容器内的 `/app` 是镜像内容，**补丁通道不适用于容器形态**——见 §6。

---

## 4. 纳管第一批主机

1. 登录 → 主机管理 → 新增主机，**只需填写「管理 IP + SSH 用户名 + 密码」**（SSH 端口默认 22）：
   平台会自动连接主机读取主机名、操作系统名称/版本、系统族、架构，并判断提权方式（root / 免密 sudo / 口令 sudo）；
   环境默认「初始交付」。确认主机指纹后即完成纳管。也可用"批量导入"上传 CSV。
2. **口令登录**：需要平台运行环境安装 `paramiko`（`pip install paramiko`，Docker 镜像已内置）。
   主机口令用 `var/.vault-key` 加密后存入数据库，接口不回显；请妥善保管该密钥文件并与数据库分开备份。
3. **公钥方式（可选）**：旧资产或未录入口令的主机仍走系统 ssh（`BatchMode=yes`），私钥放在运行平台的账号下
   （`~/.ssh/id_ed25519` 或 ssh-agent，也可在 `~/.ssh/config` 里为该主机指定 `IdentityFile`）；
   通过 CSV 导入填写 `credential_ref` 为登录用户名即可。验证：`ssh -o BatchMode=yes <user>@<ip> 'id'`。
4. **提权**：普通账号读不到 `/etc/shadow`、`sshd -T` 返回 Permission denied、写不了配置。
   口令登录时系统会自动探测：root 直接不提权；有 NOPASSWD 用 `sudo -n`；否则尝试 `sudo -S` 用同一口令提权。
   公钥方式则需在目标机为该账号配置 NOPASSWD（`sudo -n` 拿不到口令）：

   ```bash
   # 目标机上执行（一条独立文件，撤销只需删它）
   echo 'deploy ALL=(root) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/90-chsm
   sudo chmod 0440 /etc/sudoers.d/90-chsm && sudo visudo -c
   # 验证
   ssh -o BatchMode=yes deploy@<ip> 'sudo -n true && echo ok'
   ```
5. 建交付单前建议先跑"仅检查"蓝图（`bp-check-linux`），确认体检结果与主机实际情况对得上——
   如果对不上，说明读状态的命令在这个发行版上不适用，先修执行器再谈修复。
6. **兼容性结论**：快速纳管时按「发行版 + 主版本 + 架构」真机验证白名单判定，白名单只包含
   `docs/09` 有真机记录的 7 套 x86_64 系统（Ubuntu 26.04、Ubuntu 22.04、CentOS 8、CentOS 6.8、
   CTyunOS 4 25.07、openEuler 22.03、openSUSE Leap 16.0）；命中才自动标记为 `verified`，
   可直接选择 L1 / L2 蓝图，其余（含 Debian、Kylin、Rocky、AlmaLinux、Anolis、OpenCloudOS、
   CentOS Stream、各 aarch64 及 `other`）一律 `pending`，只允许"仅检查"蓝图。
   如需调整，由系统管理员在「主机管理 → 编辑主机 → 系统兼容性」修改（会写审计）。

---

## 5. 第一次变更（验收必做）

按 `docs/07` §4 的七步走一遍。注意三件事：

- 生产环境计划必须由**另一个账号**审批，并勾选"在维护窗口内执行"；
- 执行时先灰度 1 台，看 `task_steps` 里 apply → validate → reload 的真实输出；
- 复验里如果出现"执行后仍未达标"，说明修复动作没生效，别急着签报告，先查那台机。

---

## 6. 升级与打补丁

### 6.1 两条通道，先选对

| 部署形态 | 升级方式 | 回滚方式 |
|---|---|---|
| 裸机 / 虚拟机 | `chsmctl patch apply`（原地替换文件，带备份） | `chsmctl patch rollback <id>` |
| Docker Compose | 构建新版本镜像并 `up -d`（`CHSM_TAG` 换版本） | 用旧镜像 tag 重新 `up -d` |

容器形态不推荐原地打补丁：容器重建会丢掉对 `/app` 的修改，看起来"回滚成功了其实什么都没变"。

### 6.2 补丁安装标准动作（裸机）

```bash
python3 scripts/chsmctl.py version                      # 记录当前版本
python3 scripts/chsmctl.py backup                       # 先备份，再动手
python3 scripts/chsmctl.py patch inspect deployment/patches/P-2026.001
# 预检结论必须是"可以安装"；有阻塞项就先解决，不要加 --force 硬上
python3 scripts/chsmctl.py patch apply deployment/patches/P-2026.001 --yes
sudo systemctl restart chsm
python3 scripts/chsmctl.py doctor                       # 全绿
python3 scripts/chsmctl.py audit verify                 # 链完整
# 观察 10 分钟：登录、工作台、一次只读体检
```

出问题：

```bash
python3 scripts/chsmctl.py patch rollback P-2026.001 --yes
sudo systemctl restart chsm && python3 scripts/chsmctl.py doctor
```

### 6.3 补丁包从哪来

发布方用 `scripts/build_patch.py` 生成目录，用发布私钥签名 `checksums.sha256` 得到 `signature`，
再 `tar czf` 分发。现场只信任 `deployment/pubkeys/*.pub` 里的公钥。

**未签名补丁默认拒绝安装。** 应急时才能用 `--allow-unsigned`，且会写进审计——
这不是"灵活"，是留痕。

### 6.4 平台版本与规则包的区别

- 平台代码升级：走补丁/release 通道，影响功能与缺陷。
- 规则包（`rules/packs/`）更新：只改"检查什么、怎么修"，不动平台代码。
  现场可直接放入新规则包目录，平台启动时校验并加载；校验不过会整包拒绝，并在自检里指出是哪一条。

---

## 7. 备份与恢复

### 7.1 备份

```bash
python3 scripts/chsmctl.py backup                 # → var/backups/chsm-backup-<版本>-<时间>.tar.gz
```

备份内容是：数据库一致性快照（在线热备，不中断服务）、`rules/` 规则包快照、`VERSION`、
以及一份 `manifest.json`（版本、schema 版本、各表条数、数据库 SHA-256）。

**备份里没有什么**（别指望它兜底）：

- 主机侧的真实配置：不在平台里，平台只记录"末次读到什么值"；
- 主机凭据（`var/ssh/`）：刻意不打包，避免备份介质变成凭据泄露源；
- 已生成的报告文件：报告可由单据重放生成，不占备份体积。

### 7.2 恢复

```bash
sudo systemctl stop chsm                       # 必须先停服务
python3 scripts/chsmctl.py restore var/backups/chsm-backup-1.0.0-20261214-160419.tar.gz --yes
sudo systemctl start chsm
python3 scripts/chsmctl.py doctor
```

恢复会先自动把**当前**数据库另存为 `var/backups/pre-restore-<时间>.db`，恢复错了还能退回去。
跨版本恢复必须加 `--force` 并先读 §6 的降级说明。

### 7.3 RPO / RTO 怎么承诺

平台不做定时备份（避免"以为配了其实没跑"）。备份频率由现场的定时任务决定，RPO 等于备份间隔。
**在客户确认备份频率之前，不要在验收文件里写 RPO 数字**——`CONSTRAINTS.md` 把这类无判据的数值
列为发布阻断项。

---

## 8. 回滚决策树

```
出问题了
├─ 页面打不开 / 500 连续出现
│   ├─ 刚装过补丁 → patch rollback → 重启 → doctor
│   └─ 没装补丁   → 看 var/server.log → doctor → 回滚到最近备份
├─ 登录全失败
│   ├─ 刚改过 CHSM_COOKIE_SECURE → 改回 0（仅 HTTP 验收环境）
│   └─ 账号被锁 → chsmctl（或 cli.py）user unlock
├─ 某台主机执行失败
│   ├─ 该机已自动回滚 → 看 task_steps 的失败原因，修好再重跑该单
│   └─ 回滚也失败     → 人工上机，按报告里"遗留风险"清单处理
└─ 审计链校验失败
    └─ 立即停服，按安全事件处理，从备份恢复（不要试图"修"审计表）
```

---

## 9. 验收清单（逐项打勾，签字用）

- [ ] `chsmctl doctor` 9 项检查无硬错误，告警项已解释或已消除
- [ ] 生产三件套已设：`CHSM_ENV=production` / 管理员初始口令已设置或已改密 / `CHSM_COOKIE_SECURE=1`
- [ ] 用户列表仅 admin 一个管理员账号；管理员默认口令已改
- [ ] 已用"仅检查"蓝图对全部纳管主机体检，结论与人工抽查一致
- [ ] 已完成一次完整的七步交付，包含审批分离与维护窗口确认
- [ ] 复验结论与报告一致；报告含版本冻结信息、计划指纹、报告 SHA-256、客户签字栏
- [ ] `chsmctl audit verify` 通过，条数与实际操作次数相符
- [ ] 已配置定时备份，并**实际恢复演练过一次**
- [ ] 已按 §8 决策树做一次回滚演练（补丁回滚 + 备份恢复各一次）
- [ ] 遗留风险清单（禁止自动执行项、需人工处理项）已逐条告知客户
- [ ] 明确告知客户：仿真模式结论不等于主机达标（如现场仍用仿真）
