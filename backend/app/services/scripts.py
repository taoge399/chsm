"""自定义脚本库与执行（部署应用 / 运维脚本）。

定位：给「一键修复」之外的应用部署与一次性运维动作留一个受控入口，
例如部署 fail2ban、AnyLink 等。

安全边界：
- 脚本内容由具备权限的操作人显式编写/上传，平台不内置任何"自动生成"的命令；
- 支持两种来源：`content`（脚本内容存库）与 `path`（平台所在服务器上的绝对路径，
  每次执行时读取文件内容，改文件即生效——路径只在平台本机读取，不接受 URL）；
- 执行走执行器 `run_script`：脚本经 stdin 上传到目标机 /tmp、解释器执行、结束即删；
- 每次执行逐台记录退出码、耗时与输出（截断后落库），全程写审计日志；
- 脚本在目标机上的副作用**不会自动回滚**（与基线修复不同），执行前界面明确提示。
"""

from __future__ import annotations

import pathlib
import shlex
import threading

from ..core import db
from ..core.auth import require
from ..core.errors import ApiError, E_CONFLICT, E_NOT_FOUND, E_PARAM
from ..executors.base import SCRIPT_OUTPUT_LIMIT, get_executor
from . import assets as assets_svc

SHELLS = {"bash": "bash", "sh": "sh", "python3": "python3"}
SOURCE_KINDS = {"content", "path"}
MAX_CONTENT = 64 * 1024
MAX_ARGS = 512
MAX_HOSTS = 50


BUILTIN_SCRIPTS = [
    {
        "id": "SCR-BUILTIN-FAIL2BAN",
        "name": "部署 fail2ban（SSH 防爆破）",
        "description": "在 Debian/Ubuntu、RHEL/CentOS/openSUSE 上安装并启用 fail2ban，"
                       "写入 sshd 自动封禁策略：默认 1 分钟内登录失败 10 次封禁该 IP 1 小时"
                       "（参数依次可传 maxretry bantime findtime）；"
                       "发行版软件源没有 fail2ban 包（如 CTyunOS 厂商源不含 epel-release/fail2ban）时"
                       "自动回退为官方源码安装（需能访问 GitHub，可用环境变量 F2B_TARBALL_URL 指定镜像包地址）；"
                       "脚本末尾打印启用验证方法、封禁/解封命令与示例输出。",
        "category": "deploy",
        "source": "content",
        "shell": "bash",
        "default_args": "",
        "timeout": 600,
        "content": r"""#!/usr/bin/env bash
# CHSM 内置模板：安装并启用 fail2ban（sshd 防爆破）
# 参数：$1 = maxretry（默认 10），$2 = bantime（默认 1h），$3 = findtime（默认 1m）
set -euo pipefail
MAXRETRY="${1:-10}"
BANTIME="${2:-1h}"
FINDTIME="${3:-1m}"
# 源码回退安装参数：版本号与源码包地址可通过环境变量覆盖（内网环境可指向镜像包）
F2B_SOURCE_VERSION="${F2B_SOURCE_VERSION:-1.1.1}"
_f2b_source_installed=0

# 官方源码安装 fail2ban（发行版软件源没有该包时的回退路径）。
_f2b_source_install() {
  local ver="${F2B_SOURCE_VERSION}"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: 未找到 python3，无法源码安装 fail2ban；请先配置包含 fail2ban 的软件源后重试" >&2
    return 1
  fi
  local tmp
  tmp="$(mktemp -d)" || return 1
  # 下载地址：默认优先 codeload（少一次 301 跳转），其次 github archive；可用 F2B_TARBALL_URL 覆盖为镜像地址
  local urls=()
  if [ -n "${F2B_TARBALL_URL:-}" ]; then
    urls=("${F2B_TARBALL_URL}")
  else
    urls=(
      "https://codeload.github.com/fail2ban/fail2ban/tar.gz/refs/tags/${ver}"
      "https://github.com/fail2ban/fail2ban/archive/refs/tags/${ver}.tar.gz"
    )
  fi
  # GitHub 在部分国内主机上会偶发中断（curl 56 / 超时），按轮次重试并校验包完整（gzip -t）
  local _dl=0 _try _u
  for _try in 1 2 3 4; do
    for _u in "${urls[@]}"; do
      echo "下载 fail2ban 源码包（第 ${_try} 轮）：${_u}"
      rm -f "${tmp}/fail2ban.tar.gz"
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 120 -o "${tmp}/fail2ban.tar.gz" "${_u}" || true
      elif command -v wget >/dev/null 2>&1; then
        wget -q -T 20 -t 1 -O "${tmp}/fail2ban.tar.gz" "${_u}" || true
      fi
      if [ -s "${tmp}/fail2ban.tar.gz" ] && gzip -t "${tmp}/fail2ban.tar.gz" 2>/dev/null; then
        _dl=1
        break
      fi
    done
    [ "${_dl}" = "1" ] && break
    sleep 2
  done
  if [ "${_dl}" != "1" ]; then
    echo "ERROR: fail2ban 源码包下载失败（目标机可能无法访问 GitHub/外网）；可设置环境变量 F2B_TARBALL_URL 指向内网镜像包地址后重试" >&2
    rm -rf "${tmp}"
    return 1
  fi
  if ! tar -xzf "${tmp}/fail2ban.tar.gz" -C "${tmp}"; then
    echo "ERROR: fail2ban 源码包解压失败" >&2
    rm -rf "${tmp}"
    return 1
  fi
  local src="${tmp}/fail2ban-${ver}"
  if [ ! -f "${src}/setup.py" ]; then
    src="$(find "${tmp}" -maxdepth 2 -name setup.py -printf '%h\n' 2>/dev/null | head -n 1 || true)"
  fi
  if [ -z "${src}" ] || [ ! -f "${src}/setup.py" ]; then
    echo "ERROR: fail2ban 源码包结构异常，未找到 setup.py" >&2
    rm -rf "${tmp}"
    return 1
  fi
  echo "源码安装 fail2ban ${ver}（python3 setup.py install，日志 /tmp/chsm-fail2ban-install.log）…"
  local _log=/tmp/chsm-fail2ban-install.log
  if ! ( cd "${src}" && python3 setup.py install --prefix=/usr --sysconfdir=/etc --localstatedir=/var --without-tests >"${_log}" 2>&1 ); then
    echo "ERROR: fail2ban 源码安装失败，日志末尾：" >&2
    tail -n 30 "${_log}" >&2 || true
    rm -rf "${tmp}"
    return 1
  fi
  # 注册 systemd 服务单元：优先用源码包生成的 build/fail2ban.service（@BINDIR@ 已替换为 /usr/bin）
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    if [ -f "${src}/build/fail2ban.service" ]; then
      install -m 0644 "${src}/build/fail2ban.service" /etc/systemd/system/fail2ban.service
    elif [ -f "${src}/files/fail2ban.service.in" ]; then
      sed 's#@BINDIR@#/usr/bin#g' "${src}/files/fail2ban.service.in" > /etc/systemd/system/fail2ban.service
      chmod 0644 /etc/systemd/system/fail2ban.service
    fi
    systemctl daemon-reload || true
  fi
  rm -rf "${tmp}"
  command -v fail2ban-client >/dev/null 2>&1
}

if command -v fail2ban-client >/dev/null 2>&1; then
  echo "检测到 fail2ban 已安装：$(fail2ban-client --version 2>/dev/null | head -n 1 || true)，跳过安装步骤"
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  # 本机时钟落后于仓库签发时间时，apt 会报 "Release file ... is not valid yet / has expired"（退出码 100）；
  # 先正常更新/安装，失败时自动忽略仓库时间校验重试，并打印系统时间便于排查。
  echo "系统时间（UTC）：$(date -u '+%Y-%m-%d %H:%M:%S')"
  if ! apt-get update -y; then
    echo "WARN: apt-get update 失败（常见原因：本机系统时间偏差或仓库不可达），忽略仓库时间校验重试…" >&2
    apt-get -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false update -y
  fi
  # 安装可能被 unattended-upgrades / apt 自动更新占用 dpkg 锁，失败时等待后重试（最多约 60 秒）
  _f2b_installed=0
  for _try in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if apt-get install -y fail2ban; then
      _f2b_installed=1
      break
    fi
    if apt-get -o Acquire::Check-Date=false -o Acquire::Check-Valid-Until=false install -y fail2ban; then
      _f2b_installed=1
      break
    fi
    echo "WARN: fail2ban 安装失败（第 ${_try} 次），可能被后台更新占用 dpkg 锁，5 秒后重试…" >&2
    sleep 5
  done
  if [ "${_f2b_installed}" != "1" ]; then
    echo "ERROR: fail2ban 安装失败，请检查 dpkg 锁（/var/lib/dpkg/lock-frontend）与软件源后重试" >&2
    exit 1
  fi
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then _pkgmgr=dnf; else _pkgmgr=yum; fi
  _f2b_installed=0
  # 先按发行版常规路径：装 EPEL 仓库（RHEL/CentOS/Rocky/Alma 等），再从源里装 fail2ban。
  # 注意 epel-release 安装失败不中止（发行版可能已自带 EPEL，或厂商源根本不含它）。
  "${_pkgmgr}" install -y epel-release || true
  if "${_pkgmgr}" install -y fail2ban || "${_pkgmgr}" install -y fail2ban-server; then
    _f2b_installed=1
  fi
  if [ "${_f2b_installed}" != "1" ] && command -v fail2ban-client >/dev/null 2>&1; then
    _f2b_installed=1
  fi
  if [ "${_f2b_installed}" != "1" ]; then
    # 发行版源（含 EPEL）都没有 fail2ban：常见于 CTyunOS 这类厂商自建源既无 epel-release 也无 fail2ban，
    # 且其 python3 版本（如 3.11）与 EPEL9（python3.9）/EPEL10（python3.12）的 fail2ban 包依赖不匹配。
    # 回退：官方源码安装（fail2ban 为纯 Python，python3 setup.py install 即可）。
    echo "WARN: 发行版软件源未提供 fail2ban，改用官方源码安装 fail2ban ${F2B_SOURCE_VERSION:-1.1.1}…" >&2
    _f2b_source_install || { echo "ERROR: fail2ban 安装失败：软件源无可用包且源码安装未成功" >&2; exit 1; }
    _f2b_source_installed=1
  fi
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install fail2ban
else
  echo "未识别的包管理器，请手工安装 fail2ban" >&2
  exit 1
fi

# 源码安装的上游默认按 paths-debian.conf 取 sshd 日志 /var/log/auth.log，
# 在 RHEL 系（日志为 /var/log/secure）会找不到日志文件；按本机实际存在的日志显式指定。
_F2B_SSHD_EXTRA=""
if [ "${_f2b_source_installed}" = "1" ]; then
  for _lp in /var/log/secure /var/log/auth.log; do
    if [ -f "${_lp}" ]; then
      _F2B_SSHD_EXTRA="logpath = ${_lp}
backend = polling"
      echo "检测到 SSH 日志 ${_lp}，[sshd] 显式指定 logpath 并使用 polling 后端"
      break
    fi
  done
fi

mkdir -p /etc/fail2ban
cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime = ${BANTIME}
findtime = ${FINDTIME}
maxretry = ${MAXRETRY}
backend = auto
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port = ssh
${_F2B_SSHD_EXTRA}
EOF

if command -v systemctl >/dev/null 2>&1; then
  systemctl enable fail2ban
  systemctl restart fail2ban
  systemctl --no-pager status fail2ban | head -n 15 || true
else
  service fail2ban restart || /etc/init.d/fail2ban restart
  chkconfig fail2ban on 2>/dev/null || true
fi

# 重启后等 fail2ban 服务端就绪再查询 jail 状态（最多 10 秒）
_F2B_READY=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if fail2ban-client status sshd 2>/dev/null; then
    _F2B_READY=1
    break
  fi
  sleep 1
done
if [ "${_F2B_READY}" != "1" ]; then
  echo "ERROR: fail2ban 已安装并尝试启动，但 sshd jail 未就绪；请检查：journalctl -u fail2ban -n 50 --no-pager" >&2
  exit 1
fi

echo "fail2ban 部署完成（策略：${FINDTIME} 内失败 ${MAXRETRY} 次封禁 ${BANTIME}），已设置开机自启"
cat <<'EOF'

==================== 自动封禁策略 ====================
# 当前生效策略：同一 IP 在 findtime 时间窗内 sshd 登录失败达到 maxretry 次，
# 立即封禁该 IP，封禁时长 bantime。默认：1 分钟内失败 10 次 -> 封禁 1 小时。
# 规则文件：/etc/fail2ban/jail.local（[DEFAULT] 与 [sshd]），127.0.0.1/8 ::1 已默认放行。
# 封禁落地方式：iptables/nftables 防火墙规则（fail2ban 自动管理），到期自动解封。

==================== 启用验证与使用方法 ====================
# 1) 服务状态：应显示 active (running)，且开机自启已开启
systemctl status fail2ban --no-pager
systemctl is-enabled fail2ban        # 期望输出：enabled
fail2ban-client get sshd maxretry    # 查看生效阈值（默认 10）
fail2ban-client get sshd findtime    # 查看统计时间窗（默认 60 秒）
fail2ban-client get sshd bantime     # 查看封禁时长（默认 3600 秒）

# 2) 查看 sshd 防护规则与封禁情况（示例输出）
fail2ban-client status sshd
# Status for the jail: sshd
# |- Filter
# |  |- Currently failed: 0
# |  |- Total failed:     3
# |  `- File list:        /var/log/auth.log
# `- Actions
#    |- Currently banned: 0
#    |- Total banned:     0
#    `- Banned IP list:

# 3) 手动封禁 / 解封 / 全部解封（把示例 IP 换成实际地址）
fail2ban-client set sshd banip 203.0.113.10      # 手动封禁（可用于验证策略）
fail2ban-client set sshd unbanip 203.0.113.10    # 解除封禁
fail2ban-client unban --all                      # 解除全部封禁

# 4) 查看日志与封禁记录
journalctl -u fail2ban -n 30 --no-pager
grep -E ' (Ban|Unban) ' /var/log/fail2ban.log | tail -n 20

# 5) 调整策略：重跑本脚本并传参 maxretry bantime findtime（如 5 12h 10m），
#    或编辑 /etc/fail2ban/jail.local 后执行 systemctl restart fail2ban
# 注意：SSH 不是 22 端口时，把 jail.local 中 [sshd] 的 port 改为实际端口；
#       管理机 IP 建议加入 [DEFAULT] 的 ignoreip（空格分隔），避免误封自己。
#       规则已写入 /etc/fail2ban/jail.local，重新执行本脚本会按新参数覆盖该文件。
#       调整阈值/时长后，已封禁 IP 仍按原时长到期；可执行 fail2ban-client unban --all 清空后按新策略重新统计。
============================================================
EOF
""",
    },
    {
        "id": "SCR-BUILTIN-ANYLINK",
        "name": "部署 AnyLink SSL VPN（示例模板）",
        "description": "AnyLink 单机部署骨架：创建运行账号与目录、解包、注册 systemd 服务。"
                       "示例模板需按实际环境调整：发布包地址通过环境变量 ANYLINK_PKG_URL 提供，"
                       "执行前请先准备好 /etc/anylink/conf.toml。",
        "category": "deploy",
        "source": "content",
        "shell": "bash",
        "default_args": "2.14.0 8800",
        "timeout": 600,
        "content": r"""#!/usr/bin/env bash
# CHSM 内置示例模板：AnyLink SSL VPN 部署骨架（请按实际环境确认后再执行）
# 参数：$1 = 版本号，$2 = 监听端口（默认 8800）
# 说明：AnyLink 的发布包地址随版本/架构变化，这里不写死下载地址；
#       请预先通过环境变量 ANYLINK_PKG_URL 指向发布包（或先手工把包放到 /opt/anylink）。
set -euo pipefail
VERSION="${1:-}"
PORT="${2:-8800}"
if [ -z "$VERSION" ]; then
  echo "用法：脚本参数填写 AnyLink 版本号（例如 2.14.0），可选第二参数为监听端口" >&2
  exit 2
fi

id anylink >/dev/null 2>&1 || useradd -r -s /sbin/nologin anylink
install -d -m 755 /opt/anylink /etc/anylink /var/log/anylink

if [ -n "${ANYLINK_PKG_URL:-}" ]; then
  curl -fSL "$ANYLINK_PKG_URL" -o /tmp/anylink.tgz
  tar -xzf /tmp/anylink.tgz -C /opt/anylink --strip-components=1
  rm -f /tmp/anylink.tgz
elif [ ! -f /opt/anylink/anylink ]; then
  echo "未找到 /opt/anylink/anylink：请设置 ANYLINK_PKG_URL 或先把发布包解压到 /opt/anylink" >&2
  exit 3
fi
chown -R anylink:anylink /opt/anylink /var/log/anylink

cat > /etc/systemd/system/anylink.service <<EOF
[Unit]
Description=AnyLink SSL VPN
After=network.target

[Service]
User=anylink
WorkingDirectory=/opt/anylink
ExecStart=/opt/anylink/anylink -conf=/etc/anylink/conf.toml
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable anylink.service
[ -f /etc/anylink/conf.toml ] || echo "提醒：尚未创建 /etc/anylink/conf.toml（监听 ${PORT}、证书、数据库）"
echo "AnyLink ${VERSION} 文件与服务单元已就位；配置完成后执行 systemctl start anylink"
""",
    },
]


def _row_to_script(row: dict, *, with_content: bool = True) -> dict:
    out = {
        "id": row["id"],
        "name": row["name"],
        "description": row.get("description") or "",
        "category": row.get("category") or "deploy",
        "source": row.get("source") or "content",
        "path": row.get("path") or "",
        "shell": row.get("shell") or "bash",
        "default_args": row.get("default_args") or "",
        "timeout": int(row.get("timeout") or 300),
        "builtin": bool(row.get("builtin")),
        "created_by": row.get("created_by"),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if with_content:
        out["content"] = row.get("content") or ""
    return out


def ensure_builtin() -> None:
    """启动时补齐内置模板（按固定 ID 幂等，不覆盖用户改过的内容）。

    内置模板做兼容性修正时（如 fail2ban 安装脚本兼容本机时钟偏差引发的 apt
    仓库时间校验失败），对从未被用户修改过的内置脚本（updated_at == created_at）
    同步为新内容；用户改过的保持原样。
    """
    now = db.utcnow()
    for item in BUILTIN_SCRIPTS:
        row = db.query_one("SELECT * FROM scripts WHERE id=?", (item["id"],))
        if row:
            untouched = bool(row.get("builtin")) and row.get("updated_at") == row.get("created_at")
            if untouched and (row.get("content") != item["content"]
                              or row.get("description") != item.get("description") or ""):
                db.update("scripts", "id", item["id"], {
                    "name": item["name"],
                    "description": item["description"],
                    "content": item["content"],
                    "shell": item.get("shell") or "bash",
                    "default_args": item.get("default_args") or "",
                    "timeout": int(item.get("timeout") or 600),
                })
            continue
        db.insert("scripts", {
            "id": item["id"],
            "name": item["name"],
            "description": item["description"],
            "category": item.get("category") or "deploy",
            "source": "content",
            "path": None,
            "content": item["content"],
            "shell": item.get("shell") or "bash",
            "default_args": item.get("default_args") or "",
            "timeout": int(item.get("timeout") or 600),
            "builtin": 1,
            "created_by": "system",
            "created_at": now,
            "updated_at": now,
        })


def _raw(script_id: str) -> dict:
    row = db.query_one("SELECT * FROM scripts WHERE id=? AND deleted_at IS NULL", (script_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "脚本不存在或已删除", 404)
    return row


def list_scripts() -> list[dict]:
    rows = db.query(
        "SELECT * FROM scripts WHERE deleted_at IS NULL ORDER BY builtin DESC, created_at ASC, rowid ASC"
    )
    return [_row_to_script(r) for r in rows]


def get_script(script_id: str) -> dict:
    return _row_to_script(_raw(script_id))


def validate_script_payload(payload: dict, *, partial: bool = False) -> dict:
    """校验并归一化脚本字段；返回可直接落库的字段子集。"""
    data: dict = {}
    if not partial or "name" in payload:
        name = str(payload.get("name") or "").strip()
        if not name:
            raise ApiError(E_PARAM, "请填写脚本名称", 422)
        if len(name) > 120:
            raise ApiError(E_PARAM, "脚本名称过长（最多 120 字）", 422)
        data["name"] = name
    if "description" in payload or not partial:
        desc = str(payload.get("description") or "").strip()
        if len(desc) > 500:
            raise ApiError(E_PARAM, "脚本描述过长（最多 500 字）", 422)
        data["description"] = desc
    if "source" in payload or not partial:
        source = str(payload.get("source") or "content").strip().lower()
        if source not in SOURCE_KINDS:
            raise ApiError(E_PARAM, f"未知脚本来源：{source}", 422, hint="可选 content（脚本内容）/ path（服务器路径）")
        data["source"] = source
    if "shell" in payload or not partial:
        shell = str(payload.get("shell") or "bash").strip().lower()
        if shell not in SHELLS:
            raise ApiError(E_PARAM, f"不支持的解释器：{shell}", 422, hint="可选：bash / sh / python3")
        data["shell"] = shell
    if "timeout" in payload or not partial:
        raw_timeout = payload.get("timeout", 300)
        if raw_timeout in (None, ""):
            raw_timeout = 300
        try:
            timeout = int(raw_timeout)
        except (TypeError, ValueError):
            raise ApiError(E_PARAM, "超时时间必须是整数（秒）", 422)
        if not 5 <= timeout <= 3600:
            raise ApiError(E_PARAM, "超时时间需在 5-3600 秒之间", 422)
        data["timeout"] = timeout
    if "default_args" in payload or not partial:
        args = str(payload.get("default_args") or "").strip()
        if len(args) > MAX_ARGS:
            raise ApiError(E_PARAM, f"默认参数过长（最多 {MAX_ARGS} 字符）", 422)
        if "\n" in args or "\r" in args:
            raise ApiError(E_PARAM, "默认参数不能包含换行", 422)
        data["default_args"] = args
    source = data.get("source")
    if "content" in payload and payload.get("content") is not None:
        content = payload.get("content")
        if not isinstance(content, str):
            raise ApiError(E_PARAM, "脚本内容必须是字符串", 422)
        if len(content) > MAX_CONTENT:
            raise ApiError(E_PARAM, f"脚本内容过大（最多 {MAX_CONTENT // 1024} KB）", 422)
        data["content"] = content
    if "path" in payload or source == "path":
        raw_path = str(payload.get("path") or "").strip()
        if raw_path:
            if len(raw_path) > 500 or "\n" in raw_path or "\r" in raw_path:
                raise ApiError(E_PARAM, "脚本路径不合法", 422)
            if not pathlib.Path(raw_path).is_absolute():
                raise ApiError(E_PARAM, "脚本路径必须是绝对路径", 422,
                               hint="例如 Linux 上的 /opt/chsm-scripts/deploy.sh")
            data["path"] = raw_path
        elif not partial:
            data["path"] = ""
        elif source == "path":
            raise ApiError(E_PARAM, "来源为「脚本路径」时必须填写绝对路径", 422)
    return data


def _check_source_complete(fields: dict, existing: dict | None) -> None:
    source = fields.get("source") or (existing or {}).get("source") or "content"
    if source == "path":
        path = fields.get("path") or (existing or {}).get("path") or ""
        if not path:
            raise ApiError(E_PARAM, "来源为「脚本路径」时必须填写绝对路径", 422)
        if not pathlib.Path(path).is_file():
            raise ApiError(E_PARAM, f"脚本路径不存在或不是文件：{path}", 422,
                           hint="请确认路径位于平台所在服务器上，且运行平台的账号可读")
        fields["source"] = "path"
        if "content" in fields:
            fields.pop("content")  # 路径来源不使用内嵌内容
    else:
        content = fields.get("content")
        if content is None:
            content = (existing or {}).get("content") or ""
        if not content.strip():
            raise ApiError(E_PARAM, "请填写脚本内容，或把来源改为「脚本路径」", 422)
        fields["source"] = "content"
        fields["content"] = content
        fields["path"] = None


def create_script(payload: dict, user: dict) -> dict:
    require(user, "order.write", "新增脚本")
    fields = validate_script_payload(payload)
    _check_source_complete(fields, None)
    now = db.utcnow()
    script_id = db.next_id("SCR")
    row = {
        "id": script_id,
        "name": fields["name"],
        "description": fields.get("description", ""),
        "category": str(payload.get("category") or "deploy").strip()[:30] or "deploy",
        "source": fields["source"],
        "path": fields.get("path"),
        "content": fields.get("content"),
        "shell": fields.get("shell", "bash"),
        "default_args": fields.get("default_args", ""),
        "timeout": fields.get("timeout", 300),
        "builtin": 0,
        "created_by": user["username"],
        "created_at": now,
        "updated_at": now,
    }
    db.insert("scripts", row)
    from ..core import audit

    audit.audit(user["username"], "script.created", script_id,
                detail={"name": row["name"], "source": row["source"], "shell": row["shell"]})
    return get_script(script_id)


def update_script(script_id: str, payload: dict, user: dict) -> dict:
    require(user, "order.write", "修改脚本")
    existing = _raw(script_id)
    fields = validate_script_payload(payload, partial=True)
    _check_source_complete(fields, existing)
    fields["updated_at"] = db.utcnow()
    db.update("scripts", "id", script_id, fields)
    from ..core import audit

    audit.audit(user["username"], "script.updated", script_id, detail={"fields": sorted(fields)})
    return get_script(script_id)


def delete_script(script_id: str, user: dict) -> None:
    require(user, "order.write", "删除脚本")
    existing = _raw(script_id)
    if existing.get("builtin"):
        raise ApiError(E_CONFLICT, "内置示例脚本不能删除", 409, hint="可以修改内容后保存，或新建自己的脚本")
    db.update("scripts", "id", script_id, {"deleted_at": db.utcnow(), "updated_at": db.utcnow()})
    from ..core import audit

    audit.audit(user["username"], "script.deleted", script_id, detail={"name": existing["name"]})


def resolve_content(script: dict) -> tuple[str, str | None]:
    """取脚本实际要下发的文本；路径来源在每次执行时重新读取。"""
    if script.get("source") == "path":
        raw_path = str(script.get("path") or "").strip()
        if not raw_path:
            return "", "脚本路径为空"
        p = pathlib.Path(raw_path)
        if not p.is_absolute():
            return "", "脚本路径必须是绝对路径"
        if not p.is_file():
            return "", f"脚本路径不存在或不是文件：{raw_path}"
        try:
            return p.read_text(encoding="utf-8"), None
        except (OSError, UnicodeDecodeError) as exc:
            return "", f"读取脚本文件失败：{exc}"
    content = script.get("content") or ""
    if not content.strip():
        return "", "脚本内容为空"
    return content, None


def _clean_ids(asset_ids, max_count: int = MAX_HOSTS) -> list[str]:
    if not isinstance(asset_ids, list) or not asset_ids:
        raise ApiError(E_PARAM, "请至少选择一台主机", 422)
    clean: list[str] = []
    for item in asset_ids:
        if not isinstance(item, str) or not item.strip():
            raise ApiError(E_PARAM, "主机编号必须是非空字符串数组", 422)
        aid = item.strip()
        if aid not in clean:
            clean.append(aid)
    if len(clean) > max_count:
        raise ApiError(E_PARAM, f"一次最多操作 {max_count} 台主机", 422)
    return clean


def _run_public(row: dict, hosts: list[dict] | None = None) -> dict:
    data = {
        "id": row["id"],
        "script_id": row.get("script_id"),
        "script_name": row["script_name"],
        "args": row.get("args") or "",
        "status": row["status"],
        "stop_requested": bool(row.get("stop_requested")),
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "finished_at": row.get("finished_at"),
        "summary": db.dec(row.get("summary"), {}),
    }
    if hosts is not None:
        data["hosts"] = hosts
    return data


def run_script(script_id: str, asset_ids, args, user: dict) -> dict:
    require(user, "task.run", "执行脚本")
    script = get_script(script_id)
    clean = _clean_ids(asset_ids)
    args_text = "" if args is None else str(args).strip()
    if len(args_text) > MAX_ARGS:
        raise ApiError(E_PARAM, f"脚本参数过长（最多 {MAX_ARGS} 字符）", 422)
    if "\n" in args_text or "\r" in args_text:
        raise ApiError(E_PARAM, "脚本参数不能包含换行", 422)
    try:
        shlex.split(args_text)
    except ValueError as exc:
        raise ApiError(E_PARAM, f"脚本参数格式不合法：{exc}", 422)
    content, err = resolve_content(script)
    if err:
        raise ApiError(E_PARAM, err, 422)
    assets = [assets_svc.raw_asset(aid) for aid in clean]  # 不存在的主机直接 404，不创建半截记录

    run_id = db.next_id("SR")
    now = db.utcnow()
    db.insert("script_runs", {
        "id": run_id, "script_id": script_id, "script_name": script["name"],
        "args": args_text, "status": "running", "stop_requested": 0,
        "created_by": user["username"], "created_at": now,
    })
    for idx, asset in enumerate(assets):
        db.insert("script_run_hosts", {
            "id": f"{run_id}-H{idx + 1:03d}", "run_id": run_id, "asset_id": asset["id"],
            "hostname": asset["hostname"], "status": "pending", "seq": idx,
        })
    from ..core import audit

    audit.audit(user["username"], "script.run_started", run_id,
                detail={"script": script["name"], "script_id": script_id, "hosts": len(assets),
                        "args": args_text})
    snapshot = dict(script)
    threading.Thread(target=_execute, args=(run_id, snapshot, content, assets, args_text),
                     name=f"script-{run_id}", daemon=True).start()
    return get_run(run_id)


def _execute(run_id: str, script: dict, content: str, assets: list[dict], args_text: str) -> None:
    ex = get_executor()
    arg_list = shlex.split(args_text)
    rows = db.query("SELECT * FROM script_run_hosts WHERE run_id=? ORDER BY seq", (run_id,))
    success = failed = skipped = 0
    for row in rows:
        run_row = db.query_one("SELECT stop_requested FROM script_runs WHERE id=?", (run_id,))
        if run_row and run_row["stop_requested"]:
            db.update("script_run_hosts", "id", row["id"], {
                "status": "skipped", "error": "已急停，未执行", "finished_at": db.utcnow()})
            skipped += 1
            continue
        db.update("script_run_hosts", "id", row["id"], {"status": "running", "started_at": db.utcnow()})
        try:
            asset = db.query_one("SELECT * FROM assets WHERE id=?", (row["asset_id"],)) or {}
            res = ex.run_script(asset, content=content, shell=script.get("shell") or "bash",
                                args=arg_list, timeout=int(script.get("timeout") or 300))
            ok, exit_code, output, detail, duration = res.ok, res.exit_code, res.output, res.detail, res.duration_ms
        except Exception as exc:  # noqa: BLE001 - 单机异常不能拖垮整批
            ok, exit_code, output, detail, duration = False, None, "", f"执行异常：{exc}", 0
        db.update("script_run_hosts", "id", row["id"], {
            "status": "success" if ok else "failed",
            "exit_code": exit_code,
            "duration_ms": duration,
            "output": (output or "")[:SCRIPT_OUTPUT_LIMIT],
            "error": None if ok else detail,
            "finished_at": db.utcnow(),
        })
        if ok:
            success += 1
        else:
            failed += 1

    run_row = db.query_one("SELECT stop_requested FROM script_runs WHERE id=?", (run_id,))
    stopped = bool(run_row and run_row["stop_requested"])
    if stopped:
        status = "stopped"
    elif failed == 0 and success > 0:
        status = "success"
    elif success == 0:
        status = "failed"
    else:
        status = "partial"
    summary = {"success": success, "failed": failed, "skipped": skipped, "total": len(rows)}
    db.update("script_runs", "id", run_id, {
        "status": status, "finished_at": db.utcnow(),
        "summary": summary,
    })
    from ..core import audit

    audit.audit("system", "script.run_finished", run_id, result=status, detail=summary)


def stop_run(run_id: str, user: dict) -> dict:
    require(user, "task.run", "急停脚本任务")
    row = db.query_one("SELECT * FROM script_runs WHERE id=?", (run_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "执行记录不存在", 404)
    if row["status"] != "running":
        raise ApiError(E_CONFLICT, "任务已结束，无需急停", 409)
    db.update("script_runs", "id", run_id, {"stop_requested": 1})
    from ..core import audit

    audit.audit(user["username"], "script.run_stopped", run_id)
    return get_run(run_id)


def get_run(run_id: str) -> dict:
    row = db.query_one("SELECT * FROM script_runs WHERE id=?", (run_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "执行记录不存在", 404)
    hosts = db.query("SELECT * FROM script_run_hosts WHERE run_id=? ORDER BY seq", (run_id,))
    out_hosts = [{
        "id": h["id"], "asset_id": h["asset_id"], "hostname": h["hostname"], "status": h["status"],
        "exit_code": h.get("exit_code"), "duration_ms": h.get("duration_ms"),
        "output": h.get("output") or "", "error": h.get("error"),
        "started_at": h.get("started_at"), "finished_at": h.get("finished_at"),
    } for h in hosts]
    return _run_public(row, out_hosts)


def list_runs(limit: int = 20) -> list[dict]:
    rows = db.query("SELECT * FROM script_runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (max(1, min(int(limit), 100)),))
    return [_run_public(r) for r in rows]
