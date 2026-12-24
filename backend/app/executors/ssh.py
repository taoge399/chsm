"""SSH 执行器：真实下发到 Linux 主机。

安全边界（这是"能不能上生产"的关键，不是可选优化）：
- 认证只走系统 ssh 公钥 / ssh-agent，平台不保存主机口令；
- 主机指纹必须已登记（known_hosts 按资产隔离），默认 StrictHostKeyChecking=yes，
  未登记直接失败而不是"首次自动信任"——避免中间人；
- 远端命令一律 argv 列表 + shlex.quote 转义后交给远端 shell，平台永不拼接未转义字符串；
- 每条命令都有超时，超时即失败，不允许挂死任务线程；
- 修复前先备份到 /var/backups/chsm，写 sshd_config 后必须 sshd -t 通过才 reload。

诚实标注：本执行器在本项目开发环境（Windows，无目标 Linux 主机）**未做实机联调**，
仅有单元测试覆盖解析/改写/命令构建与失败路径（见 tests/test_units.py）。
首次上生产前必须按 docs/07 §6 的联调清单逐项验证。
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import re
import secrets
import shlex
import socket
import subprocess
import time

from ..core import config, db, vault
from ..rules import engine
from ..services import advisory_text, vulnver
from .base import ActionResult, Executor, Probe, ScriptResult, StateRead, truncate_output

BACKUP_DIR = "/var/backups/chsm"
SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-chsm.conf"
SYSCTL_PERSIST = "/etc/sysctl.d/99-chsm.conf"
MODPROBE_FILE = "/etc/modprobe.d/chsm-disable.conf"
# openSUSE Leap 16 等把包自带的 login.defs 放在 /usr/etc，/etc/login.defs 不存在时
# shadow 会回退读取 vendor 文件（strace 实测：/usr/etc/login.defs + /etc/login.defs.d）。
# 读取时按实际生效文件取值；写入时从 vendor 文件拷贝一份再改，避免只写一行把其它默认值冲掉。
CONFIG_VENDOR_FALLBACK = {"/etc/login.defs": "/usr/etc/login.defs"}


# ------------------------------------------------------------------ 纯函数（可单测）

def sshd_parse(content: str) -> dict[str, str]:
    """解析 sshd_config：**先出现者生效**，注释跳过。

    这条语义在真机实测过（Ubuntu 26.04 / OpenSSH 10.2）：同一文件里写
    `MaxAuthTries 3` 再写 `MaxAuthTries 7`，`sshd -T` 输出 3；`PermitRootLogin`
    同理取第一条。此前按"后者生效"解析，会把重复项的判断整体反过来。
    """
    out: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        if key in out:  # 先出现者生效，后续重复行不影响结果
            continue
        out[key] = parts[1].strip() if len(parts) == 2 else "yes"
    return out


def sshd_set(content: str, key: str, value: str) -> str:
    """改写指定配置项，保证**生效值**就是目标值。

    sshd 取首次出现的值，所以必须替换第一条生效行，并把后面的重复行注释掉。
    若像以前那样替换最后一条，最早那一行仍然生效——写完了、报成功了、值没变。
    """
    lines = content.splitlines()
    replaced = False
    for i, line in enumerate(lines):
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        if raw.split(None, 1)[0].lower() == key.lower():
            if not replaced:
                lines[i] = f"{key} {value}"
                replaced = True
            else:
                lines[i] = f"# {line}  # chsm: 重复项，先出现者生效，本行已失效"
    if not replaced:
        if lines and lines[-1].strip():
            lines.append("")
        lines.append(f"{key} {value}")
    return "\n".join(lines) + "\n"


def sshd_includes_dropin(content: str) -> bool:
    """主配置是否 Include 了 drop-in 目录（Ubuntu/Debian 云镜像默认有）。

    有 drop-in 时不能改主配置：`Include` 出现在主配置中部，展开顺序决定谁生效，
    往主配置尾部追加经常压不过 `50-cloud-init.conf`，写进去也不生效。
    """
    for line in content.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        parts = raw.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "include" and "sshd_config.d" in parts[1]:
            return True
    return False


def wrap_privilege(privilege: str | None, argv: list[str]) -> list[str]:
    """按资产声明的提权方式给远端命令加前缀。

    `sudo -n` 是刻意的：平台用 BatchMode（无 TTY、无口令输入），需要口令时必须
    立刻失败而不是把任务线程挂死；因此目标机须为该账号配置 NOPASSWD。
    """
    if (privilege or "none").strip().lower() == "sudo":
        return ["sudo", "-n", "--", *argv]
    return argv


def sysctl_set_line(content: str, key: str, value: str) -> str:
    """写入 sysctl 配置项：按「键」而不是按字面量去重。

    现网 sysctl.conf 常见 `net.ipv4.ip_forward = 1`（等号带空格）和
    `net/ipv4/ip_forward=1`（斜杠写法）两种格式，按 `key=` 做前缀匹配会漏删，
    结果同一键留两行、后出现的生效——所以这里必须先归一化再比较。
    """
    want = key.replace("/", ".").strip()
    out: list[str] = []
    for line in content.splitlines():
        text = line.strip()
        if text and not text.startswith("#") and "=" in text:
            have = text.split("=", 1)[0].strip().replace("/", ".")
            if have == want:
                continue
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    out.append(f"{key}={value}")
    return "\n".join(out) + "\n"


def parse_uid0(output: str) -> str:
    names = [n.strip() for n in output.split() if n.strip()]
    return ",".join(sorted(names)) or "none"


# 各 Linux 发行版默认自带的 GID 0 账户：root 及 halt/operator/shutdown/sync。
# 这些账户属于系统基线自带，不应被判为「额外的 GID 0 特权账户」。
GID0_STD_ACCOUNTS = frozenset({"root", "halt", "operator", "shutdown", "sync"})


def parse_gid0_accounts(passwd_output: str, group_output: str = "") -> str:
    """把 GID 0 账户/组的读取结果归一为判定值（与规则 expect=root 比较）。

    - /etc/passwd 中主组 GID 为 0 的账户：只有 GID0_STD_ACCOUNTS 之外的才报出；
    - /etc/group 中 GID 为 0 的组：只允许 root，其他组名一律报出（即使与默认账户同名）；
    - 返回值始终包含 root，无额外项时为 "root"（合规），否则如 "ops2,root"（不合规）。
    """
    users = {n.strip() for n in passwd_output.split() if n.strip()}
    groups = {n.strip() for n in group_output.split() if n.strip()}
    extra_users = users - GID0_STD_ACCOUNTS
    extra_groups = groups - {"root"}
    names = sorted(extra_users | extra_groups | {"root"})
    return ",".join(names)


def parse_empty_password(output: str) -> str:
    names = [n.strip() for n in output.split() if n.strip()]
    return ",".join(sorted(names)) or "none"


def _split_addr_port(local: str) -> tuple[str, int | None]:
    """把 ss/netstat 的本地地址字段拆成 (host, port)；去掉 %iface 与方括号。"""
    local = (local or "").strip()
    if ":" not in local:
        return "", None
    host, _, port_s = local.rpartition(":")
    host = host.split("%", 1)[0].strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if host in ("*", ""):
        host = "0.0.0.0"
    try:
        port = int(port_s)
    except ValueError:
        return host, None
    return host, port


def parse_listeners(output: str) -> list[tuple[str, str, int]]:
    """解析 `ss -lntu` 或 `netstat -lntu` 输出，返回 [(proto, host, port)]。"""
    out: list[tuple[str, str, int]] = []
    for line in (output or "").splitlines():
        toks = line.split()
        if len(toks) < 4:
            continue
        netid = toks[0].lower()
        if netid not in ("tcp", "udp", "tcp6", "udp6"):
            continue
        proto = "tcp" if netid.startswith("tcp") else "udp"
        if netid in ("tcp6", "udp6"):
            local = toks[3]  # netstat：Proto Recv-Q Send-Q Local ...
        elif toks[1].upper() in ("LISTEN", "UNCONN"):
            local = toks[4]  # ss：Netid State Recv-Q Send-Q Local ...
        else:
            local = toks[3]
        host, port = _split_addr_port(local)
        if port is None:
            continue
        out.append((proto, host, port))
    return out


def _is_loopback(host: str) -> bool:
    return host.startswith("127.") or host in ("::1", "localhost")


def listening_ports_value(listeners: list[tuple[str, str, int]], ports: list[str],
                          scope: str = "any") -> str:
    """把命中的监听端口拼成状态值；无命中返回 none。

    scope=any 时任意监听（含回环）都算命中；scope=external 时只算非回环监听
    （0.0.0.0 / :: / 具体网卡 IP），用于数据库、缓存等允许本机使用但不应对外开放的端口。
    """
    want = {str(p).strip() for p in ports if str(p).strip()}
    hits: set[str] = set()
    for proto, host, port in listeners:
        if str(port) not in want:
            continue
        if scope == "external" and _is_loopback(host):
            continue
        hits.add(f"{port}/{proto}@{host}")
    if not hits:
        return "none"
    return ",".join(sorted(hits, key=lambda x: (int(x.split("/", 1)[0]), x)))


def parse_socket_units(output: str) -> dict[int, str]:
    """解析 `systemctl list-sockets --no-legend --no-pager`：{端口: socket unit}。"""
    mapping: dict[int, str] = {}
    for line in (output or "").splitlines():
        toks = line.split()
        if not toks:
            continue
        # 老版本 systemd 行首带 LISTEN 列，新版本（--no-legend）直接是地址列
        if toks[0].upper() == "LISTEN":
            toks = toks[1:]
        if len(toks) < 2:
            continue
        _host, port = _split_addr_port(toks[0])
        unit = toks[1]
        if port is not None and unit.endswith(".socket"):
            mapping.setdefault(port, unit)
    return mapping


def parse_listener_procs(output: str) -> list[dict]:
    """解析带进程信息的 `ss -lntup` 或 `netstat -lntup` 输出。

    返回 [{proto, host, port, proc, pid}]。进程信息只有 root 才能看到全部，
    读不到 pid 时 pid=None，调用方据此提示人工确认而不是盲杀。
    """
    out: list[dict] = []
    for line in (output or "").splitlines():
        toks = line.split()
        if len(toks) < 5:
            continue
        netid = toks[0].lower()
        if netid not in ("tcp", "udp", "tcp6", "udp6"):
            continue
        proto = "tcp" if netid.startswith("tcp") else "udp"
        if toks[1].upper() in ("LISTEN", "UNCONN"):
            # ss：Netid State Recv-Q Send-Q Local Peer Process
            local = toks[4]
            rest = " ".join(toks[5:])
        else:
            # netstat：Proto Recv-Q Send-Q Local Foreign State PID/Program
            local = toks[3]
            rest = " ".join(toks[5:])
        host, port = _split_addr_port(local)
        if port is None:
            continue
        proc, pid = "", None
        m = re.search(r'users:\((.*)\)', rest)
        if m:
            first = re.search(r'\("([^"]*)",pid=(\d+)', m.group(1))
            if first:
                proc, pid = first.group(1), int(first.group(2))
        if pid is None:
            nm = re.search(r'(?:^|\s)(\d+)/(\S+)', rest)
            if nm:
                pid, proc = int(nm.group(1)), nm.group(2)
        out.append({"proto": proto, "host": host, "port": port, "proc": proc, "pid": pid})
    return out


# 平台绝不能自动停用的基础服务（防止误改自定义端口等场景切断接入或系统底座）
_PROTECTED_UNITS = {
    "ssh.service", "sshd.service", "ssh.socket", "sshd.socket",
    "dbus.service", "dbus.socket", "systemd-logind.service", "systemd-journald.service",
    "systemd-journald.socket", "systemd-udevd.service", "systemd-networkd.service",
    "systemd-resolved.service", "systemd-networkd.socket", "systemd-resolved.socket",
}


def protected_port_unit(unit: str, proc: str = "") -> bool:
    """判断 unit/进程是否属于禁止自动停用的基础服务。"""
    u = (unit or "").strip().lower()
    p = (proc or "").strip().lower()
    if p in ("ssh", "sshd"):
        return True
    if u in _PROTECTED_UNITS:
        return True
    base = u.split(".", 1)[0]
    return base in ("ssh", "sshd")


def os_family_of(*tokens: str) -> str:
    """把 os-release 的 ID / ID_LIKE / 发行版名称归并为平台系统族。"""
    words: set[str] = set()
    for token in tokens:
        words.update(w.strip().lower() for w in re.split(r"[\s,]+", token or "") if w.strip())
    if words & {"kylin", "neokylin", "kylinsec"}:
        return "kylin"
    if "openeuler" in words or any(w.startswith("openeuler") for w in words):
        return "openeuler"
    if words & {"opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "sled", "suse"}:
        return "suse"
    if words & {"debian", "ubuntu", "linuxmint", "raspbian", "deepin", "uos"}:
        return "debian"
    if words & {"rhel", "centos", "rocky", "almalinux", "fedora", "oracle", "ol", "anolis",
                "opencloudos", "tencentos", "hce", "euleros", "ctyunos"}:
        return "rhel"
    return "other"


def parse_os_info(text: str) -> dict:
    """解析 `/etc/os-release`（或回退的 redhat-release）为平台资产字段。

    os-release 取 NAME / VERSION_ID（缺失时退回 PRETTY_NAME / VERSION）；
    老系统只有 redhat-release 单行（如 "CentOS Linux release 7.9.2009 (Core)"）。
    """
    fields: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        fields[k.strip().upper()] = v.strip().strip('"').strip("'")
    if fields.get("ID") or fields.get("NAME") or fields.get("PRETTY_NAME"):
        os_id = fields.get("ID", "").strip().lower()
        name = (fields.get("NAME") or fields.get("PRETTY_NAME") or os_id or "Linux").strip()
        version = (fields.get("VERSION_ID") or fields.get("VERSION") or "").strip()
        return {
            "os_id": os_id,
            "os_name": name,
            "os_version": version,
            "os_family": os_family_of(os_id, fields.get("ID_LIKE", ""), name),
        }
    line = next((ln.strip() for ln in (text or "").splitlines() if ln.strip()), "")
    m = re.match(r"^(.+?)\s+release\s+([0-9][^\s]*)", line, re.I)
    if m:
        name = m.group(1).strip()
        return {"os_id": "", "os_name": name, "os_version": m.group(2).strip(),
                "os_family": os_family_of(name)}
    m = re.match(r"^([A-Za-z][A-Za-z .]*?)\s+(\d[^\s]*)", line)
    if m:
        name = m.group(1).strip()
        return {"os_id": "", "os_name": name, "os_version": m.group(2).strip(),
                "os_family": os_family_of(name)}
    return {"os_id": "", "os_name": line or "Linux", "os_version": "", "os_family": "other"}


def fingerprint_of_keyline(keyline: str) -> str | None:
    """从 known_hosts 行计算 SHA256 指纹（与 `ssh-keygen -l -f` 输出一致）。"""
    parts = (keyline or "").split()
    if len(parts) < 3:
        return None
    try:
        blob = base64.b64decode(parts[2], validate=True)
    except (ValueError, TypeError):
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return "SHA256:" + digest


def scan_host_keys(host: str, port: int = 22, timeout: int = 10) -> tuple[list[str], str]:
    """用 ssh-keyscan 采集主机公钥，返回 (排序后的公钥行, 错误信息)。"""
    try:
        proc = subprocess.run(
            ["ssh-keyscan", "-T", str(timeout), "-p", str(port), host],
            capture_output=True, text=True, timeout=timeout + 10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], f"无法采集主机公钥：{exc}"
    keys = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip() and not ln.startswith("#")})
    if not keys:
        return [], "未采集到主机公钥：目标不可达或未开放 SSH"
    return keys, ""


def write_known_hosts(asset_id: str, keys: list[str]) -> pathlib.Path:
    d = config.VAR_DIR / "known_hosts"
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{asset_id}.hosts"
    path.write_text("\n".join(keys) + "\n", encoding="utf-8")
    return path


class HostDiscoveryError(Exception):
    """新增主机探测失败（错误信息直接展示给用户）。"""


def _paramiko_module():
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:  # pragma: no cover - 取决于运行环境是否安装 paramiko
        raise HostDiscoveryError(
            "SSH 口令登录需要平台安装 paramiko（pip install paramiko）；"
            "或改用系统公钥方式（见部署文档）"
        ) from exc
    return paramiko


def _connect_password(paramiko, ip: str, port: int, username: str, password: str, known_hosts: pathlib.Path):
    """用口令连接目标机，并严格按 known_hosts 校验主机密钥。"""
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.load_host_keys(str(known_hosts))
    except OSError as exc:
        client.close()
        raise HostDiscoveryError(f"读取主机指纹失败：{exc}") from exc
    try:
        client.connect(
            hostname=ip,
            port=port,
            username=username,
            password=password,
            timeout=config.SSH_CONNECT_TIMEOUT,
            banner_timeout=config.SSH_CONNECT_TIMEOUT,
            auth_timeout=config.SSH_CONNECT_TIMEOUT,
            look_for_keys=False,
            allow_agent=False,
        )
    except paramiko.AuthenticationException as exc:
        client.close()
        raise HostDiscoveryError("SSH 认证失败：用户名或密码错误（或目标 sshd 未允许口令登录）") from exc
    except paramiko.BadHostKeyException as exc:
        client.close()
        raise HostDiscoveryError("主机指纹校验未通过：主机密钥与已登记不一致，可能被替换") from exc
    except paramiko.SSHException as exc:
        client.close()
        msg = str(exc)
        if "not found in known_hosts" in msg or "host key" in msg.lower():
            raise HostDiscoveryError("主机指纹校验未通过：主机密钥不在信任列表中") from exc
        raise HostDiscoveryError(f"SSH 连接失败：{msg}") from exc
    except (socket.timeout, TimeoutError) as exc:
        client.close()
        raise HostDiscoveryError("SSH 连接超时：目标不可达或 22 端口被防火墙拦截") from exc
    except OSError as exc:
        client.close()
        raise HostDiscoveryError(f"SSH 连接失败：{exc}") from exc
    return client


def _exec_simple(client, command: str, *, stdin_text: str | None = None, timeout: int = 15) -> tuple[int, str, str]:
    try:
        chan = client.get_transport().open_session(timeout=config.SSH_CONNECT_TIMEOUT)
        chan.settimeout(timeout)
        chan.exec_command(command)
        if stdin_text:
            chan.sendall(stdin_text.encode("utf-8"))
        chan.shutdown_write()
        out = bytearray()
        err = bytearray()
        while True:
            while chan.recv_ready():
                out.extend(chan.recv(65536))
            while chan.recv_stderr_ready():
                err.extend(chan.recv_stderr(65536))
            if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                break
        status = chan.recv_exit_status()
        chan.close()
        return status, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    except (socket.timeout, TimeoutError):
        return 124, "", "命令超时"
    except Exception as exc:  # noqa: BLE001 - 探测阶段把底层异常翻译成可读原因
        return 255, "", str(exc)


def discover_host(management_ip: str, ssh_port: int, username: str, password: str) -> dict:
    """用 IP + 用户名 + 密码连接主机，自动识别并返回资产字段（不写数据库）。

    流程：ssh-keyscan 采集主机公钥并算指纹 → 用临时 known_hosts 严格校验后口令登录 →
    读取 hostname / os-release / 架构 → 判断 sudo 提权方式（root / 免密 sudo / 口令 sudo）。
    """
    paramiko = _paramiko_module()
    keys, err = scan_host_keys(management_ip, ssh_port)
    if err:
        raise HostDiscoveryError(err)
    fingerprint = fingerprint_of_keyline(keys[0])
    if not fingerprint:
        raise HostDiscoveryError("主机公钥格式无法识别")

    kh_dir = config.VAR_DIR / "known_hosts"
    kh_dir.mkdir(parents=True, exist_ok=True)
    tmp = kh_dir / f".discover-{secrets.token_hex(6)}.hosts"
    tmp.write_text("\n".join(keys) + "\n", encoding="utf-8")
    client = None
    try:
        client = _connect_password(paramiko, management_ip, ssh_port, username, password, tmp)
        code, os_text, _ = _exec_simple(
            client, "cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null || true", timeout=15
        )
        info = parse_os_info(os_text)
        _, hout, _ = _exec_simple(client, "hostname 2>/dev/null || true", timeout=10)
        hostname = next((ln.strip() for ln in hout.splitlines() if ln.strip()), "") or management_ip
        _, aout, _ = _exec_simple(client, "uname -m 2>/dev/null || true", timeout=10)
        arch = aout.strip() or "x86_64"
        _, uid_out, _ = _exec_simple(client, "id -u", timeout=10)
        uid = uid_out.strip()
        privilege, sudo_mode = "none", ""
        if uid != "0":
            code, _, _ = _exec_simple(client, "sudo -n true 2>/dev/null", timeout=10)
            if code == 0:
                privilege, sudo_mode = "sudo", "nopass"
            else:
                code, _, _ = _exec_simple(
                    client, "sudo -S -p '' true 2>/dev/null", stdin_text=password + "\n", timeout=10
                )
                if code == 0:
                    privilege, sudo_mode = "sudo", "password"
        return {
            "hostname": hostname,
            "os_name": info["os_name"],
            "os_version": info["os_version"] or "unknown",
            "os_family": info["os_family"],
            "os_id": info["os_id"],
            "arch": arch,
            "privilege": privilege,
            "sudo_mode": sudo_mode,
            "fingerprint": fingerprint,
            "keys": keys,
            "uid": uid,
        }
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        tmp.unlink(missing_ok=True)


def parse_packages(output: str, requested: list[str]) -> str:
    text = output.strip().lower()
    missing = [p for p in requested if p.lower().split(".")[0] not in text]
    return "installed" if not missing else "missing:" + ",".join(missing)


def parse_rpm_listing(output: str, requested: list[str]) -> str:
    """解析 `rpm -q --qf '%{NAME};'` 的输出：按完整包名精确比对。

    与 dpkg 同理，子串匹配会把 bash-completion 当成 bash 已安装；按分隔符拆开后
    逐名比对，未安装的包不会出现在 stdout（rpm 把提示写到 stderr）。
    """
    found = {x.strip().lower() for x in re.split(r"[;\n]", output) if x.strip()}
    missing = [p for p in requested if p.split(":")[0].lower() not in found]
    return "installed" if not missing else "missing:" + ",".join(missing)


def parse_dpkg_listing(output: str, requested: list[str]) -> str:
    """解析 `dpkg-query -W <pkg...>` 的输出：每行「包名<TAB>版本」，未安装的不出现。

    只能按行取包名比对。以前用子串包含，`curl` 会被 `libcurl4` 之类的名字骗过去。
    """
    found: set[str] = set()
    for line in output.splitlines():
        name = line.split("\t")[0].strip().split(":")[0]  # 去掉 :amd64 这类架构后缀
        if name:
            found.add(name.lower())
    missing = [p for p in requested if p.split(":")[0].lower() not in found]
    return "installed" if not missing else "missing:" + ",".join(missing)


def _conf_parts(line: str) -> tuple[str | None, str, str]:
    """拆一行 key=value / key value 配置；注释与空行返回 (None, "", " ")。"""
    raw = line.strip()
    if not raw or raw.startswith("#") or raw.startswith(";"):
        return None, "", " "
    if "=" in raw:
        key, _, val = raw.partition("=")
        return key.strip(), val.strip().strip('"').strip("'"), " = "
    parts = raw.split(None, 1)
    return parts[0], (parts[1].strip().strip('"').strip("'") if len(parts) > 1 else ""), " "


def conf_get(content: str, param: str) -> str:
    """读取配置文件中的参数值（首行生效）；不存在返回 unset。"""
    want = param.lower()
    for line in content.splitlines():
        key, value, _ = _conf_parts(line)
        if key is not None and key.lower() == want:
            return value or "unset"
    return "unset"


def conf_set(content: str, param: str, value: str, sep: str = "space") -> str:
    """改写配置文件参数：替换第一条生效行、注释后续重复行，不存在则追加。

    sep 仅决定「新建行」的写法：login.defs / sshd 用空格，auditd.conf / pwquality.conf
    习惯用等号；已有行沿用其原有分隔符，尽量少改动客户文件格式。
    """
    default_sep = " = " if sep == "equals" else " "

    def _rewrite(line: str) -> str:
        # 沿用原行的缩进与分隔符（login.defs 用 Tab，auditd.conf 用 " = "），只换值
        raw = line.rstrip("\r")
        stripped = raw.lstrip()
        lead = raw[: len(raw) - len(stripped)]
        m = re.match(r"^([^=\s]+)(\s*=\s*|\s+)", stripped)
        used_sep = m.group(2) if m else default_sep
        return f"{lead}{param}{used_sep}{value}"

    out: list[str] = []
    replaced = False
    for line in content.splitlines():
        key, _, _ = _conf_parts(line)
        if key is not None and key.lower() == param.lower():
            if not replaced:
                out.append(_rewrite(line))
                replaced = True
            else:
                out.append(f"# {line}  # chsm: 重复项，首行生效，本行已失效")
        else:
            out.append(line)
    if not replaced:
        out.append(f"{param}{default_sep}{value}")
    return "\n".join(out) + "\n"


# PAM 模块的常见安装目录（Debian/Ubuntu、RHEL/Kylin/openEuler、SUSE 与多架构）
PAM_MODULE_DIRS = (
    "/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib64/security",
    "/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security",
)


def norm_line(line: str) -> str:
    """空白归一化，用于比较配置文件中的一行（忽略 Tab/多空格差异）。"""
    return " ".join((line or "").split())


def parse_pam_options(content: str, module: str) -> str:
    """合并所有引用指定 PAM 模块的行的参数；没有命中返回 unset。"""
    mod = module.strip().lower()
    found: list[str] = []
    for raw in (content or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if len(tokens) >= 3 and tokens[2].rsplit("/", 1)[-1].lower() == mod:
            found.extend(tokens[3:])
    return " ".join(found) if found else "unset"


def pam_set_line(content: str, module: str, full_line: str) -> str:
    """写入/替换 PAM 模块行：命中则保留原 type/control/模块路径，只替换参数；
    未命中则追加 full_line；多余重复行注释掉，避免同一模块重复执行。"""
    mod = module.strip().lower()
    value_tokens = full_line.split()
    args = " ".join(value_tokens[3:]) if len(value_tokens) >= 3 else ""
    out: list[str] = []
    replaced = False
    for raw in (content or "").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            tokens = line.split()
            if len(tokens) >= 3 and tokens[2].rsplit("/", 1)[-1].lower() == mod:
                if not replaced:
                    out.append(f"{' '.join(tokens[:3])} {args}".rstrip())
                    replaced = True
                else:
                    out.append(f"# {raw}  # chsm: 重复项已停用，首行生效")
                continue
        out.append(raw)
    if not replaced:
        new_line = full_line.strip()
        want_type = value_tokens[0].lower() if value_tokens else ""
        insert_at = None
        if want_type:
            for i, raw in enumerate(out):
                s = raw.strip()
                if s and not s.startswith("#") and s.split()[0].lower() == want_type:
                    insert_at = i
                    break
        if insert_at is None:
            out.append(new_line)
        else:
            # 同类型（auth/password）的首条之前插入，避免追加在 pam_deny 之后永远不执行
            out.insert(insert_at, new_line)
    return "\n".join(out) + "\n"


def _pam_lines(content: str, module: str):
    """遍历引用了指定 PAM 模块的生效行（已拆分为 token 列表）。"""
    mod = module.strip().lower()
    for raw in (content or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if len(tokens) >= 3 and tokens[2].rsplit("/", 1)[-1].lower() == mod:
            yield tokens


def choose_pam_lockout_module(content: str, has_faillock: bool, has_tally2: bool) -> str:
    """选择目标机实际启用的登录失败锁定 PAM 模块。

    新版 RHEL 系（CTyunOS / RHEL 8+ / openEuler 新版本 / 麒麟新版本）用 pam_faillock.so，
    旧版（麒麟 V10 等）用 pam_tally2.so；两者都装时优先已有配置的模块，否则优先 faillock。
    """
    if has_faillock:
        flat = parse_pam_options(content, "pam_faillock.so")
        if flat != "unset" or not has_tally2:
            return "pam_faillock.so"
    if has_tally2:
        return "pam_tally2.so"
    return ""


def pam_faillock_has_account(content: str) -> bool:
    """pam_faillock 需要在 account 段有引用，锁定期内账户检查才会拒登。"""
    return any(tokens[0].lower() == "account" for tokens in _pam_lines(content, "pam_faillock.so"))


def pam_lockout_value(content: str, has_faillock: bool, has_tally2: bool) -> tuple[str, str]:
    """返回 (模块名, 当前值)；值用于 engine 的 pam_lockout 子集判定（期望参数须全部出现）。"""
    module = choose_pam_lockout_module(content, has_faillock, has_tally2)
    if module == "pam_faillock.so":
        flat = parse_pam_options(content, module)
        if flat == "unset":
            return module, "unset"
        tokens = flat.split()
        missing = [r for r in ("preauth", "authfail", "authsucc") if r not in tokens]
        has_account = pam_faillock_has_account(content)
        if missing or not has_account:
            lack = []
            if missing:
                lack.append("缺少 " + "/".join(missing) + " 行")
            if not has_account:
                lack.append("缺少 account 段引用")
            return module, "incomplete（" + "，".join(lack) + "）"
        uniq: list[str] = []
        for t in tokens:
            if t not in uniq:
                uniq.append(t)
        return module, " ".join(uniq)
    if module == "pam_tally2.so":
        return module, parse_pam_options(content, module)
    return "", ""


def pam_faillock_set(content: str, target_args: list[str]) -> str | None:
    """改写已有 pam_faillock.so 行（preauth/authfail/authsucc）的参数，保留 type/control 与其它选项。

    仅在文件中已有 pam_faillock.so 的 auth 行时可用；没有则返回 None（拒绝凭空插入，避免破坏认证栈顺序）。
    若缺少 account 段引用，则在首个 account 行之后补一行 `account required pam_faillock.so`。
    """
    lines = (content or "").splitlines()
    out: list[str] = []
    found_auth = False
    for raw in lines:
        s = raw.strip()
        if s and not s.startswith("#"):
            tokens = s.split()
            if (len(tokens) >= 3 and tokens[2].rsplit("/", 1)[-1] == "pam_faillock.so"
                    and tokens[0] != "account"):
                found_auth = True
                roles = [t for t in tokens[3:] if t in ("preauth", "authfail", "authsucc")]
                extras: list[str] = []
                for t in tokens[3:]:
                    if t in ("preauth", "authfail", "authsucc"):
                        continue
                    if t.startswith("deny=") or t.startswith("unlock_time="):
                        continue
                    if t in target_args:
                        continue
                    if t not in extras:
                        extras.append(t)
                out.append(" ".join(tokens[:3] + roles + target_args + extras))
                continue
        out.append(raw)
    if not found_auth:
        return None
    if not pam_faillock_has_account("\n".join(out)):
        add = "account     required      pam_faillock.so"
        idx = None
        for i, raw in enumerate(out):
            s = raw.strip()
            if s and not s.startswith("#") and s.split()[0].lower() == "account":
                idx = i
                break
        if idx is None:
            out.append(add)
        else:
            out.insert(idx + 1, add)
    return "\n".join(out) + "\n"


def pam_lockout_remediate(content: str, module: str, target_tokens: list[str]) -> str | None:
    """按选定模块生成修复后的 PAM 文件内容；无法安全改写时返回 None。"""
    tokens = [t for t in target_tokens if t]
    if module == "pam_tally2.so":
        rest = [t for t in tokens if t != "audit"]
        line = "auth required pam_tally2.so onerr=fail audit silent " + " ".join(rest)
        return pam_set_line(content, module, line.strip())
    if module == "pam_faillock.so":
        return pam_faillock_set(content, tokens)
    return None


def pam_lockout_ok(content: str, module: str, target_tokens: list[str]) -> bool:
    """指定 PAM 文件中该模块的锁定策略是否已满足目标参数且结构完整。"""
    if module == "pam_faillock.so":
        tokens = parse_pam_options(content, module).split()
        if not all(r in tokens for r in ("preauth", "authfail", "authsucc")):
            return False
        if not pam_faillock_has_account(content):
            return False
    else:
        tokens = parse_pam_options(content, module).split()
    return {t for t in target_tokens if t}.issubset({t for t in tokens})


def missing_lines(content: str, required: list[str]) -> list[str]:
    """返回 required 中在文件内容里缺失（归一化后整行存在即算有）的行。"""
    have = {norm_line(line) for line in (content or "").splitlines() if norm_line(line)}
    return [req for req in required if norm_line(req) not in have]


_HASH_PREFIX = {"$6$": "sha512", "$5$": "sha256", "$y$": "yescrypt", "$2": "bcrypt", "$1$": "md5"}


def parse_hash_algo(prefix: str) -> str:
    p = (prefix or "").strip()
    if not p or p in ("!", "*", "!!"):
        return "locked"
    for mark, name in _HASH_PREFIX.items():
        if p.startswith(mark):
            return name
    return "unknown"


def parse_loaded_modules(output: str) -> set[str]:
    lines = output.splitlines()
    names: set[str] = set()
    for line in lines[1:]:
        cols = line.split()
        if cols:
            names.add(cols[0])
    return names


def parse_hash_prefix(output: str) -> str:
    return (output or "").strip().splitlines()[0].strip() if (output or "").strip() else ""


def is_exposed_addr(host: str) -> bool:
    """监听地址是否对外可达：通配地址或任何非回环地址都算暴露。"""
    h = (host or "").strip().lower()
    if h in ("", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
        return True
    if h.startswith("127.") or h in ("::1", "localhost"):
        return False
    return True


def parse_listening_ports(output: str) -> list[dict]:
    """解析 `ss -lntu` / `netstat -lntu` 输出为 [{"proto","addr","port","exposed"}]。

    ss 有 State 列（6 列，本地地址在下标 4），netstat 没有（5 列，下标 3）；
    表头行、非 tcp/udp 行一律跳过。
    """
    out: list[dict] = []
    seen: set[tuple[str, str, int]] = set()
    for line in (output or "").splitlines():
        tokens = line.split()
        if not tokens:
            continue
        proto = tokens[0].lower()
        if proto not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        if len(tokens) >= 6 and tokens[1].upper() in ("LISTEN", "UNCONN"):
            local = tokens[4]
        elif len(tokens) >= 4:
            local = tokens[3]
        else:
            continue
        m = re.match(r"^(.*):(\d+)$", local)
        if not m:
            continue
        port = int(m.group(2))
        if not 1 <= port <= 65535:
            continue
        host = m.group(1).strip("[]")
        key = ("tcp" if proto.startswith("tcp") else "udp", host, port)
        if key in seen:
            continue
        seen.add(key)
        out.append({"proto": key[0], "addr": host, "port": port, "exposed": is_exposed_addr(host)})
    return out


def parse_package_versions(output: str) -> dict[str, str]:
    """解析 `dpkg-query`/`rpm` 的 "名称 版本" 行文本。"""
    pkgs: dict[str, str] = {}
    for line in (output or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0] and parts[1]:
            pkgs[parts[0]] = parts[1].strip()
    return pkgs


def parse_scan_packages(output: str) -> tuple[str, dict[str, str], dict[str, list[str]]]:
    """解析漏洞扫描的包列表输出（带 @@dpkg / @@rpm / @@apk 标记行）。

    dpkg 行为 `包名|版本|源包名|源包版本`（源包字段可能为空，回退为包名/版本）；
    rpm / apk 行为 `名称 版本`。返回 (包体系, {包名: 版本}, {包名: [源包名, 源包版本]})。
    """
    system = ""
    packages: dict[str, str] = {}
    sources: dict[str, list[str]] = {}
    apk_re = re.compile(r"^(.+?)-(\d[^\s]*-r\d+)$")
    for raw in (output or "").splitlines():
        line = raw.strip("\r\n")
        if line.startswith("@@"):
            system = line[2:].strip().lower()
            continue
        if not line.strip():
            continue
        if system == "dpkg":
            cols = line.split("|")
            if len(cols) < 2 or not cols[0].strip() or not cols[1].strip():
                continue
            name, ver = cols[0].strip(), cols[1].strip()
            sources[name] = [cols[2].strip() or name, cols[3].strip() or ver]
            packages[name] = ver
        elif system == "apk":
            m = apk_re.match(line.strip())
            if m:
                packages[m.group(1)] = m.group(2)
        else:
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0] and parts[1].strip():
                ver = parts[1].strip()
                if ver.startswith("(none):"):
                    # rpm 4.8（CentOS 6）里未设置 epoch 会打印 (none)
                    ver = "0:" + ver[len("(none):"):]
                packages[parts[0]] = ver
    return system, packages, sources


_DNF_SEV_MAP = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}
_ADV_FIELD_RE = re.compile(
    r"^\s*(Update ID|Type|Updated|Issued|CVEs|Description|Severity|Rights|Title)\s*:\s?(.*)$")
_ADV_CONT_RE = re.compile(r"^\s*:\s?(.*)$")
_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.I)


def _adv_is_sep(line: str) -> bool:
    s = (line or "").strip()
    return len(s) >= 8 and set(s) == {"="}


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _split_nevra(nevra: str) -> tuple[str, str] | None:
    """拆分 RPM 的 `name-[epoch:]version-release.arch`，返回 (包名, [epoch:]version-release)。"""
    s = (nevra or "").strip()
    if not s or "." not in s:
        return None
    base, _arch = s.rsplit(".", 1)
    parts = base.rsplit("-", 2)
    if len(parts) != 3 or not all(parts):
        return None
    return parts[0], f"{parts[1]}-{parts[2]}"


def parse_dnf_advisory_list(output: str, packages: dict[str, str]) -> dict[str, list[dict]]:
    """解析 `dnf -q updateinfo list --security --available` 输出。

    行形如 `CTyunOS-SA-2026-30649 Moderate/Sec.  bzip2-1.0.8-7.ctl3.x86_64`（严重级列可能缺省）。
    只保留本机已安装、且候选版本高于已安装版本的包；`updateinfo list` 不打印 epoch，
    候选版本缺 epoch 时沿用已安装版本的 epoch（如 bind-libs 的 32:），否则 rpm 版本比较会失真。
    返回 {通告号: [{"package", "version"}]}。
    """
    out: dict[str, list[dict]] = {}
    for raw in (output or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("Last metadata", "Updating", "Available Upgrades")):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        adv_id = parts[0]
        if not re.match(r"^[A-Za-z][A-Za-z0-9_.:-]*\d", adv_id):
            continue
        split = _split_nevra(parts[-1])
        if not split:
            continue
        name, cand = split
        installed = packages.get(name)
        if not installed:
            continue
        if ":" not in cand and ":" in installed:
            cand = installed.split(":", 1)[0] + ":" + cand
        if vulnver.compare_version("rpm", cand, installed) <= 0:
            continue
        rows = out.setdefault(adv_id, [])
        if not any(r["package"] == name and r["version"] == cand for r in rows):
            rows.append({"package": name, "version": cand})
    return out


def parse_dnf_advisory_info(output: str) -> dict[str, dict]:
    """解析 `dnf -q updateinfo info --security --available` 输出为 {通告号: {...}}。

    每个通告块由分隔线、标题、Update ID / Type / Updated / CVEs / Description / Severity 组成，
    续行以 `:` 开头；多行 CVE 与描述合并，严重级映射为 critical / high / medium / low。
    """
    lines = (output or "").splitlines()
    out: dict[str, dict] = {}
    cur: dict | None = None
    last_field = ""
    pending_title = ""
    cve_parts: list[str] = []
    desc_parts: list[str] = []

    def _flush() -> None:
        nonlocal cur, cve_parts, desc_parts
        if cur is None:
            return
        cves: list[str] = []
        for c in _CVE_RE.findall(" ".join(cve_parts)):
            c = c.upper()
            if c not in cves:
                cves.append(c)
        cur["cves"] = cves
        # 先清洗再截断：仓库描述可能是被序列化的列表字面量，先截断会留下半截引号/括号
        cur["description"] = advisory_text.clean_advisory_text(" ".join(desc_parts), limit=400)
        cur["severity"] = _DNF_SEV_MAP.get((cur.get("severity") or "").strip().lower(), "medium")
        if not cur.get("title"):
            cur["title"] = cur["description"][:80]
        out[cur["id"]] = cur
        cur = None
        cve_parts = []
        desc_parts = []

    for idx, raw in enumerate(lines):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or _adv_is_sep(line):
            continue
        m = _ADV_FIELD_RE.match(line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if key == "Update ID":
                _flush()
                cur = {"id": val, "title": pending_title, "severity": "", "cves": [], "description": ""}
                last_field = "Update ID"
                cve_parts = []
                desc_parts = []
                pending_title = ""
            elif cur is None:
                continue
            elif key == "CVEs":
                cve_parts = [val] if val else []
                last_field = "CVEs"
            elif key == "Description":
                desc_parts = [val] if val else []
                last_field = "Description"
            elif key == "Severity":
                cur["severity"] = val
                last_field = "Severity"
            elif key == "Title":
                cur["title"] = advisory_text.clean_advisory_text(val, limit=120) or cur.get("title") or ""
                last_field = "Title"
            else:
                last_field = key
            continue
        mc = _ADV_CONT_RE.match(line)
        if mc and cur is not None:
            val = mc.group(1).strip()
            if last_field == "CVEs":
                if val:
                    cve_parts.append(val)
            elif last_field == "Description":
                desc_parts.append(val)
            continue
        # 分隔线之间的纯文本行是通告标题（位于 Update ID 之前）
        prev_sep = idx > 0 and _adv_is_sep(lines[idx - 1])
        next_sep = idx + 1 < len(lines) and _adv_is_sep(lines[idx + 1])
        if prev_sep and next_sep:
            pending_title = stripped
    _flush()
    return out


def parse_dnf_advisories(list_output: str, info_output: str, packages: dict[str, str]) -> list[dict]:
    """合并 `dnf updateinfo list` 与 `info` 输出：仅保留有适用安装包的通告，按严重级降序返回。"""
    rows_by_adv = parse_dnf_advisory_list(list_output, packages)
    infos = parse_dnf_advisory_info(info_output)
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    out: list[dict] = []
    for adv_id, rows in rows_by_adv.items():
        meta = infos.get(adv_id) or {}
        title = (meta.get("title") or "").strip() or (meta.get("description") or "")[:80] or adv_id
        out.append({
            "id": adv_id,
            "title": title,
            "description": (meta.get("description") or "").strip(),
            "severity": meta.get("severity") or "medium",
            "cves": meta.get("cves") or [],
            "packages": rows,
        })
    out.sort(key=lambda a: (-rank.get(a["severity"], 0), a["id"]))
    return out


# ------------------------------------------------------------------ 执行器

class SSHExecutor(Executor):
    name = "ssh"
    simulated = False

    # ---------- 连接 ----------

    def _known_hosts(self, asset: dict) -> pathlib.Path:
        d = config.VAR_DIR / "known_hosts"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{asset['id']}.hosts"

    def _ssh_argv(self, asset: dict) -> list[str]:
        user = (asset.get("credential_ref") or "root").strip()
        return [
            config.SSH_BIN,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self._known_hosts(asset)}",
            "-o",
            f"ConnectTimeout={config.SSH_CONNECT_TIMEOUT}",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=2",
            # 老系统（CentOS 6 / OpenSSH 5.3 等）只提供 ssh-rsa 主机密钥与 ssh-rsa 用户签名，
            # OpenSSH 8.8 起客户端默认禁用。`+` 只是追加到默认列表末尾：新服务器仍优先
            # rsa-sha2/ed25519，主机身份仍由按资产隔离并已人工核对的 known_hosts 固定。
            "-o",
            "HostKeyAlgorithms=+ssh-rsa",
            "-o",
            "PubkeyAcceptedAlgorithms=+ssh-rsa",
            "-p",
            str(asset.get("ssh_port") or 22),
            "--",
            f"{user}@{asset['management_ip']}",
        ]

    def _remote(self, argv: list[str]) -> str:
        for a in argv:
            if "\n" in a or "\r" in a:
                raise ValueError("命令参数不允许包含换行")
        return " ".join(shlex.quote(a) for a in argv)

    def _run(self, asset: dict, argv: list[str], stdin_text: str | None = None,
             timeout: int | None = None) -> tuple[int, str, str]:
        # 带口令的资产走 paramiko（支持口令认证与 sudo 口令提权）；旧资产/公钥资产保持系统 ssh。
        if asset.get("ssh_password"):
            return self._run_paramiko(asset, argv, stdin_text, timeout)
        cmd = self._ssh_argv(asset) + [self._remote(wrap_privilege(asset.get("privilege"), argv))]
        timeout = timeout or (config.SSH_CONNECT_TIMEOUT + config.SSH_COMMAND_TIMEOUT)
        try:
            if stdin_text is not None:
                # 不能用文本模式传 stdin：Windows 上 subprocess 会把 \n 翻译成 \r\n，
                # 远端写出的配置就全带 CRLF。openSUSE 的 shadow 解析 login.defs 时
                # 遇到 \r 直接报 "cannot parse PASS_WARN_AGE value"（真机踩到过）。
                # 这里显式按 UTF-8 字节发送，保证远端收到的是 LF。
                proc = subprocess.run(cmd, input=stdin_text.encode("utf-8"), capture_output=True,
                                      timeout=timeout, check=False)
                return (proc.returncode,
                        proc.stdout.decode("utf-8", "replace"),
                        proc.stderr.decode("utf-8", "replace"))
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            return 124, "", f"命令超时（>{timeout}s）"
        except FileNotFoundError:
            return 127, "", f"未找到 ssh 客户端：{config.SSH_BIN}"
        return proc.returncode, proc.stdout, proc.stderr

    def _run_paramiko(self, asset: dict, argv: list[str], stdin_text: str | None = None,
                      timeout: int | None = None) -> tuple[int, str, str]:
        """用口令 SSH 通道在目标机执行一条命令（严格校验已登记的主机指纹）。"""
        try:
            import paramiko  # type: ignore[import-not-found]
        except ImportError:
            return 255, "", "SSH 口令登录需要平台安装 paramiko（pip install paramiko）"
        password = vault.decrypt(asset.get("ssh_password") or "")
        if not password:
            return 255, "", "SSH 凭据缺失：无法解密主机口令，请重新录入主机"
        kh = self._known_hosts(asset)
        if not kh.exists() or kh.stat().st_size == 0:
            return 255, "", "主机指纹未登记：请先测试连接并信任主机指纹"
        timeout = timeout or (config.SSH_CONNECT_TIMEOUT + config.SSH_COMMAND_TIMEOUT)
        user = (asset.get("credential_ref") or "root").strip()
        client = None
        try:
            client = _connect_password(
                paramiko, asset["management_ip"], int(asset.get("ssh_port") or 22), user, password, kh
            )
            privilege = (asset.get("privilege") or "none").lower()
            sudo_mode = (asset.get("sudo_mode") or "").strip()
            remote_argv = list(argv)
            send_sudo_pw = False
            if privilege == "sudo":
                if sudo_mode == "password":
                    remote_argv = ["sudo", "-S", "-p", "", "--", *argv]
                    send_sudo_pw = True
                else:
                    remote_argv = ["sudo", "-n", "--", *argv]
            cmd = self._remote(remote_argv)
            chan = client.get_transport().open_session(timeout=config.SSH_CONNECT_TIMEOUT)
            chan.settimeout(0.0)
            chan.exec_command(cmd)
            payload = b""
            if send_sudo_pw:
                payload += (password + "\n").encode("utf-8")
            if stdin_text is not None:
                payload += stdin_text.encode("utf-8")
            if payload:
                chan.sendall(payload)
            chan.shutdown_write()
            out, err = bytearray(), bytearray()
            limit = 2 * 1024 * 1024
            deadline = time.time() + timeout
            while True:
                while chan.recv_ready():
                    chunk = chan.recv(65536)
                    if len(out) < limit:
                        out.extend(chunk)
                while chan.recv_stderr_ready():
                    chunk = chan.recv_stderr(65536)
                    if len(err) < limit:
                        err.extend(chunk)
                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    break
                if time.time() > deadline:
                    chan.close()
                    return 124, "", f"命令超时（>{timeout}s）"
                time.sleep(0.02)
            status = chan.recv_exit_status()
            chan.close()
            return status, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
        except HostDiscoveryError as exc:
            return 255, "", str(exc)
        except (socket.timeout, TimeoutError):
            return 124, "", f"命令超时（>{timeout}s）"
        except Exception as exc:  # noqa: BLE001 - 底层异常翻译为可读失败原因
            return 255, "", f"SSH 执行失败：{exc}"
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:  # noqa: BLE001
                    pass

    def _has_systemd(self, asset: dict, cache: dict | None = None) -> bool:
        """目标机是否由 systemd 管理（CentOS 6 等 SysV 主机没有 systemctl）。"""
        if cache is not None and "has_systemd" in cache:
            return cache["has_systemd"]
        code, out, _ = self._run(asset, ["sh", "-c", "command -v systemctl"], timeout=10)
        ok = code == 0 and bool(out.strip())
        if cache is not None:
            cache["has_systemd"] = ok
        return ok

    def _sysv_service_state(self, asset: dict, key: str) -> tuple[str, str]:
        code, out, err = self._run(asset, ["chkconfig", "--list", key], timeout=15)
        if code != 0:
            low = (err or "").lower()
            if any(x in low for x in ("unknown service", "no such file", "error reading", "not found")):
                return "not-found", ""
            return "unknown", self._fail_reason(code, err)
        for line in out.splitlines():
            parts = line.split()
            if not parts or parts[0] != key:
                continue
            states = re.findall(r"\d+:(\w+)", line)
            if states:
                return ("enabled" if "on" in states else "disabled"), ""
        # xinetd 托管服务（如 telnet / tftp）在 chkconfig 里只有 on/off
        if re.search(r"^\s*" + re.escape(key) + r"\s+(on|off)\s*$", out, re.M):
            return ("enabled" if re.search(r"\bon\b", out) else "disabled"), ""
        return "not-found", ""

    def _unit_exists(self, asset: dict, unit: str) -> tuple[bool, str]:
        """systemd unit 是否真的存在。不存在时 systemctl 会说 "Unit ... not found"。"""
        if not self._has_systemd(asset):
            code, out, _ = self._run(asset, ["chkconfig", "--list", unit], timeout=15)
            return (True, "sysv") if (code == 0 and out.strip()) else (False, "not-found")
        code, out, err = self._run(asset, ["systemctl", "show", "-p", "LoadState", "--value", unit], timeout=15)
        state = out.strip()
        if code == 0 and state and state != "not-found":
            return True, state
        return False, state or self._fail_reason(code, err)

    def _socket_units(self, asset: dict, cache: dict) -> dict[int, str]:
        """目标机由 systemd socket 激活的端口映射（如 telnet.socket → 23）。"""
        if "socket_units" in cache:
            return cache["socket_units"]
        code, out, _ = self._run(asset, ["systemctl", "list-sockets", "--no-legend", "--no-pager"], timeout=15)
        cache["socket_units"] = parse_socket_units(out) if code == 0 else {}
        return cache["socket_units"]

    def _unit_for_listener(self, asset: dict, hit: dict, cache: dict) -> str:
        """把监听端口对应的进程关联到 systemd unit；关联不到返回空串。"""
        pid = hit.get("pid")
        proc = (hit.get("proc") or "").lower()
        unit = ""
        if pid and pid != 1:
            code, out, _ = self._run(asset, ["cat", f"/proc/{pid}/cgroup"], timeout=10)
            if code == 0:
                cands = re.findall(r'/([^/\s]+\.(?:service|socket))(?=\s|$)', out, re.M)
                if cands:
                    unit = cands[-1]
        if proc == "systemd" or pid in (None, 1) or not unit:
            socket_unit = self._socket_units(asset, cache).get(int(hit["port"]), "") if hit.get("port") else ""
            unit = socket_unit or unit
        if unit:
            ok, _ = self._unit_exists(asset, unit)
            if not ok:
                unit = ""
        return unit

    def _listener_procs(self, asset: dict, cache: dict) -> tuple[list[dict], str]:
        """读取带进程信息的监听端口列表（ss 优先，netstat 回退）。"""
        if "listeners_proc" in cache:
            return cache["listeners_proc"]
        code, out, err = self._run(asset, ["ss", "-lntup"], timeout=15)
        if code == 0:
            res = (parse_listener_procs(out), "")
        else:
            code2, out2, err2 = self._run(asset, ["netstat", "-lntup"], timeout=15)
            if code2 == 0:
                res = (parse_listener_procs(out2), "")
            else:
                res = ([], self._fail_reason(code2, err2 or err or "ss/netstat 均不可用"))
        cache["listeners_proc"] = res
        return res

    def _fail_reason(self, code: int, err: str) -> str:
        err = (err or "").strip().splitlines()[-1] if err.strip() else ""
        # 口令通道（paramiko）返回的已经是翻译后的中文原因，直接透传
        if err.startswith(("SSH ", "主机指纹", "无法采集", "未采集", "命令超时", "读取主机指纹")):
            return err
        if code == 255:
            low = (err or "").lower()
            if "permission denied" in low:
                return "SSH 认证失败：公钥未被目标主机接受"
            if "host key verification failed" in low:
                return "主机指纹校验未通过（可能是首次接入或主机被替换）"
            if any(x in low for x in ("connection timed out", "timed out", "connection reset", "connection refused",
                                      "connection closed", "no route to host", "could not resolve", "kex_exchange")):
                return f"SSH 连接失败：{err or '未知原因'}"
            # 远程命令自身也可能以 255 退出（如 sysctl 报错），不能一律说成 SSH 连不上
            tail = err.strip().splitlines()[-1] if err.strip() else "未知原因"
            return f"命令返回码 255：{tail}"
        if code == 5:
            return "权限不足：请使用具备 sudo 的账号或提权方式"
        if code == 127:
            return f"目标主机缺少命令：{err}"
        if "a password is required" in err or "no tty present" in err or "no askpass program" in err:
            return "远端 sudo 需要口令：BatchMode 无法交互，请为该账号配置 NOPASSWD"
        if "not in the sudoers file" in err or "may not run sudo" in err:
            return "该账号没有 sudo 权限：请为其授权，或把资产的提权方式改回「不提权」"
        if "Permission denied" in err:
            return f"权限不足：{err}"
        return err or f"命令返回码 {code}"

    # ---------- 探测 ----------

    def probe(self, asset: dict) -> Probe:
        kh = self._known_hosts(asset)
        if not kh.exists() or kh.stat().st_size == 0:
            return Probe(False, "主机指纹未登记：请先在主机详情确认指纹，平台拒绝盲连", fingerprint=None)
        # /etc/os-release 是 systemd 时代才有的（CentOS 6 没有），回退读 redhat-release。
        code, out, err = self._run(
            asset,
            ["bash", "-lc", "cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null || true; uname -m"],
            timeout=15,
        )
        if code != 0:
            return Probe(False, self._fail_reason(code, err))
        # 输出 = os-release（或 redhat-release 单行）多行 + 最后一行的 uname -m。
        # 以前用 partition("\n") 把首行当 os-release、其余全部当成架构，
        # 导致 CentOS 等多行文件识别不出 PRETTY_NAME，详情里还把整个文件拼进架构。
        lines = out.splitlines()
        arch = lines[-1].strip() if lines else "unknown"
        name = ""
        for line in lines[:-1]:
            if line.startswith("PRETTY_NAME="):
                name = line.split("=", 1)[1].strip().strip('"')
        if not name:
            plain = [ln.strip() for ln in lines[:-1] if ln.strip() and "=" not in ln]
            if plain:
                name = plain[0]
        return Probe(True, f"SSH 连通：{name or 'Linux'} ({arch})", os_hint=name, fingerprint=self._fingerprint(kh))

    def _fingerprint(self, kh: pathlib.Path) -> str | None:
        try:
            proc = subprocess.run(
                ["ssh-keygen", "-l", "-f", str(kh)], capture_output=True, text=True, timeout=10, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
        parts = line.split()
        return parts[1] if len(parts) >= 2 else None

    def trust_host(self, asset: dict, confirm: bool = False, fingerprint: str | None = None) -> dict:
        """登记主机指纹（两段式，不做 TOFU）：
        1) 不带 confirm：只扫描并返回指纹，不写 known_hosts，由人从云控制台/机房核对；
        2) 带 confirm=True + fingerprint：与本次扫描结果一致才写入。
        """
        kh = self._known_hosts(asset)
        host = asset["management_ip"]
        port = str(asset.get("ssh_port") or 22)
        try:
            proc = subprocess.run(
                ["ssh-keyscan", "-T", "10", "-p", port, host],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "pending": False, "detail": f"无法采集主机公钥：{exc}"}
        # 去重并按算法名排序：sshd 每次握手返回多种主机密钥的顺序不保证固定
        # （CentOS 8 实测两次扫描顺序不同），不排序会导致两段式确认时同一台主机
        # 算出不同指纹而被误拒；known_hosts 内容也随写入顺序漂移。
        keys = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip() and not ln.startswith("#")})
        if not keys:
            return {"ok": False, "pending": False, "detail": "未采集到主机公钥：目标不可达或未开放 SSH"}
        pending = kh.with_suffix(".pending")
        pending.write_text("\n".join(keys) + "\n", encoding="utf-8")
        scanned = self._fingerprint(pending)
        if not confirm:
            pending.unlink(missing_ok=True)
            return {"ok": True, "pending": True, "fingerprint": scanned, "keys": len(keys),
                    "detail": "已扫描到主机公钥。请与云控制台或机房登记的主机指纹核对，确认一致后再登记"}
        expected = (fingerprint or "").strip()
        if not expected:
            pending.unlink(missing_ok=True)
            return {"ok": False, "pending": True, "fingerprint": scanned,
                    "detail": "缺少待确认指纹：请先扫描、核对指纹后带 fingerprint 确认登记"}
        if expected != scanned:
            pending.unlink(missing_ok=True)
            return {"ok": False, "pending": True, "fingerprint": scanned,
                    "detail": f"指纹不一致（扫描到 {scanned}，提交确认的是 {expected}），已拒绝登记"}
        kh.write_text("\n".join(keys) + "\n", encoding="utf-8")
        pending.unlink(missing_ok=True)
        return {"ok": True, "pending": False, "fingerprint": scanned, "keys": len(keys),
                "detail": "指纹已核对并登记"}

    # ---------- 自定义脚本 / 漏洞扫描采集 ----------

    def run_script(self, asset: dict, *, content: str, shell: str, args: list[str],
                   timeout: int) -> ScriptResult:
        """把脚本内容经 stdin 上传到目标机 /tmp 后执行，结束即删除临时文件。

        上传与执行都走 _run（argv + shlex.quote），脚本内容不进入命令行参数，
        也避免超长命令行被内核截断。
        """
        started = time.time()
        ext = "py" if shell == "python3" else "sh"
        remote_path = f"/tmp/chsm-script-{secrets.token_hex(4)}.{ext}"
        code, _, err = self._run(asset, ["tee", remote_path], stdin_text=content, timeout=30)
        if code != 0:
            return ScriptResult(False, code, "", f"上传脚本失败：{self._fail_reason(code, err)}",
                                int((time.time() - started) * 1000))
        try:
            interp = "python3" if shell == "python3" else ("sh" if shell == "sh" else "bash")
            try:
                code, out, err = self._run(asset, [interp, remote_path, *args], timeout=timeout)
            except ValueError as exc:
                return ScriptResult(False, None, "", f"脚本参数非法：{exc}",
                                    int((time.time() - started) * 1000))
            combined = (out or "") + (("\n" + err) if err and err.strip() else "")
            if code == 0:
                detail = "执行成功"
            elif code in (255, 127):
                detail = self._fail_reason(code, err)
            else:
                detail = f"脚本返回码 {code}"
            return ScriptResult(code == 0, code, truncate_output(combined.strip()), detail,
                                int((time.time() - started) * 1000))
        finally:
            try:
                self._run(asset, ["rm", "-f", remote_path], timeout=15)
            except Exception:  # noqa: BLE001 - 清理失败不改变执行结果
                pass

    def collect_scan_facts(self, asset: dict) -> dict:
        """采集漏洞扫描事实：已安装包版本（含源包）、发行版、内核、监听端口。全部只读。"""
        pkg_cmd = (
            "if command -v dpkg-query >/dev/null 2>&1; then echo '@@dpkg'; "
            "dpkg-query -W -f='${Package}|${Version}|${source:Package}|${source:Version}\\n' 2>/dev/null; "
            "elif command -v rpm >/dev/null 2>&1; then echo '@@rpm'; "
            "rpm -qa --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\\n' 2>/dev/null; "
            "elif command -v apk >/dev/null 2>&1; then echo '@@apk'; apk info -v 2>/dev/null; fi")
        code, out, err = self._run(asset, ["sh", "-c", pkg_cmd], timeout=45)
        if code != 0 and not out.strip():
            return {"error": f"采集软件包列表失败：{self._fail_reason(code, err)}"}
        system, packages, sources = parse_scan_packages(out)
        if not packages:
            return {"error": "未采集到已安装软件包列表（目标机缺少 dpkg-query / rpm / apk）"}
        code, out, _ = self._run(asset, ["sh", "-c", "cat /etc/os-release 2>/dev/null"], timeout=10)
        os_release = vulnver.parse_os_release(out) if code == 0 else {}
        code, out, _ = self._run(asset, ["uname", "-r"], timeout=10)
        kernel = out.strip() if code == 0 else ""
        port_cmd = ("if command -v ss >/dev/null 2>&1; then ss -lntu 2>/dev/null; "
                    "elif command -v netstat >/dev/null 2>&1; then netstat -lntu 2>/dev/null; fi")
        code, out, _ = self._run(asset, ["sh", "-c", port_cmd], timeout=20)
        ports = parse_listening_ports(out) if code == 0 else []
        facts = {"packages": packages, "pkg_source": sources, "pkg_system": system or "rpm",
                 "os_release": os_release, "kernel": kernel, "ports": ports}
        # 同步库未收录的 RPM 发行版（如 CTyunOS、麒麟）：改读目标机仓库自带的安全通告元数据
        mapped, _rel, _sys = vulnver.host_target(
            (os_release or {}).get("id") or "", (os_release or {}).get("version_id") or "",
            (os_release or {}).get("version") or "")
        if (system or "rpm") == "rpm" and not mapped:
            facts.update(self._collect_native_advisories(asset, packages))
        return facts

    def _collect_native_advisories(self, asset: dict, packages: dict[str, str]) -> dict:
        """只读读取目标机仓库安全通告（dnf updateinfo），用于同步库未收录的 RPM 发行版。

        返回 native_advisory_ok / native_advisory_source / native_advisory_error / native_advisories。
        目标机没有 dnf、仓库不提供 updateinfo 或联网失败时 ok=False 并带原因，由调用方降级说明。
        """
        # 单行脚本：远端命令参数校验不允许含换行，用 ; 连接各步
        script = (
            "if ! command -v dnf >/dev/null 2>&1; then echo '@@NODNF'; exit 0; fi; "
            "LC_ALL=C dnf -q updateinfo list --security --available; echo \"@@LIST_RC=$?\"; "
            "echo '@@INFO_MARK'; "
            "LC_ALL=C dnf -q updateinfo info --security --available; echo \"@@INFO_RC=$?\""
        )
        code, out, err = self._run(asset, ["sh", "-c", script], timeout=120)
        base = {"native_advisory_source": "dnf updateinfo"}
        if "@@NODNF" in out:
            return {**base, "native_advisory_ok": False,
                    "native_advisory_error": "目标机未安装 dnf", "native_advisories": []}
        list_part, info_part = "", ""
        list_rc = info_rc = None
        section = "list"
        for raw in out.splitlines():
            line = raw.strip()
            m = re.match(r"^@@(LIST|INFO)_RC=(\d+)$", line)
            if m:
                if m.group(1) == "LIST":
                    list_rc = int(m.group(2))
                else:
                    info_rc = int(m.group(2))
                continue
            if line == "@@INFO_MARK":
                section = "info"
                continue
            if section == "list":
                list_part += raw + "\n"
            else:
                info_part += raw + "\n"
        if code != 0 or list_rc != 0 or info_rc != 0:
            reason = _collapse_ws(err)[:160] or f"dnf updateinfo 返回码 list={list_rc} info={info_rc}"
            return {**base, "native_advisory_ok": False,
                    "native_advisory_error": f"读取仓库安全通告失败：{reason}", "native_advisories": []}
        return {**base, "native_advisory_ok": True, "native_advisory_error": "",
                "native_advisories": parse_dnf_advisories(list_part, info_part, packages)}

    # ---------- 读状态 ----------

    def read_states(self, asset: dict, rules: list[dict], on_progress=None) -> StateRead:
        values: dict[str, str] = {}
        errors: dict[str, str] = {}
        cache: dict[str, str] = {}

        total = len(rules)
        for idx, rule in enumerate(rules, 1):
            try:
                value, err = self._read_one(asset, rule, cache)
            except ValueError as exc:
                errors[rule["code"]] = str(exc)
                value, err = "unknown", ""
            if err:
                errors[rule["code"]] = err
                values[engine.state_key(rule)] = "unknown"
            else:
                values[engine.state_key(rule)] = value
            if on_progress:
                try:
                    on_progress(idx, total, rule["code"])
                except Exception:  # noqa: BLE001 - 进度上报失败不影响读数
                    pass
        return StateRead(values, errors)

    def _read_file(self, asset: dict, path: str, cache: dict) -> tuple[bool, str, str]:
        """读远端文本文件（带缓存）；返回 (存在, 内容, 错误)。"""
        hit = cache.get(f"file:{path}")
        if hit is not None:
            return hit
        code, out, err = self._run(asset, ["cat", path], timeout=15)
        res = (True, out, "") if code == 0 else (False, "", err or "")
        cache[f"file:{path}"] = res
        return res

    @staticmethod
    def _is_missing(err: str) -> bool:
        low = (err or "").lower()
        return "no such file" in low or "cannot open" in low or "not found" in low

    def _read_one(self, asset: dict, rule: dict, cache: dict) -> tuple[str, str]:
        check = rule["check"]
        kind = check["kind"]
        key = check["key"]
        if kind == "advisory":
            return "unknown", ""

        if kind in ("cloud_vpc_subnet", "cloud_security_group"):
            # 云侧只读检查：不下发任何远端命令，按资产关联的天翼云云主机实时读取 VPC/子网/安全组
            from ..core.errors import ApiError
            from ..services import ctyun

            if "cloud_ctx" not in cache:
                try:
                    cache["cloud_ctx"] = ctyun.cloud_asset_context(asset)
                except ApiError as exc:
                    detail = exc.message + (f"（{exc.hint}）" if exc.hint else "")
                    return "unknown", detail
            ctx = cache["cloud_ctx"]
            if kind == "cloud_vpc_subnet":
                return ctyun.cloud_vpc_value(ctx), ""
            return ctyun.cloud_security_group_value(ctx), ""

        if kind == "sshd_config":
            if "sshd" not in cache:
                code, out, err = self._run(asset, ["sshd", "-T"], timeout=25)
                if code != 0:
                    # 只有 root 读得到全部 drop-in：非 root 时 sshd -T 直接 Permission denied。
                    # 这里**不做**"只读主配置"的降级推测——Ubuntu/Debian 把关键项写在
                    # /etc/ssh/sshd_config.d/*.conf（真机上 PasswordAuthentication 就在里面），
                    # 猜出来的值会误报"合规"。
                    return "unknown", (f"{self._fail_reason(code, err)}；"
                                       "读取生效配置需要 root，请在资产上启用 sudo 提权")
                cache["sshd"] = out
            parsed = sshd_parse(cache["sshd"])
            return parsed.get(key.lower(), "unset"), ""

        if kind == "sysctl":
            code, out, err = self._run(asset, ["sysctl", "-n", key], timeout=15)
            if code != 0:
                low = (err or "").lower()
                if any(x in low for x in ("unknown key", "no such file", "not supported", "cannot stat")):
                    # 老内核（CentOS 6 / 2.6.32 没有 Yama）没有这个参数：是确定的不支持，不是读取故障
                    return "unknown", ""
                return "unknown", self._fail_reason(code, err)
            return out.strip() or "unset", ""

        if kind == "file_permission":
            code, out, err = self._run(asset, ["stat", "-c", "%a", key], timeout=15)
            if code != 0:
                if self._is_missing(err):
                    # 文件不存在是确定状态（如未安装 cron 时的 /etc/crontab），不是读取失败
                    return "missing", ""
                return "unknown", self._fail_reason(code, err)
            return out.strip(), ""

        if kind == "service_state":
            if not self._has_systemd(asset, cache):
                return self._sysv_service_state(asset, key)
            code, out, err = self._run(asset, ["systemctl", "is-enabled", key], timeout=15)
            raw = out.strip()
            low = (err or "").lower()
            if not raw and code != 0:
                # 老版本 systemd（如 CentOS 8 的 239）对不存在的 unit 把
                # "Failed to get unit file state ... No such file or directory" 写到 stderr，
                # 不像新版本在 stdout 输出 not-found；不识别会把没装的服务误报成 unknown。
                if "no such file" in low or "not-found" in low or "failed to get unit file state" in low:
                    return "not-found", ""
            state = raw or "unknown"
            if state == "alias":
                # Ubuntu 26.04 上 `systemctl is-enabled chronyd` 返回 alias，
                # 真实 unit 是 chrony.service（已启用）。跟着别名走一次，
                # 否则会把已启用的服务判成未启用——真机上确实这么误判过。
                code2, real, _ = self._run(asset, ["systemctl", "show", "-p", "Id", "--value", key], timeout=15)
                real = real.strip()
                if code2 == 0 and real and real != key:
                    code3, out3, _ = self._run(asset, ["systemctl", "is-enabled", real], timeout=15)
                    resolved = out3.strip()
                    if code3 == 0 and resolved and resolved != "alias":
                        state = resolved
            return state, "" if state else self._fail_reason(code, err)

        if kind == "account_check":
            if key == "uid0_unique":
                code, out, err = self._run(
                    asset, ["awk", "-F:", "$3==0{print $1}", "/etc/passwd"], timeout=15
                )
                if code != 0:
                    return "unknown", self._fail_reason(code, err)
                return parse_uid0(out), ""
            if key == "empty_password":
                code, out, err = self._run(
                    asset, ["awk", "-F:", '$2==""{print $1}', "/etc/shadow"], timeout=15
                )
                if code != 0:
                    return "unknown", self._fail_reason(code, err)
                return parse_empty_password(out), ""
            if key == "gid0_unique":
                # 同时检查：主组 GID 为 0 的账户（/etc/passwd 第 4 列）与 GID 为 0 的组（/etc/group 第 3 列）。
                # 旧实现把 /etc/group 的成员列(第 4 列)当 GID 比较，正常机器也会得到 none 被误判不合规。
                # 各发行版默认的 GID 0 系统账户（root/halt/operator/shutdown/sync）视为正常，
                # 只把额外账户与额外 GID 0 组报出（否则 Ubuntu/Debian/CentOS 正常机器都会被误判）。
                code, out, err = self._run(
                    asset, ["awk", "-F:", "$4==0{print $1}", "/etc/passwd"], timeout=15
                )
                if code != 0:
                    return "unknown", self._fail_reason(code, err)
                code2, out2, err2 = self._run(
                    asset, ["awk", "-F:", "$3==0{print $1}", "/etc/group"], timeout=15
                )
                if code2 != 0:
                    return "unknown", self._fail_reason(code2, err2)
                return parse_gid0_accounts(out, out2), ""
            if key == "system_shell":
                code, out, err = self._run(
                    asset,
                    ["awk", "-F:", '($3 < 1000 && $1 != "root") && $7 !~ /(nologin|false|sync|shutdown|halt)$/ {print $1}',
                     "/etc/passwd"],
                    timeout=15,
                )
                if code != 0:
                    return "unknown", self._fail_reason(code, err)
                return parse_empty_password(out), ""
            if key == "root_hash_algo":
                code, out, err = self._run(
                    asset, ["awk", "-F:", '$1=="root"{print substr($2,1,3)}', "/etc/shadow"], timeout=15
                )
                if code != 0:
                    return "unknown", self._fail_reason(code, err)
                return parse_hash_algo(parse_hash_prefix(out)), ""
            return "unknown", f"未知账户检查项：{key}"

        if kind == "config_value":
            param = check.get("param") or ""
            if not param:
                return "unknown", "规则缺少配置项名（param）"
            exists, content, err = self._read_file(asset, key, cache)
            if not exists:
                if self._is_missing(err):
                    vendor = CONFIG_VENDOR_FALLBACK.get(key)
                    if vendor:
                        vexists, vcontent, _ = self._read_file(asset, vendor, cache)
                        if vexists:
                            return conf_get(vcontent, param), ""
                    parent = key.rsplit("/", 1)[0] or "/"
                    code, _, _ = self._run(asset, ["test", "-d", parent], timeout=10)
                    if code != 0:
                        # openSUSE 16 等把 /etc/security 移到了 /usr/etc/security，此时
                        # /etc/<x> 不存在不代表配置无处安放，仍按"缺配置"可补写；
                        # 而 /etc/audit 这类两处都没有的（未装 auditd）才判 missing-dir。
                        if parent.startswith("/etc"):
                            code2, _, _ = self._run(asset, ["test", "-d", "/usr" + parent], timeout=10)
                            if code2 == 0:
                                return "missing", ""
                        # 目录都不存在（如未装 auditd 时的 /etc/audit/auditd.conf）：
                        # 新建一个孤立配置文件不能带来任何加固效果，只提示不修复
                        return "missing-dir", ""
                    return "missing", ""
                return "unknown", self._fail_reason(1, err)
            return conf_get(content, param), ""

        if kind == "kernel_module":
            if "lsmod" not in cache:
                code, out, err = self._run(asset, ["lsmod"], timeout=15)
                if code != 0:
                    return "unknown", self._fail_reason(code, err)
                cache["lsmod"] = out
            loaded = parse_loaded_modules(cache["lsmod"])
            mods = [m.strip() for m in key.split(",") if m.strip()]
            hit = [m for m in mods if m in loaded]
            return ("loaded:" + ",".join(hit)) if hit else "none", ""

        if kind == "package_state":
            pkgs = [p.strip() for p in key.split(",") if p.strip()]
            if asset["os_family"] == "debian":
                # 不能用 `-f=${Status}\n`：这个 \n 在 Python 里是真实换行，会被
                # _remote 的换行检查直接拒掉（真机上报"命令参数不允许包含换行"）。
                code, out, err = self._run(asset, ["dpkg-query", "-W"] + pkgs, timeout=25)
                if code != 0 and not out.strip():
                    return "unknown", self._fail_reason(code, err)
                return parse_dpkg_listing(out, pkgs), ""
            code, out, err = self._run(asset, ["rpm", "-q", "--qf", "%{NAME};"] + pkgs, timeout=25)
            if code != 0 and not out.strip():
                return "unknown", self._fail_reason(code, err)
            result = parse_rpm_listing(out, pkgs)
            if result.startswith("missing:"):
                # RHEL 系常见虚拟提供：`vim` 由 `vim-enhanced` 提供，`rpm -q vim` 会报未安装；
                # 对精确名缺失的包再查一次 provides，避免把已具备能力的包误报缺失。
                still = []
                for pkg in result.split(":", 1)[1].split(","):
                    code2, out2, _ = self._run(asset, ["rpm", "-q", "--whatprovides", pkg], timeout=15)
                    if not (code2 == 0 and out2.strip()):
                        still.append(pkg)
                result = "installed" if not still else "missing:" + ",".join(still)
            return result, ""

        if kind == "firewall_state":
            if not self._has_systemd(asset, cache):
                pkg_cmd = ["dpkg-query", "-W", key] if asset.get("os_family") == "debian" else ["rpm", "-q", key]
                code, _, _ = self._run(asset, pkg_cmd, timeout=15)
                if code != 0:
                    return "not-installed", ""
                return "unknown", "目标机未运行 systemd，无法读取防火墙运行状态"
            code, out, err = self._run(asset, ["systemctl", "is-active", key], timeout=15)
            state = out.strip() or "inactive"
            if state != "active":
                # 分清"装了没开"和"根本没装"：后者无法用 systemctl 打开，
                # 自动修复必然失败，必须让报告说清楚（Debian 系默认没有 firewalld）。
                code2, loaded, _ = self._run(asset, ["systemctl", "show", "-p", "LoadState", "--value", key],
                                             timeout=15)
                if code2 == 0 and loaded.strip() in ("not-found", ""):
                    return "not-installed", ""
            return state, ""

        if kind == "timezone":
            if not self._has_systemd(asset, cache):
                code, out, _ = self._run(asset, ["cat", "/etc/sysconfig/clock"], timeout=10)
                if code == 0:
                    m = re.search(r'ZONE="?([^"\s]+)"?', out)
                    if m:
                        return m.group(1), ""
                code, out, _ = self._run(asset, ["readlink", "-f", "/etc/localtime"], timeout=10)
                m = re.search(r"/zoneinfo/(.+)$", out.strip()) if code == 0 else None
                if m:
                    return m.group(1).strip(), ""
                return "unknown", "目标机没有 timedatectl，无法读取时区"
            code, out, err = self._run(asset, ["timedatectl", "show", "-p", "Timezone", "--value"], timeout=15)
            if code != 0:
                return "unknown", self._fail_reason(code, err)
            return out.strip(), ""

        if kind == "pam_policy":
            param = str(check.get("param") or "")
            module = param.split(":", 1)[1] if ":" in param else param
            if not module:
                return "unknown", "规则缺少 PAM 模块名（param）"
            exists, content, err = self._read_file(asset, key, cache)
            if not exists:
                if self._is_missing(err):
                    return "unknown", f"PAM 配置文件不存在：{key}"
                return "unknown", self._fail_reason(1, err)
            return parse_pam_options(content, module), ""

        if kind == "pam_lockout":
            exists, content, err = self._read_file(asset, key, cache)
            if not exists:
                if self._is_missing(err):
                    return "unknown", f"PAM 配置文件不存在：{key}"
                return "unknown", self._fail_reason(1, err)
            ck = "pam_lockout_modules"
            if ck not in cache:
                cache[ck] = (self._pam_module_present(asset, "pam_faillock.so"),
                             self._pam_module_present(asset, "pam_tally2.so"))
            has_faillock, has_tally2 = cache[ck]
            module, val = pam_lockout_value(content, has_faillock, has_tally2)
            if not module:
                return "未安装 pam_faillock.so 或 pam_tally2.so（无法检查登录失败锁定）", ""
            return val, ""

        if kind == "file_lines":
            raw_req = check.get("required") or ""
            req_text = raw_req if isinstance(raw_req, str) else ",".join(str(x) for x in raw_req)
            required = [x.strip() for x in req_text.split(",") if x.strip()]
            if not required:
                return "unknown", "规则缺少必需配置行（required）"
            exists, content, err = self._read_file(asset, key, cache)
            if not exists:
                if self._is_missing(err):
                    content = ""
                else:
                    return "unknown", self._fail_reason(1, err)
            miss = missing_lines(content, required)
            return ("完整", "") if not miss else ("缺失：" + "；".join(miss), "")

        if kind == "listening_port":
            if "listeners" not in cache:
                code, out, err = self._run(asset, ["ss", "-lntu"], timeout=15)
                if code != 0:
                    code2, out2, err2 = self._run(asset, ["netstat", "-lntu"], timeout=15)
                    if code2 != 0:
                        cache["listeners"] = None
                        return "unknown", self._fail_reason(code, err or err2)
                    cache["listeners"] = parse_listeners(out2)
                else:
                    cache["listeners"] = parse_listeners(out)
            listeners = cache["listeners"]
            if listeners is None:
                return "unknown", "无法获取监听端口列表（ss/netstat 均不可用）"
            ports = [x.strip() for x in str(key).split(",") if x.strip()]
            return listening_ports_value(listeners, ports, str(check.get("scope") or "any")), ""

        if kind == "log_service":
            ck = f"log:{key}"
            if ck in cache:
                return cache[ck]
            state, err = self._read_one(
                asset, {"check": {"kind": "service_state", "key": key, "expect": "enabled"}}, cache
            )
            if err:
                return "unknown", err
            val = state
            if state != "enabled" and self._has_systemd(asset, cache):
                # 纯 journald 方案：服务在运行，且日志持久化（Storage=persistent，或 auto 且 /var/log/journal 存在）。
                code_a, out_a, _ = self._run(asset, ["systemctl", "is-active", "systemd-journald"], timeout=10)
                if code_a == 0 and out_a.strip() in ("active", "activating", "reloading"):
                    exists, content, _rerr = self._read_file(asset, "/etc/systemd/journald.conf", cache)
                    storage = ""
                    for line in (content if exists else "").splitlines():
                        t = line.strip()
                        if t and not t.startswith("#") and "=" in t:
                            k0, _, v0 = t.partition("=")
                            if k0.strip() == "Storage":
                                storage = v0.strip().lower()
                    if storage == "volatile":
                        persistent = False
                    elif storage == "persistent":
                        persistent = True
                    else:
                        code_d, _, _ = self._run(asset, ["test", "-d", "/var/log/journal"], timeout=10)
                        persistent = code_d == 0
                    if persistent:
                        val = "journald"
            cache[ck] = (val, "")
            return val, ""

        return "unknown", f"未实现的检查器：{kind}"

    # ---------- 变更 ----------

    def _pam_module_present(self, asset: dict, module: str) -> bool:
        for d in PAM_MODULE_DIRS:
            rc, _, _ = self._run(asset, ["test", "-f", f"{d}/{module}"], timeout=10)
            if rc == 0:
                return True
        return False

    def snapshot(self, asset: dict) -> dict:
        snap = {"asset_id": asset["id"], "at": db.utcnow(), "files": {}}
        for path in (SSHD_CONFIG, SYSCTL_PERSIST):
            code, out, _ = self._run(asset, ["cat", path], timeout=15)
            snap["files"][path] = out if code == 0 else None
        return snap

    def _backup_file(self, asset: dict, path: str, tag: str) -> tuple[str | None, str]:
        target = f"{BACKUP_DIR}/{path.strip('/').replace('/', '_')}.{tag}.bak"
        code, _, err = self._run(asset, ["mkdir", "-p", BACKUP_DIR], timeout=15)
        if code != 0:
            return None, self._fail_reason(code, err)
        # cp -aL：解引用符号链接，备份被指向的真实内容。PAM 文件（system-auth / password-auth）在
        # RHEL 系常是指向 authselect 目录的符号链接，tee 写穿链接改的是目标文件；若用 cp -a 只备份
        # 链接本身，恢复/回滚无法还原目标内容。
        # 未验证项：本机无法创建符号链接环境，仅做了逻辑修正与命令断言，待真机验证。
        code, _, err = self._run(asset, ["cp", "-aL", path, target], timeout=20)
        if code != 0:
            return None, self._fail_reason(code, err)
        return target, ""

    def _restore_file(self, asset: dict, path: str, backup: str | None, existed: bool) -> None:
        """把文件恢复到变更前：有备份从备份还原；原先不存在则删除平台新建的文件。"""
        if backup:
            self._run(asset, ["cp", "-a", backup, path], timeout=20)
        elif not existed:
            self._run(asset, ["rm", "-f", path], timeout=15)

    def apply(self, asset: dict, rule: dict, current: str) -> ActionResult:
        rem = rule.get("remediate") or {}
        action = rem.get("action")
        value = str(rem.get("value", ""))
        key = rule["check"]["key"]
        tag = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{rule['code']}-{int(time.time())}")

        if action == "set_sshd":
            key_low = str(key).strip().lower()
            value_low = value.strip().lower()
            # 兜底护栏：即使绕过计划阶段的降级，也绝不自动下发会切断平台自身管理通道的项。
            if key_low == "passwordauthentication" and value_low == "no" and asset.get("ssh_password"):
                return ActionResult(False, "已拒绝关闭口令认证：平台当前通过口令登录管理该主机，下发后 SSH 会立即"
                                           "拒绝口令认证，平台与回滚都将无法连接；请先配置并验证公钥登录后人工处理")
            if (key_low == "permitrootlogin" and value_low in ("no", "prohibit-password")
                    and str(asset.get("credential_ref") or "").strip().lower() == "root"):
                return ActionResult(False, "已拒绝禁用 root 登录：平台当前以 root 接入，下发后会失去管理通道；"
                                           "请改用可 sudo 的非 root 账号后再人工处理")
            code, main, err = self._run(asset, ["cat", SSHD_CONFIG], timeout=20)
            if code != 0:
                return ActionResult(False, f"读取 sshd_config 失败：{self._fail_reason(code, err)}")

            # 写哪里：有 drop-in 目录就写平台专属文件（00- 开头，在 Include 展开顺序里
            # 排在 50-cloud-init.conf 之前），否则改主配置。
            use_dropin = sshd_includes_dropin(main)
            path = SSHD_DROPIN if use_dropin else SSHD_CONFIG
            code, cur, _ = self._run(asset, ["cat", path], timeout=15)
            exists = code == 0
            backup: str | None = None
            if exists:
                backup, err = self._backup_file(asset, path, tag)
                if not backup:
                    return ActionResult(False, f"备份 {path} 失败，已中止变更：{err}")

            new_content = sshd_set(cur if exists else "", key, value)
            code, _, err = self._run(asset, ["tee", path], stdin_text=new_content, timeout=20)
            if code != 0:
                self._restore_file(asset, path, backup, exists)
                return ActionResult(False, f"写入 {path} 失败，已恢复原文件：{self._fail_reason(code, err)}")
            if use_dropin:
                code, _, err = self._run(asset, ["chmod", "600", path], timeout=10)
                if code != 0:
                    self._restore_file(asset, path, backup, exists)
                    return ActionResult(False, f"设置 {path} 权限失败（sshd 会拒绝读取）："
                                               f"{self._fail_reason(code, err)}；已恢复原文件", rollback_ref=None)

            # 写进去 ≠ 生效：用 root 视角回读真实生效值。重复项、drop-in 覆盖、
            # Include 顺序都可能让写入落空，这里必须当场发现而不是留给复验。
            # 发现未生效时**就地还原**，不把半成品留在主机上。
            code, out, err = self._run(asset, ["sshd", "-T"], timeout=25)
            if code != 0:
                self._restore_file(asset, path, backup, exists)
                return ActionResult(False, f"写入后无法读取生效配置，不能确认已生效，已恢复原文件："
                                           f"{self._fail_reason(code, err)}", rollback_ref=None)
            effective = sshd_parse(out).get(key.lower(), "unset")
            if effective.strip().lower() != value.strip().lower():
                where = f"{SSHD_DROPIN}" if use_dropin else SSHD_CONFIG
                self._restore_file(asset, path, backup, exists)
                return ActionResult(
                    False,
                    f"向 {where} 写入后 sshd 生效值仍是「{effective}」而非「{value}」——"
                    f"主配置里可能有更早的同名设置压过了它；本次写入已恢复，需人工处理",
                    rollback_ref=None)
            return ActionResult(True, f"已写入 {path} 并确认生效值为 {effective}，备份 {backup or '无（新建文件）'}",
                                before=current, after=value, rollback_ref=backup)

        if action == "set_sysctl":
            # 持久化文件先备份：回滚时若只还原运行时值，重启后 /etc/sysctl.d/99-chsm.conf
            # 里的新值会重新生效，等于"回滚了个寂寞"。
            code, content, _ = self._run(asset, ["cat", SYSCTL_PERSIST], timeout=15)
            existed = code == 0
            backup: str | None = None
            if existed:
                backup, berr = self._backup_file(asset, SYSCTL_PERSIST, tag)
                if not backup:
                    return ActionResult(False, f"备份 {SYSCTL_PERSIST} 失败，已中止变更：{berr}")
            code, _, err = self._run(asset, ["sysctl", "-w", f"{key}={value}"], timeout=20)
            if code != 0:
                return ActionResult(False, f"运行时参数设置失败：{self._fail_reason(code, err)}")
            persist = sysctl_set_line(content if existed else "", key, value)
            code, _, err = self._run(asset, ["tee", SYSCTL_PERSIST], stdin_text=persist, timeout=20)
            if code != 0:
                # 持久化失败时把运行时值改回去，不把半成品留给主机
                self._run(asset, ["sysctl", "-w", f"{key}={current}"], timeout=20)
                self._restore_file(asset, SYSCTL_PERSIST, backup, existed)
                return ActionResult(False, f"持久化失败（重启后会丢失），已恢复运行时值与原文件："
                                           f"{self._fail_reason(code, err)}")
            return ActionResult(True, f"已设置 {key}={value} 并写入 {SYSCTL_PERSIST}", before=current, after=value,
                                rollback_ref=backup)

        if action == "set_file_mode":
            code, _, err = self._run(asset, ["chmod", value, key], timeout=15)
            if code != 0:
                return ActionResult(False, f"权限修改失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已将 {key} 权限设为 {value}", before=current, after=value)

        if action == "disable_service":
            ok, why = self._unit_exists(asset, key)
            if not ok:
                return ActionResult(True, f"目标机没有 {key}（{why}），无需停用", before=current, after="not-found",
                                    changed=False)
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
                if code != 0:
                    return ActionResult(False, f"停用服务失败：{self._fail_reason(code, err)}")
                return ActionResult(True, f"已停用并取消开机自启：{key}", before=current, after="disabled")
            code, _, err = self._run(asset, ["chkconfig", key, "off"], timeout=20)
            if code != 0:
                return ActionResult(False, f"停用服务失败：{self._fail_reason(code, err)}")
            sc, _, serr = self._run(asset, ["service", key, "stop"], timeout=30)
            tail = "" if sc == 0 else f"（停止进程未成功：{self._fail_reason(sc, serr)}）"
            return ActionResult(True, f"已取消开机自启：{key}（SysV chkconfig）{tail}", before=current, after="disabled")

        if action == "disable_port_service":
            if not self._has_systemd(asset):
                return ActionResult(False, "目标机未使用 systemd，无法自动关联并停用对应服务，请人工确认")
            want = {p.strip() for p in str(value or key).split(",") if p.strip()}
            scope = str(rule["check"].get("scope") or "any")
            cache: dict = {}
            listeners, err = self._listener_procs(asset, cache)
            if err:
                return ActionResult(False, f"无法获取监听进程信息：{err}")
            hits = [
                h for h in listeners
                if str(h["port"]) in want
                and not (scope == "external" and _is_loopback(h["host"]))
            ]
            if not hits:
                return ActionResult(True, f"未发现目标端口在监听（当前 {current}），无需停用",
                                    before=current, after=current, changed=False)
            units: dict[str, bool] = {}
            unresolved: list[str] = []
            protected: list[str] = []
            for h in hits:
                tag = f"{h['port']}/{h['proto']}({h.get('proc') or '未知进程'}, pid={h.get('pid') or '?'})"
                if h.get("pid") is None:
                    unresolved.append(tag + " 读不到进程信息（需 sudo 提权）")
                    continue
                unit = self._unit_for_listener(asset, h, cache)
                if not unit:
                    unresolved.append(tag + " 未关联到 systemd 服务")
                    continue
                if protected_port_unit(unit, h.get("proc") or ""):
                    protected.append(f"{h['port']}/{h['proto']}→{unit}")
                    continue
                if unit not in units:
                    code, out, _ = self._run(asset, ["systemctl", "is-enabled", unit], timeout=10)
                    units[unit] = code == 0 and out.strip() == "enabled"
            if protected:
                return ActionResult(False, "以下端口由受保护的基础服务或 SSH 监听，平台拒绝自动停用："
                                    + "，".join(protected) + "；请人工核对")
            if unresolved:
                return ActionResult(False, "以下监听端口无法自动关联 systemd 服务或无权查看进程，未做停用，"
                                    "请人工确认业务后处理：" + "；".join(unresolved))
            if not units:
                return ActionResult(True, f"没有需要停用的服务（当前 {current}）",
                                    before=current, after=current, changed=False)
            stopped: list[tuple[str, bool]] = []
            for unit, was_enabled in units.items():
                code, _, err = self._run(asset, ["systemctl", "disable", "--now", unit], timeout=30)
                if code != 0:
                    restore_errs: list[str] = []
                    for u2, e2 in stopped:
                        cmd = ["systemctl", "enable", "--now", u2] if e2 else ["systemctl", "start", u2]
                        c2, _, er2 = self._run(asset, cmd, timeout=30)
                        if c2 != 0:
                            restore_errs.append(f"{u2}（{self._fail_reason(c2, er2)}）")
                    extra = ""
                    if stopped:
                        extra = ("；已恢复本次已停用的服务" if not restore_errs
                                 else "；部分服务恢复失败，需人工确认：" + "、".join(restore_errs))
                    return ActionResult(False, f"停用 {unit} 失败：{self._fail_reason(code, err)}{extra}")
                stopped.append((unit, was_enabled))
            ref = ",".join(f"{u}:{'enabled' if e else 'other'}" for u, e in stopped)
            names = "、".join(u for u, _ in stopped)
            return ActionResult(True, f"已停用并取消开机自启：{names}", before=current,
                                after="stopped:" + names, rollback_ref=ref)

        if action == "enable_service":
            ok, why = self._unit_exists(asset, key)
            if not ok:
                # 服务未安装时不要假装执行：systemctl 会失败并让整台主机回滚，
                # 更糟的是有人把它当成"已修复"。
                return ActionResult(False, f"目标机未安装 {key}（{why}）：请先安装对应软件包，"
                                           f"或用 install_packages 确认包名后重试")
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            else:
                code, _, err = self._run(asset, ["chkconfig", key, "on"], timeout=20)
                if code == 0:
                    code, _, err = self._run(asset, ["service", key, "start"], timeout=30)
            if code != 0:
                return ActionResult(False, f"启用服务失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已启用并设为开机自启：{key}", before=current, after="enabled")

        if action == "install_packages":
            pkgs = [p.strip() for p in key.split(",") if p.strip()]
            family = asset.get("os_family")
            if family == "debian":
                # noninteractive 避免 dpkg 在无 TTY 时卡在 debconf 提问
                argv = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y"] + pkgs
                code, out, err = self._run(asset, argv, timeout=180)
            elif family == "suse":
                argv = ["zypper", "--non-interactive", "install", "-y"] + pkgs
                code, out, err = self._run(asset, argv, timeout=240)
            else:
                argv = ["dnf", "install", "-y"] + pkgs
                code, out, err = self._run(asset, argv, timeout=240)
                # CentOS 6 等只有 yum 没有 dnf
                if code == 127 or "command not found" in (err or "").lower():
                    argv = ["yum", "install", "-y"] + pkgs
                    code, out, err = self._run(asset, argv, timeout=240)
            if code != 0:
                return ActionResult(False, f"安装失败（不做全量升级）：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已安装：{', '.join(pkgs)}", before=current, after="installed")

        if action == "enable_firewall":
            ok, why = self._unit_exists(asset, key)
            if not ok:
                # 服务未安装时不要假装执行：systemctl 会失败并让整台主机回滚，
                return ActionResult(False, f"目标机未安装 {key}（{why}）：Debian/Ubuntu 默认用 ufw 或 "
                                           f"nftables，平台不擅自切换防火墙方案，请人工处理后复验")
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            else:
                code, _, err = self._run(asset, ["chkconfig", key, "on"], timeout=20)
                if code == 0:
                    code, _, err = self._run(asset, ["service", key, "start"], timeout=30)
            if code != 0:
                return ActionResult(False, f"启用失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已启用 {key}", before=current, after="active")

        if action == "set_timezone":
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["timedatectl", "set-timezone", value], timeout=20)
            else:
                code, _, err = self._run(
                    asset, ["ln", "-sf", f"/usr/share/zoneinfo/{value}", "/etc/localtime"], timeout=15
                )
                if code == 0:
                    rc, cc, _ = self._run(asset, ["cat", "/etc/sysconfig/clock"], timeout=10)
                    if rc == 0:
                        lines, replaced = [], False
                        for ln in cc.splitlines():
                            if ln.strip().startswith("ZONE="):
                                lines.append(f'ZONE="{value}"')
                                replaced = True
                            else:
                                lines.append(ln)
                        if not replaced:
                            lines.append(f'ZONE="{value}"')
                        self._run(asset, ["tee", "/etc/sysconfig/clock"], timeout=15,
                                  stdin_text="\n".join(lines) + "\n")
            if code != 0:
                return ActionResult(False, f"时区设置失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"时区已设为 {value}", before=current, after=value)

        if action == "set_config":
            param = rule["check"].get("param") or ""
            if not param:
                return ActionResult(False, "规则缺少配置项名（param）")
            code, content, err = self._run(asset, ["cat", key], timeout=15)
            exists = code == 0
            if not exists and not self._is_missing(err or ""):
                return ActionResult(False, f"读取 {key} 失败，已中止变更：{self._fail_reason(code, err)}")
            base = content if exists else ""
            if not exists:
                vendor = CONFIG_VENDOR_FALLBACK.get(key)
                if vendor:
                    vc, vcontent, _ = self._run(asset, ["cat", vendor], timeout=15)
                    if vc == 0:
                        # 以发行版 vendor 文件为底稿写 /etc 副本，避免新建文件只剩一行参数、
                        # 把 shadow 的其它默认值全部冲掉（openSUSE Leap 16 的 /usr/etc/login.defs）。
                        base = vcontent
                parent = key.rsplit("/", 1)[0] or "/"
                rc, _, _ = self._run(asset, ["test", "-d", parent], timeout=10)
                if rc != 0:
                    mc, _, merr = self._run(asset, ["mkdir", "-p", parent], timeout=15)
                    if mc != 0:
                        return ActionResult(False, f"创建配置目录 {parent} 失败：{self._fail_reason(mc, merr)}")
            backup: str | None = None
            if exists:
                backup, berr = self._backup_file(asset, key, tag)
                if not backup:
                    return ActionResult(False, f"备份 {key} 失败，已中止变更：{berr}")
            new_content = conf_set(base, param, value, rem.get("sep") or "space")
            code, _, err = self._run(asset, ["tee", key], stdin_text=new_content, timeout=20)
            if code != 0:
                self._restore_file(asset, key, backup, exists)
                return ActionResult(False, f"写入 {key} 失败，已恢复原文件：{self._fail_reason(code, err)}")
            code, readback, _ = self._run(asset, ["cat", key], timeout=15)
            if code != 0 or conf_get(readback, param).strip().lower() != value.strip().lower():
                self._restore_file(asset, key, backup, exists)
                return ActionResult(False, f"已写入 {key}，但回读 {param} 未得到目标值 {value}，已恢复原文件")
            return ActionResult(True, f"已设置 {key} 的 {param} = {value}"
                                      + (f"，原文件备份 {backup}" if backup else "（新建文件）"),
                                before=current, after=value, rollback_ref=backup)

        if action == "set_pam_policy":
            param = str(rule["check"].get("param") or "")
            module = param.split(":", 1)[1] if ":" in param else param
            if not module:
                return ActionResult(False, "规则缺少 PAM 模块名（param）")
            code, content, err = self._run(asset, ["cat", key], timeout=15)
            if code != 0:
                return ActionResult(False, f"读取 {key} 失败，已中止变更：{self._fail_reason(code, err)}")
            # 兜底：PAM 模块未安装时写入对应行会让所有新认证失败，必须先确认模块存在
            present = False
            for d in PAM_MODULE_DIRS:
                rc, _, _ = self._run(asset, ["test", "-f", f"{d}/{module}"], timeout=10)
                if rc == 0:
                    present = True
                    break
            if not present:
                return ActionResult(False, f"目标机未安装 PAM 模块 {module}，已中止变更（未写入 {key}）；"
                                           f"请先安装对应软件包后再执行")
            # 参照 set_pam_lockout：RHEL 系 sshd 认证实际走 /etc/pam.d/password-auth。
            # 仅当该 sibling 存在且已引用同一 PAM 模块（适用）时一并更新；不存在或不适用时
            # 不新建/不追加，避免破坏认证栈。
            # 边界标注：Debian/Ubuntu/SUSE PAM 路径映射与 ACCT-014/015 的 applies_to 扩围
            # 仍待南昌5节点真机采集验证，这里不做跨发行版路径猜测，也不在规则包里放开这三族。
            targets: list[tuple[str, str]] = [(key, content)]
            if key == "/etc/pam.d/system-auth":
                sibling = "/etc/pam.d/password-auth"
                ec, _, _ = self._run(asset, ["test", "-e", sibling], timeout=10)
                if ec == 0:
                    sc, scontent, serr = self._run(asset, ["cat", sibling], timeout=15)
                    if sc != 0:
                        # 存在但读不到：不能当成“不适用”静默跳过（否则 password-auth 与 system-auth 策略
                        # 可能不一致），必须在任何写入前中止，做到“要么两处都改，要么都不改”。
                        return ActionResult(False, "读取 password-auth 失败，已中止变更（未写入任何文件）："
                                                   f"{self._fail_reason(sc, serr)}")
                    if parse_pam_options(scontent, module) != "unset":
                        targets.append((sibling, scontent))
            changes: list[tuple[str, str]] = []
            for path, base in targets:
                new_content = pam_set_line(base, module, value)
                if new_content != base:
                    changes.append((path, new_content))
            if not changes:
                return ActionResult(True, f"{key} 等 PAM 配置的 {module} 策略参数已符合目标，无需修改",
                                    before=content, after=" ".join(value.split()[3:]), changed=False)
            backups: dict[str, str] = {}
            for path, _new in changes:
                backup, berr = self._backup_file(asset, path, tag)
                if not backup:
                    return ActionResult(False, f"备份 {path} 失败，已中止变更：{berr}")
                backups[path] = backup
            def _restore_all() -> list[str]:
                """逐文件还原备份，返回恢复失败的路径（空列表=全部已恢复）。"""
                bad_paths: list[str] = []
                for p2, b2 in backups.items():
                    rc2, _, _ = self._run(asset, ["cp", "-a", b2, p2], timeout=20)
                    if rc2 != 0:
                        bad_paths.append(p2)
                return bad_paths

            for path, new_content in changes:
                code, _, err = self._run(asset, ["tee", path], stdin_text=new_content, timeout=20)
                if code != 0:
                    failed = _restore_all()
                    if failed:
                        return ActionResult(False, f"写入 {path} 失败（{self._fail_reason(code, err)}），"
                                                   f"且恢复失败：{'、'.join(failed)}；请人工从备份还原")
                    return ActionResult(False, f"写入 {path} 失败，已恢复原文件：{self._fail_reason(code, err)}")
            want = {x.lower() for x in value.split()[3:] if x}
            for path, _new in changes:
                rc, readback, _ = self._run(asset, ["cat", path], timeout=15)
                have = {x.lower() for x in parse_pam_options(readback, module).split() if x} if rc == 0 else set()
                if rc != 0 or not want.issubset(have):
                    failed = _restore_all()
                    if failed:
                        return ActionResult(False, f"已写入 {path}，但回读 PAM 模块 {module} 的参数未包含目标值，"
                                                   f"且恢复失败：{'、'.join(failed)}；请人工核对并还原")
                    return ActionResult(False, f"已写入 {path}，但回读 PAM 模块 {module} 的参数未包含目标值，已恢复原文件")
            names = "、".join(p for p, _ in changes)
            return ActionResult(True, f"已更新 {names} 中 {module} 的策略参数；原文件已备份",
                                before=content, after=" ".join(value.split()[3:]),
                                rollback_ref=json.dumps(backups, ensure_ascii=False))

        if action == "set_pam_lockout":
            code, content, err = self._run(asset, ["cat", key], timeout=15)
            if code != 0:
                return ActionResult(False, f"读取 {key} 失败，已中止变更：{self._fail_reason(code, err)}")
            target_tokens = [t for t in value.split() if t]
            if not target_tokens:
                return ActionResult(False, "规则缺少登录失败锁定目标参数")
            has_faillock = self._pam_module_present(asset, "pam_faillock.so")
            has_tally2 = self._pam_module_present(asset, "pam_tally2.so")
            if not has_faillock and not has_tally2:
                return ActionResult(False, f"目标机未安装 PAM 模块 pam_faillock.so 或 pam_tally2.so，已中止变更"
                                           f"（未写入 {key}）；请先安装系统自带的 PAM 模块后再执行")
            module = choose_pam_lockout_module(content, has_faillock, has_tally2)
            targets: list[tuple[str, str]] = [(key, content)]
            if key == "/etc/pam.d/system-auth":
                # sshd 走 /etc/pam.d/password-auth 认证；存在且启用同一模块时一并更新，避免只改 login 不改 SSH
                sibling = "/etc/pam.d/password-auth"
                sc, scontent, _ = self._run(asset, ["cat", sibling], timeout=15)
                if sc == 0 and parse_pam_options(scontent, module) != "unset":
                    targets.append((sibling, scontent))
            changes: list[tuple[str, str]] = []
            for path, base in targets:
                if pam_lockout_ok(base, module, target_tokens):
                    continue
                new_content = pam_lockout_remediate(base, module, target_tokens)
                if new_content is None:
                    return ActionResult(False, f"目标机已安装 {module}，但 {path} 中没有可更新的 {module} 锁定策略行，"
                                               f"已中止变更（未写入 {key}）；请人工配置 PAM 登录失败锁定策略")
                changes.append((path, new_content))
            if not changes:
                return ActionResult(True, f"{key} 等 PAM 配置的 {module} 登录失败锁定策略已符合目标，无需修改",
                                    before=current, after=" ".join(target_tokens), changed=False)
            backups: dict[str, str] = {}
            for path, _new in changes:
                bak, berr = self._backup_file(asset, path, tag)
                if not bak:
                    return ActionResult(False, f"备份 {path} 失败，已中止变更：{berr}")
                backups[path] = bak
            for path, new_content in changes:
                code, _, err = self._run(asset, ["tee", path], stdin_text=new_content, timeout=20)
                if code != 0:
                    for p2, b2 in backups.items():
                        self._run(asset, ["cp", "-a", b2, p2], timeout=20)
                    return ActionResult(False, f"写入 {path} 失败，已恢复原文件：{self._fail_reason(code, err)}")
            for path, _new in changes:
                rc, readback, _ = self._run(asset, ["cat", path], timeout=15)
                if rc != 0 or not pam_lockout_ok(readback, module, target_tokens):
                    for p2, b2 in backups.items():
                        self._run(asset, ["cp", "-a", b2, p2], timeout=20)
                    return ActionResult(False, f"已写入 {path}，但回读 {module} 参数未包含目标值或结构不完整，已恢复原文件")
            names = "、".join(p for p, _ in changes)
            return ActionResult(True, f"已更新 {names} 中 {module} 的登录失败锁定策略（{value}）；原文件已备份",
                                before=current, after=" ".join(target_tokens),
                                rollback_ref=json.dumps(backups, ensure_ascii=False))

        if action == "append_lines":
            lines = [x.strip() for x in value.split(",") if x.strip()]
            if not lines:
                return ActionResult(False, "规则缺少要追加的配置行")
            code, content, err = self._run(asset, ["cat", key], timeout=15)
            exists = code == 0
            if not exists and not self._is_missing(err or ""):
                return ActionResult(False, f"读取 {key} 失败，已中止变更：{self._fail_reason(code, err)}")
            if not exists:
                parent = key.rsplit("/", 1)[0] or "/"
                rc, _, _ = self._run(asset, ["test", "-d", parent], timeout=10)
                if rc != 0:
                    mc, _, merr = self._run(asset, ["mkdir", "-p", parent], timeout=15)
                    if mc != 0:
                        return ActionResult(False, f"创建配置目录 {parent} 失败：{self._fail_reason(mc, merr)}")
            base = content if exists else ""
            todo = missing_lines(base, lines)
            if not todo:
                return ActionResult(True, f"{key} 已包含全部目标配置，无需修改",
                                    before=current, after=current, changed=False)
            backup: str | None = None
            if exists:
                backup, berr = self._backup_file(asset, key, tag)
                if not backup:
                    return ActionResult(False, f"备份 {key} 失败，已中止变更：{berr}")
            new_content = base if (not base or base.endswith("\n")) else base + "\n"
            new_content += "\n".join(todo) + "\n"
            code, _, err = self._run(asset, ["tee", key], stdin_text=new_content, timeout=20)
            if code != 0:
                self._restore_file(asset, key, backup, exists)
                return ActionResult(False, f"写入 {key} 失败，已恢复原文件：{self._fail_reason(code, err)}")
            code, readback, _ = self._run(asset, ["cat", key], timeout=15)
            if code != 0 or missing_lines(readback, lines):
                self._restore_file(asset, key, backup, exists)
                return ActionResult(False, f"已写入 {key}，但回读未找到全部目标配置，已恢复原文件")
            return ActionResult(True, f"已在 {key} 补齐 {len(todo)} 项配置"
                                      + (f"，原文件已备份 {backup}" if backup else "（新建文件）"),
                                before=current, after="完整", rollback_ref=backup)

        if action == "disable_module":
            mods = [m.strip() for m in key.split(",") if m.strip()]
            code, content, err = self._run(asset, ["cat", MODPROBE_FILE], timeout=15)
            exists = code == 0
            backup: str | None = None
            if exists:
                backup, berr = self._backup_file(asset, MODPROBE_FILE, tag)
                if not backup:
                    return ActionResult(False, f"备份 {MODPROBE_FILE} 失败，已中止变更：{berr}")
            text = content if exists else ""
            for mod in mods:
                if f"install {mod} " not in text:
                    text += ("" if (not text or text.endswith("\n")) else "\n") + f"install {mod} /bin/true\n"
                if f"blacklist {mod}" not in text:
                    text += f"blacklist {mod}\n"
            code, _, err = self._run(asset, ["tee", MODPROBE_FILE], stdin_text=text, timeout=20)
            if code != 0:
                self._restore_file(asset, MODPROBE_FILE, backup, exists)
                return ActionResult(False, f"写入 {MODPROBE_FILE} 失败，已恢复原文件：{self._fail_reason(code, err)}")
            code, lsmod, _ = self._run(asset, ["lsmod"], timeout=15)
            loaded = parse_loaded_modules(lsmod) if code == 0 else set()
            for mod in mods:
                if mod in loaded:
                    rc, _, rerr = self._run(asset, ["modprobe", "-r", mod], timeout=20)
                    if rc != 0:
                        self._restore_file(asset, MODPROBE_FILE, backup, exists)
                        return ActionResult(False, f"已禁止加载 {mod}，但卸载已加载模块失败（可能仍在使用）："
                                                   f"{self._fail_reason(rc, rerr)}；已恢复 {MODPROBE_FILE}")
            return ActionResult(True, f"已禁止加载文件系统模块：{', '.join(mods)}（并卸载本次已加载的模块）",
                                before=current, after="absent", rollback_ref=backup)

        return ActionResult(False, f"平台不提供「{action}」的远程自动执行（需人工处理）")

    def validate(self, asset: dict, rule: dict) -> ActionResult:
        if rule["check"]["kind"] == "sshd_config":
            code, out, err = self._run(asset, ["sshd", "-t"], timeout=20)
            if code != 0:
                return ActionResult(False, f"sshd -t 校验失败：{self._fail_reason(code, err)}", output=err)
            return ActionResult(True, "sshd -t 语法校验通过（尚未 reload，当前会话未受影响）", output=out)
        return ActionResult(True, "变更后复检通过")

    def reload_service(self, asset: dict, rule: dict) -> ActionResult:
        if rule["check"]["kind"] != "sshd_config":
            return ActionResult(True, "无需 reload")
        if self._has_systemd(asset):
            for unit in ("sshd", "ssh"):
                code, _, err = self._run(asset, ["systemctl", "reload", unit], timeout=20)
                if code == 0:
                    return ActionResult(True, f"已 reload {unit}，新配置生效")
        # CentOS 6 等 SysV 主机没有 systemctl
        for unit in ("sshd", "ssh"):
            code, _, err = self._run(asset, ["service", unit, "reload"], timeout=20)
            if code == 0:
                return ActionResult(True, f"已 reload {unit}，新配置生效")
        return ActionResult(False, "配置已写入但 reload 失败：请人工确认新会话是否可用")

    def rollback(self, asset: dict, rule: dict, before: str, ref: str | None) -> ActionResult:
        rem = rule.get("remediate") or {}
        action = rem.get("action")
        key = rule["check"]["key"]

        if action == "set_sshd":
            code, main, _ = self._run(asset, ["cat", SSHD_CONFIG], timeout=20)
            path = SSHD_DROPIN if (code == 0 and sshd_includes_dropin(main)) else SSHD_CONFIG
            if not ref:
                if path != SSHD_DROPIN:
                    return ActionResult(False, "缺少备份引用，无法自动回滚：请人工恢复 sshd_config")
                # 平台新建的 drop-in 没有备份，删除即等于还原（只允许删这一个固定路径）
                code, _, err = self._run(asset, ["rm", "-f", SSHD_DROPIN], timeout=15)
                if code != 0:
                    return ActionResult(False, f"删除 {SSHD_DROPIN} 失败：{self._fail_reason(code, err)}")
                code, _, err = self._run(asset, ["sshd", "-t"], timeout=20)
                if code != 0:
                    return ActionResult(False, f"回滚后 sshd -t 仍失败：{self._fail_reason(code, err)}")
                self.reload_service(asset, rule)
                return ActionResult(True, f"已删除平台新建的 {SSHD_DROPIN} 并通过 sshd -t", after=before)
            code, _, err = self._run(asset, ["cp", "-a", ref, path], timeout=20)
            if code != 0:
                return ActionResult(False, f"回滚失败：{self._fail_reason(code, err)}")
            code, _, err = self._run(asset, ["sshd", "-t"], timeout=20)
            if code != 0:
                return ActionResult(False, f"回滚后 sshd -t 仍失败：{self._fail_reason(code, err)}")
            self.reload_service(asset, rule)
            return ActionResult(True, f"已从备份 {ref} 恢复 {path} 并通过 sshd -t", after=before)

        if action == "set_sysctl":
            code, _, err = self._run(asset, ["sysctl", "-w", f"{key}={before}"], timeout=20)
            if code != 0:
                return ActionResult(False, f"回滚运行时参数失败：{self._fail_reason(code, err)}", after=before)
            if ref:
                code, _, err = self._run(asset, ["cp", "-a", ref, SYSCTL_PERSIST], timeout=20)
                if code != 0:
                    return ActionResult(False, f"运行时已恢复，但 {SYSCTL_PERSIST} 还原失败：{self._fail_reason(code, err)}",
                                        after=before)
                return ActionResult(True, f"已恢复原值，并从备份 {ref} 还原 {SYSCTL_PERSIST}", after=before)
            code, _, err = self._run(asset, ["rm", "-f", SYSCTL_PERSIST], timeout=15)
            if code != 0:
                return ActionResult(False, f"运行时已恢复，但删除新建的 {SYSCTL_PERSIST} 失败：{self._fail_reason(code, err)}",
                                    after=before)
            return ActionResult(True, f"已恢复原值并删除平台新建的 {SYSCTL_PERSIST}", after=before)

        if action == "set_file_mode":
            code, _, err = self._run(asset, ["chmod", before, key], timeout=15)
            return ActionResult(code == 0, "已恢复原权限" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "disable_service":
            if before in ("not-found", "masked"):
                return ActionResult(True, "原本不存在或已屏蔽该服务，无需恢复", after=before)
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            else:
                code, _, err = self._run(asset, ["chkconfig", key, "on"], timeout=20)
                if code == 0:
                    code, _, err = self._run(asset, ["service", key, "start"], timeout=30)
            return ActionResult(code == 0, "已恢复服务" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "disable_port_service":
            entries = [x for x in (ref or "").split(",") if x]
            if not entries:
                return ActionResult(False, "缺少被停用服务的记录，无法自动恢复：请人工恢复服务")
            restored: list[str] = []
            for item in entries:
                unit, _, state = item.partition(":")
                if state == "enabled":
                    code, _, err = self._run(asset, ["systemctl", "enable", "--now", unit], timeout=30)
                else:
                    code, _, err = self._run(asset, ["systemctl", "start", unit], timeout=30)
                if code != 0:
                    return ActionResult(False, f"恢复 {unit} 失败：{self._fail_reason(code, err)}"
                                               f"；已恢复：{'、'.join(restored) or '无'}", after=before)
                restored.append(unit)
            return ActionResult(True, f"已恢复服务：{'、'.join(restored)}", after=before)

        if action == "set_pam_lockout":
            try:
                backups = json.loads(ref or "{}")
            except ValueError:
                backups = {}
            if not isinstance(backups, dict) or not backups:
                return ActionResult(False, f"缺少备份引用，无法自动回滚：请人工恢复 {key}", after=before)
            restored: list[str] = []
            for path, bak in backups.items():
                code, _, err = self._run(asset, ["cp", "-a", str(bak), path], timeout=20)
                if code != 0:
                    return ActionResult(False, f"回滚 {path} 失败：{self._fail_reason(code, err)}；"
                                               f"已恢复：{'、'.join(restored) or '无'}", after=before)
                restored.append(path)
            return ActionResult(True, "已从备份还原 " + "、".join(restored), after=before)

        if action == "set_pam_policy":
            # 新版 rollback_ref 为 {路径: 备份文件} 的 JSON 映射（单/多文件统一）；
            # 兼容旧记录的单路径字符串 rollback_ref（仅对应规则 check.key）。
            backups_rb: dict[str, str] = {}
            ref_text = (ref or "").strip()
            parsed = None
            if ref_text:
                try:
                    parsed = json.loads(ref_text)
                except ValueError:
                    parsed = None
            if isinstance(parsed, dict) and parsed:
                backups_rb = {str(k): str(v) for k, v in parsed.items() if k and v}
            elif ref_text:
                backups_rb = {key: ref_text}
            if not backups_rb:
                code, _, err = self._run(asset, ["rm", "-f", key], timeout=15)
                return ActionResult(code == 0, f"已删除平台新建的 {key}" if code == 0
                                    else f"回滚失败：{self._fail_reason(code, err)}", after=before)
            restored: list[str] = []
            for path, bak in backups_rb.items():
                code, _, err = self._run(asset, ["cp", "-a", bak, path], timeout=20)
                if code != 0:
                    return ActionResult(False, f"回滚 {path} 失败：{self._fail_reason(code, err)}；"
                                               f"已恢复：{'、'.join(restored) or '无'}", after=before)
                restored.append(path)
            return ActionResult(True, "已从备份还原 " + "、".join(restored), after=before)

        if action in ("set_config", "disable_module", "append_lines"):
            path = MODPROBE_FILE if action == "disable_module" else key
            if ref:
                code, _, err = self._run(asset, ["cp", "-a", ref, path], timeout=20)
                return ActionResult(code == 0, f"已从备份 {ref} 还原 {path}" if code == 0
                                    else f"回滚失败：{self._fail_reason(code, err)}", after=before)
            code, _, err = self._run(asset, ["rm", "-f", path], timeout=15)
            return ActionResult(code == 0, f"已删除平台新建的 {path}" if code == 0
                                else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "enable_service":
            if before in ("enabled", "static"):
                return ActionResult(True, "原本即为启用状态，无需回滚")
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
            else:
                code, _, err = self._run(asset, ["chkconfig", key, "off"], timeout=20)
                if code == 0:
                    self._run(asset, ["service", key, "stop"], timeout=30)
            return ActionResult(code == 0, "已恢复原状态" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "enable_firewall":
            if before == "active":
                return ActionResult(True, "原本即已启用，无需回滚")
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
            else:
                code, _, err = self._run(asset, ["chkconfig", key, "off"], timeout=20)
                if code == 0:
                    self._run(asset, ["service", key, "stop"], timeout=30)
            return ActionResult(code == 0, "已恢复原状态" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "set_timezone":
            if self._has_systemd(asset):
                code, _, err = self._run(asset, ["timedatectl", "set-timezone", before], timeout=20)
            else:
                code, _, err = self._run(
                    asset, ["ln", "-sf", f"/usr/share/zoneinfo/{before}", "/etc/localtime"], timeout=15
                )
            return ActionResult(code == 0, "已恢复原时区" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        return ActionResult(False, "该操作按设计不支持自动回滚，需要人工处置")
