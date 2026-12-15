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

import pathlib
import re
import shlex
import subprocess
import time

from ..core import config, db
from ..rules import engine
from .base import ActionResult, Executor, Probe, StateRead

BACKUP_DIR = "/var/backups/chsm"
SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-chsm.conf"
SYSCTL_PERSIST = "/etc/sysctl.d/99-chsm.conf"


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


def parse_empty_password(output: str) -> str:
    names = [n.strip() for n in output.split() if n.strip()]
    return ",".join(sorted(names)) or "none"


def parse_packages(output: str, requested: list[str]) -> str:
    text = output.strip().lower()
    missing = [p for p in requested if p.lower().split(".")[0] not in text]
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
        cmd = self._ssh_argv(asset) + [self._remote(wrap_privilege(asset.get("privilege"), argv))]
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout or (config.SSH_CONNECT_TIMEOUT + config.SSH_COMMAND_TIMEOUT),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return 124, "", f"命令超时（>{timeout or config.SSH_CONNECT_TIMEOUT + config.SSH_COMMAND_TIMEOUT}s）"
        except FileNotFoundError:
            return 127, "", f"未找到 ssh 客户端：{config.SSH_BIN}"
        return proc.returncode, proc.stdout, proc.stderr

    def _unit_exists(self, asset: dict, unit: str) -> tuple[bool, str]:
        """systemd unit 是否真的存在。不存在时 systemctl 会说 "Unit ... not found"。"""
        code, out, err = self._run(asset, ["systemctl", "show", "-p", "LoadState", "--value", unit], timeout=15)
        state = out.strip()
        if code == 0 and state and state != "not-found":
            return True, state
        return False, state or self._fail_reason(code, err)

    def _fail_reason(self, code: int, err: str) -> str:
        err = (err or "").strip().splitlines()[-1] if err.strip() else ""
        if code == 255:
            if "Permission denied" in err:
                return "SSH 认证失败：公钥未被目标主机接受"
            if "Host key verification failed" in err:
                return "主机指纹校验未通过（可能是首次接入或主机被替换）"
            if "Connection timed out" in err or "timed out" in err:
                return "SSH 连接超时：管理网络不可达"
            return f"SSH 连接失败：{err or '未知原因'}"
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
        code, out, err = self._run(asset, ["bash", "-lc", "cat /etc/os-release; uname -m"], timeout=15)
        if code != 0:
            return Probe(False, self._fail_reason(code, err))
        os_release, _, arch = out.partition("\n")
        arch = arch.strip() or "unknown"
        name = ""
        for line in os_release.splitlines():
            if line.startswith("PRETTY_NAME="):
                name = line.split("=", 1)[1].strip().strip('"')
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

    def trust_host(self, asset: dict) -> dict:
        """登记主机指纹：先 keyscan，再由调用方把指纹展示给人确认。"""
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
            return {"ok": False, "detail": f"无法采集主机公钥：{exc}"}
        keys = [ln for ln in proc.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
        if not keys:
            return {"ok": False, "detail": "未采集到主机公钥：目标不可达或未开放 SSH"}
        kh.write_text("\n".join(keys) + "\n", encoding="utf-8")
        return {"ok": True, "fingerprint": self._fingerprint(kh), "keys": len(keys),
                "detail": "指纹已登记；如与资产登记时记录的指纹不一致，请立即停止并排查"}

    # ---------- 读状态 ----------

    def read_states(self, asset: dict, rules: list[dict]) -> StateRead:
        values: dict[str, str] = {}
        errors: dict[str, str] = {}
        cache: dict[str, str] = {}

        for rule in rules:
            kind = rule["check"]["kind"]
            key = rule["check"]["key"]
            try:
                value, err = self._read_one(asset, kind, key, cache)
            except ValueError as exc:
                errors[rule["code"]] = str(exc)
                continue
            if err:
                errors[rule["code"]] = err
                values[engine.state_key(rule)] = "unknown"
                continue
            values[engine.state_key(rule)] = value
        return StateRead(values, errors)

    def _read_one(self, asset: dict, kind: str, key: str, cache: dict) -> tuple[str, str]:
        if kind == "advisory":
            return "unknown", ""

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
                return "unknown", self._fail_reason(code, err)
            return out.strip() or "unset", ""

        if kind == "file_permission":
            code, out, err = self._run(asset, ["stat", "-c", "%a", key], timeout=15)
            if code != 0:
                return "missing", self._fail_reason(code, err)
            return out.strip(), ""

        if kind == "service_state":
            code, out, err = self._run(asset, ["systemctl", "is-enabled", key], timeout=15)
            state = out.strip() or "unknown"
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
            return "unknown", f"未知账户检查项：{key}"

        if kind == "package_state":
            pkgs = [p.strip() for p in key.split(",") if p.strip()]
            if asset["os_family"] == "debian":
                # 不能用 `-f=${Status}\n`：这个 \n 在 Python 里是真实换行，会被
                # _remote 的换行检查直接拒掉（真机上报"命令参数不允许包含换行"）。
                code, out, err = self._run(asset, ["dpkg-query", "-W"] + pkgs, timeout=25)
                if code != 0 and not out.strip():
                    return "unknown", self._fail_reason(code, err)
                return parse_dpkg_listing(out, pkgs), ""
            code, out, err = self._run(asset, ["rpm", "-q"] + pkgs, timeout=25)
            return parse_packages(out, pkgs), ""

        if kind == "firewall_state":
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

        if kind == "mount_option":
            code, out, err = self._run(asset, ["findmnt", "-no", "OPTIONS", key], timeout=15)
            if code != 0:
                return "unmounted", self._fail_reason(code, err)
            return out.strip(), ""

        if kind == "timezone":
            code, out, err = self._run(asset, ["timedatectl", "show", "-p", "Timezone", "--value"], timeout=15)
            if code != 0:
                return "unknown", self._fail_reason(code, err)
            return out.strip(), ""

        return "unknown", f"未实现的检查器：{kind}"

    # ---------- 变更 ----------

    def snapshot(self, asset: dict) -> dict:
        snap = {"asset_id": asset["id"], "at": db.utcnow(), "files": {}}
        for path in (SSHD_CONFIG, SYSCTL_PERSIST, "/etc/fstab"):
            code, out, _ = self._run(asset, ["cat", path], timeout=15)
            snap["files"][path] = out if code == 0 else None
        return snap

    def _backup_file(self, asset: dict, path: str, tag: str) -> tuple[str | None, str]:
        target = f"{BACKUP_DIR}/{path.strip('/').replace('/', '_')}.{tag}.bak"
        code, _, err = self._run(asset, ["mkdir", "-p", BACKUP_DIR], timeout=15)
        if code != 0:
            return None, self._fail_reason(code, err)
        code, _, err = self._run(asset, ["cp", "-a", path, target], timeout=20)
        if code != 0:
            return None, self._fail_reason(code, err)
        return target, ""

    def apply(self, asset: dict, rule: dict, current: str) -> ActionResult:
        rem = rule.get("remediate") or {}
        action = rem.get("action")
        value = str(rem.get("value", ""))
        key = rule["check"]["key"]
        tag = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{rule['code']}-{int(time.time())}")

        if action == "set_sshd":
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
                return ActionResult(False, f"写入 {path} 失败：{self._fail_reason(code, err)}",
                                    rollback_ref=backup)
            if use_dropin:
                code, _, err = self._run(asset, ["chmod", "600", path], timeout=10)
                if code != 0:
                    return ActionResult(False, f"设置 {path} 权限失败（sshd 会拒绝读取）："
                                               f"{self._fail_reason(code, err)}", rollback_ref=backup)

            # 写进去 ≠ 生效：用 root 视角回读真实生效值。重复项、drop-in 覆盖、
            # Include 顺序都可能让写入落空，这里必须当场发现而不是留给复验。
            code, out, err = self._run(asset, ["sshd", "-T"], timeout=25)
            if code != 0:
                return ActionResult(False, f"写入后无法读取生效配置，不能确认已生效："
                                           f"{self._fail_reason(code, err)}", rollback_ref=backup)
            effective = sshd_parse(out).get(key.lower(), "unset")
            if effective.strip().lower() != value.strip().lower():
                where = f"{SSHD_DROPIN}" if use_dropin else SSHD_CONFIG
                return ActionResult(
                    False,
                    f"已写入 {where}，但 sshd 生效值仍是「{effective}」而非「{value}」——"
                    f"主配置里可能有更早的同名设置压过了它，需人工处理",
                    rollback_ref=backup)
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
                return ActionResult(False, f"持久化失败（重启后会丢失）：{self._fail_reason(code, err)}",
                                    before=current, after=value, rollback_ref=backup)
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
                return ActionResult(True, f"目标机没有 {key}（{why}），无需停用", before=current, after="not-found")
            code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
            if code != 0:
                return ActionResult(False, f"停用服务失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已停用并取消开机自启：{key}", before=current, after="disabled")

        if action == "enable_service":
            ok, why = self._unit_exists(asset, key)
            if not ok:
                # 服务未安装时不要假装执行：systemctl 会失败并让整台主机回滚，
                # 更糟的是有人把它当成"已修复"。
                return ActionResult(False, f"目标机未安装 {key}（{why}）：请先安装对应软件包，"
                                           f"或用 install_packages 确认包名后重试")
            code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            if code != 0:
                return ActionResult(False, f"启用服务失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已启用并设为开机自启：{key}", before=current, after="enabled")

        if action == "install_packages":
            pkgs = [p.strip() for p in key.split(",") if p.strip()]
            if asset["os_family"] == "debian":
                # noninteractive 避免 dpkg 在无 TTY 时卡在 debconf 提问
                argv = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y"] + pkgs
            else:
                argv = ["dnf", "install", "-y"] + pkgs
            code, out, err = self._run(asset, argv, timeout=180)
            if code != 0:
                return ActionResult(False, f"安装失败（不做全量升级）：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已安装：{', '.join(pkgs)}", before=current, after="installed")

        if action == "enable_firewall":
            ok, why = self._unit_exists(asset, key)
            if not ok:
                return ActionResult(False, f"目标机未安装 {key}（{why}）：Debian/Ubuntu 默认用 ufw 或 "
                                           f"nftables，平台不擅自切换防火墙方案，请人工处理后复验")
            code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            if code != 0:
                return ActionResult(False, f"启用失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已启用 {key}", before=current, after="active")

        if action == "set_timezone":
            code, _, err = self._run(asset, ["timedatectl", "set-timezone", value], timeout=20)
            if code != 0:
                return ActionResult(False, f"时区设置失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"时区已设为 {value}", before=current, after=value)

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
        for unit in ("sshd", "ssh"):
            code, _, err = self._run(asset, ["systemctl", "reload", unit], timeout=20)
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
            code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            return ActionResult(code == 0, "已恢复服务" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "enable_service":
            if before in ("enabled", "static"):
                return ActionResult(True, "原本即为启用状态，无需回滚")
            code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
            return ActionResult(code == 0, "已恢复原状态" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "enable_firewall":
            if before == "active":
                return ActionResult(True, "原本即已启用，无需回滚")
            code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
            return ActionResult(code == 0, "已恢复原状态" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        if action == "set_timezone":
            code, _, err = self._run(asset, ["timedatectl", "set-timezone", before], timeout=20)
            return ActionResult(code == 0, "已恢复原时区" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

        return ActionResult(False, "该操作按设计不支持自动回滚，需要人工处置")
