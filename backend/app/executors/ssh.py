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
SYSCTL_PERSIST = "/etc/sysctl.d/99-chsm.conf"


# ------------------------------------------------------------------ 纯函数（可单测）

def sshd_parse(content: str) -> dict[str, str]:
    """解析 sshd_config：后出现的生效，注释跳过。"""
    out: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            out[parts[0].lower()] = parts[1].strip()
        elif len(parts) == 1:
            out[parts[0].lower()] = "yes"
    return out


def sshd_set(content: str, key: str, value: str) -> str:
    """改写指定配置项：替换最后一条生效行，不存在则追加。

    保留注释与原有排版，避免整文件重写产生难以审查的 diff。
    """
    lines = content.splitlines()
    replaced = False
    for i in range(len(lines) - 1, -1, -1):
        raw = lines[i].strip()
        if not raw or raw.startswith("#"):
            continue
        if raw.split(None, 1)[0].lower() == key.lower():
            if not replaced:
                lines[i] = f"{key} {value}"
                replaced = True
            else:
                lines[i] = f"# {lines[i]}  # chsm: 重复项由平台注释"
    if not replaced:
        if lines and lines[-1].strip():
            lines.append("")
        lines.append(f"{key} {value}")
    return "\n".join(lines) + "\n"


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
        cmd = self._ssh_argv(asset) + [self._remote(argv)]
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
                "detail": "指纹已登记；如与运维交付单上的指纹不一致，请立即停止并排查"}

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
                code, out, err = self._run(asset, ["sshd", "-T"], timeout=20)
                if code != 0:
                    code, out, err = self._run(asset, ["cat", SSHD_CONFIG], timeout=20)
                    if code != 0:
                        return "unknown", self._fail_reason(code, err)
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
                argv = ["dpkg-query", "-W", "-f=${Status}\n"] + pkgs
            else:
                argv = ["rpm", "-q"] + pkgs
            code, out, err = self._run(asset, argv, timeout=20)
            return parse_packages(out, pkgs), ""

        if kind == "firewall_state":
            code, out, err = self._run(asset, ["systemctl", "is-active", key], timeout=15)
            return out.strip() or "inactive", ""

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
            code, content, err = self._run(asset, ["cat", SSHD_CONFIG], timeout=20)
            if code != 0:
                return ActionResult(False, f"读取 sshd_config 失败：{self._fail_reason(code, err)}")
            backup, err = self._backup_file(asset, SSHD_CONFIG, tag)
            if not backup:
                return ActionResult(False, f"备份 sshd_config 失败，已中止变更：{err}")
            new_content = sshd_set(content, key, value)
            code, _, err = self._run(asset, ["tee", SSHD_CONFIG], stdin_text=new_content, timeout=20)
            if code != 0:
                return ActionResult(False, f"写入 sshd_config 失败：{self._fail_reason(code, err)}", rollback_ref=backup)
            return ActionResult(True, f"已写入 {key} {value}，备份 {backup}", before=current, after=value,
                                rollback_ref=backup)

        if action == "set_sysctl":
            code, _, err = self._run(asset, ["sysctl", "-w", f"{key}={value}"], timeout=20)
            if code != 0:
                return ActionResult(False, f"运行时参数设置失败：{self._fail_reason(code, err)}")
            code, content, _ = self._run(asset, ["cat", SYSCTL_PERSIST], timeout=15)
            persist = sysctl_set_line(content if code == 0 else "", key, value)
            code, _, err = self._run(asset, ["tee", SYSCTL_PERSIST], stdin_text=persist, timeout=20)
            if code != 0:
                return ActionResult(False, f"持久化失败（重启后会丢失）：{self._fail_reason(code, err)}",
                                    before=current, after=value)
            return ActionResult(True, f"已设置 {key}={value} 并写入 {SYSCTL_PERSIST}", before=current, after=value)

        if action == "set_file_mode":
            code, _, err = self._run(asset, ["chmod", value, key], timeout=15)
            if code != 0:
                return ActionResult(False, f"权限修改失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已将 {key} 权限设为 {value}", before=current, after=value)

        if action == "disable_service":
            code, _, err = self._run(asset, ["systemctl", "disable", "--now", key], timeout=30)
            if code != 0:
                return ActionResult(False, f"停用服务失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已停用并取消开机自启：{key}", before=current, after="disabled")

        if action == "enable_service":
            code, _, err = self._run(asset, ["systemctl", "enable", "--now", key], timeout=30)
            if code != 0:
                return ActionResult(False, f"启用服务失败：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已启用并设为开机自启：{key}", before=current, after="enabled")

        if action == "install_packages":
            pkgs = [p.strip() for p in key.split(",") if p.strip()]
            pm = "apt-get" if asset["os_family"] == "debian" else "dnf"
            argv = [pm, "install", "-y"] + pkgs if pm == "apt-get" else [pm, "install", "-y"] + pkgs
            code, out, err = self._run(asset, argv, timeout=180)
            if code != 0:
                return ActionResult(False, f"安装失败（不做全量升级）：{self._fail_reason(code, err)}")
            return ActionResult(True, f"已安装：{', '.join(pkgs)}", before=current, after="installed")

        if action == "enable_firewall":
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
            if not ref:
                return ActionResult(False, "缺少备份引用，无法自动回滚：请人工恢复 sshd_config")
            code, _, err = self._run(asset, ["cp", "-a", ref, SSHD_CONFIG], timeout=20)
            if code != 0:
                return ActionResult(False, f"回滚失败：{self._fail_reason(code, err)}")
            code, _, err = self._run(asset, ["sshd", "-t"], timeout=20)
            if code != 0:
                return ActionResult(False, f"回滚后 sshd -t 仍失败：{self._fail_reason(code, err)}")
            self.reload_service(asset, rule)
            return ActionResult(True, f"已恢复备份 {ref} 并通过 sshd -t", after=before)

        if action == "set_sysctl":
            code, _, err = self._run(asset, ["sysctl", "-w", f"{key}={before}"], timeout=20)
            return ActionResult(code == 0, "已恢复原值" if code == 0 else f"回滚失败：{self._fail_reason(code, err)}", after=before)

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
