"""纯函数单元测试：不启动服务，直接导入后端模块。

运行：python tests/test_units.py
"""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app import version  # noqa: E402
from app.core import auth  # noqa: E402
from app.core.errors import ApiError  # noqa: E402
from app.executors import ssh  # noqa: E402
from app.rules import engine  # noqa: E402
from app.services import planner, policy  # noqa: E402

PASS = 0
FAIL = 0


def check(name: str, cond: bool, extra: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}" + (f" :: {extra}" if extra else ""))


def rule(code="T-001", kind="sshd_config", expect="no", mode="auto"):
    return {
        "code": code, "name": "测试规则", "category": "ssh", "category_label": "SSH",
        "severity": "high", "applies_to": ["debian", "rhel"],
        "check": {"kind": kind, "key": "PermitRootLogin", "expect": expect,
                  "display": "PermitRootLogin = {value}", "target_display": "PermitRootLogin = {expect}"},
        "remediate": {"mode": mode, "requires_restart": False, "rollback": "auto"},
    }


print("== rules.engine.compare ==")
check("sshd_config 相等", engine.compare("sshd_config", "no", "NO") is True)
check("sshd_config 不等", engine.compare("sshd_config", "yes", "no") is False)
check("mount_option 子集", engine.compare("mount_option", "rw,noexec,nosuid", "noexec,nosuid") is True)
check("mount_option 缺项", engine.compare("mount_option", "rw,nosuid", "noexec,nosuid") is False)
check("file_permission 数值比较", engine.compare("file_permission", "0600", "600") is True)
check("service_state not-found 视为停用", engine.compare("service_state", "not-found", "disabled") is True)
check("service_state masked 视为停用", engine.compare("service_state", "masked", "disabled") is True)
check("service_state running 不算停用", engine.compare("service_state", "running", "disabled") is False)
check("package_state installed", engine.compare("package_state", "installed", "installed") is True)

print("== rules.engine.evaluate ==")
r = rule()
got = engine.evaluate(r, "yes")
check("不合规判定", got["status"] == "noncompliant", str(got["status"]))
check("合规判定", engine.evaluate(r, "no")["status"] == "compliant")
check("空值判未知", engine.evaluate(r, "")["status"] == "unknown")
check("unknown 字面量判未知", engine.evaluate(r, "unknown")["status"] == "unknown")
adv = rule(kind="advisory", expect="no")
check("advisory 永远未知", engine.evaluate(adv, "yes")["status"] == "unknown")
check("state_key 稳定", engine.state_key(r) == engine.state_key(r))

print("== sshd 解析与改写 ==")
parsed = ssh.sshd_parse("# c\nMaxAuthTries 3\nMaxAuthTries 7\nPermitRootLogin\n")
check("首值生效", parsed.get("maxauthtries") == "3", str(parsed))
check("无参数项视为 yes", parsed.get("permitrootlogin") == "yes", str(parsed))
out = ssh.sshd_set("MaxAuthTries 3\nMaxAuthTries 7\n", "MaxAuthTries", "4")
lines = [l for l in out.splitlines() if l.strip()]
check("第一条被替换", lines[0] == "MaxAuthTries 4", str(lines))
check("重复行被注释", lines[1].startswith("#") and "chsm" in lines[1], str(lines))
appended = ssh.sshd_set("PermitRootLogin yes\n", "PasswordAuthentication", "no")
check("不存在时追加", "PasswordAuthentication no" in appended)
check("Include drop-in 识别",
      ssh.sshd_includes_dropin("Include /etc/ssh/sshd_config.d/*.conf\n") is True)
check("无 Include 返回 False", ssh.sshd_includes_dropin("Port 22\n") is False)

print("== 提权与解析工具 ==")
check("sudo 提权前缀", ssh.wrap_privilege("sudo", ["cat", "/etc/x"]) == ["sudo", "-n", "--", "cat", "/etc/x"])
check("不提权原样", ssh.wrap_privilege("none", ["cat", "/etc/x"]) == ["cat", "/etc/x"])
check("dpkg 精确匹配防子串", ssh.parse_dpkg_listing("libcurl4\t8.0\n", ["curl"]).startswith("missing"))
check("dpkg 命中", ssh.parse_dpkg_listing("curl\t8.0\n", ["curl"]) == "installed")
check("dpkg 去架构后缀", ssh.parse_dpkg_listing("curl:amd64\t8.0\n", ["curl"]) == "installed")
sc = ssh.sysctl_set_line("net.ipv4.ip_forward = 1\nnet/ipv4/ip_forward=1\nnet.ipv4.tcp_syncookies=1\n",
                         "net.ipv4.ip_forward", "0")
check("sysctl 按归一化键去重", sc.count("ip_forward") == 1 and "ip_forward=0" in sc, sc)
check("uid0 解析", ssh.parse_uid0("root\n") == "root")
check("空口令用户解析", ssh.parse_empty_password("") == "none")

print("== 口令与策略 ==")
h = auth.hash_password("Abcd1234!")
check("口令校验通过", auth.verify_password("Abcd1234!", h) is True)
check("错误口令拒绝", auth.verify_password("wrong-pass", h) is False)
try:
    auth.hash_password("short")
    check("短口令被拒", False)
except ApiError:
    check("短口令被拒", True)
check("生产环境并发=1", policy.policy_for("production")["max_concurrency"] == 1)
check("未知环境按生产处理", policy.policy_for("whatever")["max_concurrency"] == 1)
check("版本可读", bool(version.describe().get("version")))

print("== 计划指纹 ==")
plan = {
    "plan_id": "PL-1", "blueprint_id": "bp", "blueprint_version": "1", "rules_pack_version": "rp",
    "hosts": [{"asset_id": "A1", "status": "change",
               "items": [{"code": "T-001", "expect": "no", "action": "auto", "skipped": False}]}],
}
d1 = planner.plan_digest(plan)
check("指纹稳定", d1 == planner.plan_digest(plan))
plan["hosts"][0]["items"][0]["skipped"] = True
check("改动后指纹变化", d1 != planner.plan_digest(plan))

print("== 规则按系统族过滤 ==")
mixed = [
    {"code": "FW-001", "applies_to": ["rhel", "openeuler", "kylin"]},
    {"code": "FW-002", "applies_to": ["debian"]},
    {"code": "SSH-001", "applies_to": ["rhel", "debian"]},
]
codes_ubuntu = sorted(r["code"] for r in planner.rules_for_asset(mixed, "debian"))
check("Ubuntu 不包含 firewalld 规则", codes_ubuntu == ["FW-002", "SSH-001"], str(codes_ubuntu))
codes_rhel = sorted(r["code"] for r in planner.rules_for_asset(mixed, "rhel"))
check("RHEL 不包含 ufw 规则", codes_rhel == ["FW-001", "SSH-001"], str(codes_rhel))


print("== sysctl 回滚必须还原持久化文件 ==")


class FakeSSH(ssh.SSHExecutor):
    """用内存字典模拟远端：只实现 set_sysctl 用到的 cat/tee/cp/rm/mkdir/sysctl。"""

    def __init__(self, files=None, runtime=None):
        self.files = dict(files or {})
        self.runtime = dict(runtime or {})

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        if argv[:2] == ["mkdir", "-p"]:
            return 0, "", ""
        if argv[0] == "cat":
            if argv[1] in self.files:
                return 0, self.files[argv[1]], ""
            return 1, "", "No such file or directory"
        if argv[0] == "tee" and stdin_text is not None:
            self.files[argv[1]] = stdin_text
            return 0, stdin_text, ""
        if argv[:2] == ["cp", "-a"]:
            src, dst = argv[2], argv[3]
            if src not in self.files:
                return 1, "", "No such file"
            self.files[dst] = self.files[src]
            return 0, "", ""
        if argv[:2] == ["rm", "-f"]:
            self.files.pop(argv[2], None)
            return 0, "", ""
        if argv[:2] == ["sysctl", "-w"]:
            k, _, v = argv[2].partition("=")
            self.runtime[k] = v
            return 0, f"{k} = {v}", ""
        return 127, "", "unsupported in fake"


sysctl_rule = {
    "code": "SYSCTL-001", "name": "IP 转发", "check": {"kind": "sysctl", "key": "net.ipv4.ip_forward", "expect": "0"},
    "remediate": {"action": "set_sysctl", "value": "0", "mode": "auto", "rollback": "auto"},
}
asset = {"id": "AST-1", "privilege": "none"}
# 场景 1：持久化文件原先不存在 → 回滚应删除它，不能留下新值等重启后生效
ex = FakeSSH(files={}, runtime={"net.ipv4.ip_forward": "1"})
res = ex.apply(asset, sysctl_rule, "1")
check("apply 写入运行时与持久化文件", res.ok and ex.files.get(ssh.SYSCTL_PERSIST, "").count("ip_forward=0") == 1, str(ex.files))
check("新建文件时 rollback_ref 为空", res.rollback_ref is None, str(res.rollback_ref))
rb = ex.rollback(asset, sysctl_rule, res.before, res.rollback_ref)
check("回滚恢复运行时值", ex.runtime["net.ipv4.ip_forward"] == "1", str(ex.runtime))
check("回滚删除新建的持久化文件", ssh.SYSCTL_PERSIST not in ex.files and rb.ok, str(ex.files))
# 场景 2：持久化文件原先存在 → 回滚应恢复原内容
ex2 = FakeSSH(files={ssh.SYSCTL_PERSIST: "net.ipv4.tcp_syncookies=1\n"}, runtime={"net.ipv4.ip_forward": "1"})
res2 = ex2.apply(asset, sysctl_rule, "1")
check("apply 保留其它 sysctl 项", "tcp_syncookies=1" in ex2.files[ssh.SYSCTL_PERSIST] and "ip_forward=0" in ex2.files[ssh.SYSCTL_PERSIST])
rb2 = ex2.rollback(asset, sysctl_rule, res2.before, res2.rollback_ref)
check("回滚还原持久化文件原内容", ex2.files[ssh.SYSCTL_PERSIST] == "net.ipv4.tcp_syncookies=1\n" and rb2.ok, str(ex2.files))
check("回滚后运行时值恢复", ex2.runtime["net.ipv4.ip_forward"] == "1")


print(f"\n单测结果：{PASS} 通过，{FAIL} 失败")
sys.exit(1 if FAIL else 0)
