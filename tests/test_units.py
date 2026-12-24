"""纯函数单元测试：不启动服务，直接导入后端模块。

运行：python tests/test_units.py
"""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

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
_na_split = getattr(planner, "split_rules_for_asset", None)
_p15_app, _p15_na = [], []
if _na_split:
    _p15_app, _p15_na = _na_split(mixed, "debian")
check("不适用的规则向 precheck/报告显式输出（条数与编号）",
      _na_split is not None
      and sorted(r["code"] for r in _p15_app) == ["FW-002", "SSH-001"]
      and [r["code"] for r in _p15_na] == ["FW-001"] and len(_p15_na) == 1,
      f"split={_na_split is not None} na={[r['code'] for r in _p15_na]}")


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
        if argv[0] == "cp" and len(argv) >= 4:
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


print("== 比较运算 op ==")
check("le 数值比较通过", engine.compare("config_value", "90", "90", "le") is True)
check("le 数值比较失败", engine.compare("config_value", "180", "90", "le") is False)
check("ge 非数字判不合规", engine.compare("config_value", "missing", "8", "ge") is False)
check("in 取值集合命中", engine.compare("account_check", "sha512", "sha512,yescrypt", "in") is True)
check("in 取值集合未命中", engine.compare("account_check", "md5", "sha512,yescrypt", "in") is False)
check("ne 不等", engine.compare("sysctl", "0", "1", "ne") is True)
check("file_permission no_more 允许更严格", engine.compare("file_permission", "600", "640", "no_more") is True)
check("file_permission no_more 拒绝更宽松", engine.compare("file_permission", "644", "640", "no_more") is False)
check("kernel_module absent=none 合规", engine.compare("kernel_module", "none", "absent") is True)
check("kernel_module 已加载不合规", engine.compare("kernel_module", "loaded:udf", "absent") is False)
r_le = rule(kind="config_value", expect="90")
r_le["check"].update({"param": "PASS_MAX_DAYS", "op": "le", "key": "/etc/login.defs"})
check("evaluate 按 op 判定", engine.evaluate(r_le, "180")["status"] == "noncompliant"
      and engine.evaluate(r_le, "60")["status"] == "compliant")
check("config_value 状态键区分参数",
      engine.state_key(r_le) != engine.state_key({**r_le, "check": {**r_le["check"], "param": "PASS_MIN_DAYS"}}))

print("== 配置文件改写与解析 ==")
conf = "# c\nPASS_MAX_DAYS 99999\nPASS_MAX_DAYS 30\n"
out_conf = ssh.conf_set(conf, "PASS_MAX_DAYS", "90")
lines = [l for l in out_conf.splitlines() if l.strip()]
check("conf_set 保留注释并替换首行", lines[1] == "PASS_MAX_DAYS 90" and lines[2].startswith("#"), str(lines))
check("conf_set 去重后首值生效", ssh.conf_get(out_conf, "PASS_MAX_DAYS") == "90")
eq = ssh.conf_set("max_log_file = 5\n", "max_log_file", "8", "equals")
check("conf_set 保留原行 Tab 分隔符", ssh.conf_set("PASS_MAX_DAYS\t99999\n", "PASS_MAX_DAYS", "90").splitlines()[0] == "PASS_MAX_DAYS\t90",
      repr(ssh.conf_set("PASS_MAX_DAYS\t99999\n", "PASS_MAX_DAYS", "90").splitlines()[0]))
check("conf_set 等号风格", eq.strip() == "max_log_file = 8", eq)
check("conf_set 新建等号行", ssh.conf_set("", "minlen", "8", "equals").strip() == "minlen = 8")
check("conf_get 缺失返回 unset", ssh.conf_get("", "minlen") == "unset")

# PAM 模块策略行与必配行检查
pam_in = "auth required pam_unix.so\npassword requisite pam_pwquality.so try_first_pass local_users_only\n"
pwq_line = "password requisite pam_pwquality.so retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root"
pam_out = ssh.pam_set_line(pam_in, "pam_pwquality.so", pwq_line)
check("pam_set_line 保留前缀并替换参数",
      ssh.parse_pam_options(pam_out, "pam_pwquality.so") == "retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root"
      and "password requisite pam_pwquality.so" in pam_out, pam_out)
check("pam_policy 按参数集合判定（顺序无关）",
      engine.compare("pam_policy", "minlen=8 retry=3 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root",
                     "retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root")
      and not engine.compare("pam_policy", "retry=3 minlen=6", "retry=3 minlen=8"))
pam_out2 = ssh.pam_set_line(pam_in, "pam_tally2.so", "auth required pam_tally2.so onerr=fail audit silent deny=5 unlock_time=180")
check("pam_set_line 未命中则在 auth 段首插入 pam_tally2 行",
      ssh.parse_pam_options(pam_out2, "pam_tally2.so") == "onerr=fail audit silent deny=5 unlock_time=180"
      and pam_out2.splitlines()[0] == "auth required pam_tally2.so onerr=fail audit silent deny=5 unlock_time=180", pam_out2)
pam_dup = ssh.pam_set_line(pam_in + pwq_line + "\n", "pam_pwquality.so", pwq_line)
check("pam_set_line 重复模块行被注释停用",
      sum(1 for l in pam_dup.splitlines() if l.startswith("password") and "pam_pwquality.so" in l) == 1
      and "# chsm" in pam_dup, pam_dup)
_pam_rule = {"code": "ACCT-014", "name": "PAM 口令策略", "category": "account", "category_label": "账户",
             "severity": "medium",
             "check": {"kind": "pam_policy", "key": "/etc/pam.d/system-auth", "param": "password:pam_pwquality.so",
                       "expect": "retry=3 minlen=8", "display": "PAM 参数：{value}", "target_display": "retry=3 minlen=8"},
             "remediate": {"action": "set_pam_policy", "value": pwq_line, "mode": "confirm", "rollback": "auto"}}
check("pam_policy 读到 unset 判不合规（不是未知）",
      engine.evaluate(_pam_rule, "unset")["status"] == "noncompliant")
check("file_lines 空白归一化后判断缺失",
      ssh.missing_lines("root\tsoft   nofile 65535\n# HISTSIZE=1000\n",
                        ["root soft nofile 65535", "HISTTIMEFORMAT=1"]) == ["HISTTIMEFORMAT=1"])
check("rpm 精确匹配防子串", ssh.parse_rpm_listing("bash-completion;", ["bash"]).startswith("missing"))
check("rpm 精确命中", ssh.parse_rpm_listing("curl;vim;chrony;", ["curl", "vim"]) == "installed")
check("哈希算法 sha512", ssh.parse_hash_algo("$6$") == "sha512")
check("哈希算法 yescrypt", ssh.parse_hash_algo("$y$") == "yescrypt")
check("哈希算法 md5", ssh.parse_hash_algo("$1$") == "md5")
check("哈希算法 已锁定", ssh.parse_hash_algo("!") == "locked")
check("lsmod 解析", ssh.parse_loaded_modules("Module Size Used\nudf 1 0\ncramfs 2 0\n") == {"udf", "cramfs"})

print("== 新规则包与标准映射（自研 CHSM-HSB + 行业标准） ==")
raw_packs = {p["pack_version"]: p for p in engine.load_pack_files()}
new_pack = raw_packs.get("rp-2026.12.4")
check("新规则包 rp-2026.12.4 存在", new_pack is not None)
if new_pack:
    errs = engine.validate_pack(json.loads(json.dumps(new_pack)))
    check("新规则包通过校验", not errs, "; ".join(errs[:3]))
    catalog_ids = {s["id"] for s in new_pack["standards"]}
    check("标准目录为 CHSM-HSB + 等保三级 + CIS + ISO 27001",
          catalog_ids == {"chsm-hsb", "djbh-2-l3", "cis-linux", "iso27001-2022"}, sorted(catalog_ids))
    check("标准目录不含任何厂商基线", not (catalog_ids & {"aliyun-ecs", "huawei-hss", "ctyun-host", "tencent-cvm"}))
    rules_new = new_pack["rules"]
    check("每条规则都带标准映射", all(r.get("standards") for r in rules_new))
    check("每条规则首项挂 CHSM-HSB 等级", all(r["standards"][0].startswith("chsm-hsb#L") for r in rules_new))
    l1_codes = {r["code"] for r in rules_new if "chsm-hsb#L1" in r["standards"]}
    check("L1 基础合规 32 条且同时属于 L2",
          len(l1_codes) == 32 and all("chsm-hsb#L2" in r["standards"]
                                      for r in rules_new if r["code"] in l1_codes), len(l1_codes))
    check("所有规则均属于 L2，非 L1 规则只挂 L2",
          all("chsm-hsb#L2" in r["standards"] for r in rules_new)
          and all("chsm-hsb#L1" not in r["standards"] for r in rules_new if r["code"] not in l1_codes))
    check("每条规则至少对齐两项行业标准（等保/CIS/ISO）",
          all(sum(1 for x in r["standards"] if x.split("#")[0] in ("djbh-2-l3", "cis-linux", "iso27001-2022")) >= 1
              for r in rules_new)
          and all(len({x.split("#")[0] for x in r["standards"]} - {"chsm-hsb"}) >= 2 for r in rules_new))
    check("ISO 27001 参考映射为控制项级",
          all(any(x.startswith("iso27001-2022#A.") for x in r["standards"]) for r in rules_new))
    check("规则数量覆盖完整基线 70 条（含 2 条云侧只读检查；FW-003/LOG-004 已移出基线）", len(rules_new) == 70, len(rules_new))
    check("新检查器 config_value/kernel_module 已出现",
          any(r["check"]["kind"] == "config_value" for r in rules_new)
          and any(r["check"]["kind"] == "kernel_module" for r in rules_new))
    new_codes = {r["code"] for r in rules_new}
    check("按用户要求移除 FW-003（SELinux）与 LOG-004（journald 持久化）检查项",
          {"FW-003", "LOG-004"}.isdisjoint(new_codes)
          and not any(r["name"] in ("SELinux 强制模式", "journald 日志持久化") for r in rules_new),
          sorted({"FW-003", "LOG-004"} & new_codes))
    check("操作系统安全配置规范新增规则已入包",
          {"ACCT-014", "ACCT-015", "ACCT-016", "ACCT-017", "SSH-012",
           "SYSCTL-015", "SYSCTL-016", "SYSCTL-017", "SYSCTL-018"} <= new_codes,
          sorted(new_codes - {"ACCT-014", "ACCT-015", "ACCT-016", "ACCT-017", "SSH-012",
                              "SYSCTL-015", "SYSCTL-016", "SYSCTL-017", "SYSCTL-018"}))
    check("不处理也不检测 /etc/fstab（规则包无挂载类规则）",
          not any(r["code"].startswith("MNT-") for r in rules_new)
          and not any(r["check"]["kind"] == "mount_option" for r in rules_new)
          and not any("fstab" in json.dumps(r, ensure_ascii=False).lower() for r in rules_new))
    _ssh12 = next(r for r in rules_new if r["code"] == "SSH-012")
    check("SSH 端口规范项不自动改端口（人工）",
          _ssh12["check"]["key"] == "Port" and _ssh12["check"]["expect"] == "51958"
          and _ssh12["remediate"]["mode"] == "manual" and _ssh12["remediate"].get("action") is None)
    _ports = {r["code"]: r for r in rules_new if r["code"].startswith("PORT-")}
    check("初始化基线包含高危端口暴露检查（PORT-001~003，L1）",
          set(_ports) == {"PORT-001", "PORT-002", "PORT-003"}
          and all(r["check"]["kind"] == "listening_port" and "chsm-hsb#L1" in r["standards"]
                  and (r.get("remediate") or {}).get("mode") == "manual" for r in _ports.values())
          and "445" in _ports["PORT-001"]["check"]["key"] and "23" in _ports["PORT-002"]["check"]["key"]
          and _ports["PORT-003"]["check"].get("scope") == "external",
          {k: (v["check"].get("key"), v["check"].get("scope")) for k, v in _ports.items()})
    check("LOG-002 接受 journald 持久化作为等效日志方案",
          next(r for r in rules_new if r["code"] == "LOG-002")["check"]["kind"] == "log_service")

print("== PAM 策略行读取与修复（麒麟 V10 规范） ==")


class FakePamSSH(ssh.SSHExecutor):
    def __init__(self, path, content, module_present=True):
        self.path = path
        self.content = content
        self.module_present = module_present

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        if argv[0] == "cat" and argv[1] == self.path:
            return (0, self.content, "") if self.content is not None else (1, "", "cat: No such file or directory")
        if argv[0] == "test" and argv[1] == "-f":
            return (0, "", "") if self.module_present else (1, "", "")
        if argv[0] == "mkdir":
            return 0, "", ""
        if argv[0] == "cp" and len(argv) >= 3:
            return 0, "", ""
        if argv[0] == "tee" and argv[1] == self.path:
            self.content = stdin_text
            return 0, "", ""
        return 127, "", "unsupported"


pam_rule = {"code": "ACCT-014", "name": "PAM 口令复杂度策略", "category": "account", "category_label": "账户与口令",
            "severity": "medium",
            "check": {"kind": "pam_policy", "key": "/etc/pam.d/system-auth", "param": "password:pam_pwquality.so",
                      "expect": "retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root",
                      "display": "PAM 口令策略参数：{value}", "target_display": "pam_pwquality.so 规范参数"},
            "remediate": {"action": "set_pam_policy",
                          "value": "password requisite pam_pwquality.so retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root",
                          "mode": "confirm", "rollback": "auto"}}
pam_bad = "auth required pam_unix.so\npassword requisite pam_pwquality.so try_first_pass local_users_only\n"
fx = FakePamSSH("/etc/pam.d/system-auth", pam_bad, True)
_asset_f = {"id": "AST-F", "privilege": "none"}
_v, _e = fx._read_one(_asset_f, pam_rule, {})
check("PAM 读取旧参数并判不合规", _e == "" and "local_users_only" in _v
      and engine.evaluate(pam_rule, _v)["status"] == "noncompliant", _v)
_res = fx.apply(_asset_f, pam_rule, _v)
check("PAM 修复替换参数并保留原 type/control",
      _res.ok and "password requisite pam_pwquality.so retry=3 minlen=8" in fx.content
      and engine.evaluate(pam_rule, ssh.parse_pam_options(fx.content, "pam_pwquality.so"))["status"] == "compliant",
      fx.content)
fx2 = FakePamSSH("/etc/pam.d/system-auth", pam_bad, False)
_res2 = fx2.apply(_asset_f, pam_rule, _v)
check("PAM 模块未安装时拒绝写入且文件不变",
      (not _res2.ok) and fx2.content == pam_bad and "未安装" in _res2.detail, _res2.detail)

print("== PAM 登录失败锁定：pam_faillock / pam_tally2 自适应 ==")
_sysauth_fx = """#%PAM-1.0
auth        required      pam_env.so
auth        required      pam_faillock.so preauth audit deny=3 even_deny_root unlock_time=60
-auth        sufficient    pam_fprintd.so
auth        sufficient    pam_unix.so nullok try_first_pass
auth        [default=die] pam_faillock.so authfail audit deny=3 even_deny_root unlock_time=60
auth        sufficient    pam_faillock.so authsucc audit deny=3 even_deny_root unlock_time=60
auth        required      pam_deny.so
account     required      pam_unix.so
account     required      pam_faillock.so
"""
_pwauth_fx = """#%PAM-1.0
auth        required      pam_faillock.so preauth audit deny=3 even_deny_root unlock_time=60
auth        sufficient    pam_unix.so nullok try_first_pass
auth        [default=die] pam_faillock.so authfail audit deny=3 even_deny_root unlock_time=60
auth        sufficient    pam_faillock.so authsucc audit deny=3 even_deny_root unlock_time=60
auth        required      pam_deny.so
account     required      pam_unix.so
account     required      pam_permit.so
"""
_tally_content = "auth required pam_unix.so\naccount required pam_unix.so\nauth required pam_tally2.so onerr=fail audit silent deny=3 unlock_time=60\n"
_lock_rule = next(x for x in new_pack["rules"] if x["code"] == "ACCT-015") if new_pack else {}
_mod_f, _val_f = ssh.pam_lockout_value(_sysauth_fx, True, False)
check("ACCT-015 为 pam_lockout 且优先使用目标机已安装的 pam_faillock",
      _mod_f == "pam_faillock.so" and "preauth" in _val_f and "deny=3" in _val_f
      and ssh.choose_pam_lockout_module(_tally_content, True, True) == "pam_tally2.so"
      and ssh.choose_pam_lockout_module(_sysauth_fx, True, True) == "pam_faillock.so"
      and ssh.choose_pam_lockout_module(_sysauth_fx, False, True) == "pam_tally2.so")
check("ACCT-015 规则判定：faillock deny=3 不合规、deny=5/unlock_time=180 合规、unset 不合规",
      _lock_rule.get("check", {}).get("kind") == "pam_lockout"
      and engine.evaluate(_lock_rule, _val_f)["status"] == "noncompliant"
      and engine.evaluate(_lock_rule, "preauth audit deny=5 unlock_time=180 authfail authsucc")["status"] == "compliant"
      and engine.evaluate(_lock_rule, "unset")["status"] == "noncompliant")
_mod_t, _val_t = ssh.pam_lockout_value(_tally_content, False, True)
check("旧版 pam_tally2 读取与判定",
      _mod_t == "pam_tally2.so" and "deny=3" in _val_t
      and engine.evaluate(_lock_rule, _val_t)["status"] == "noncompliant")
_noauth_fx = "auth required pam_faillock.so preauth deny=5 unlock_time=180\naccount required pam_unix.so\n"
check("pam_faillock 缺少 authfail/authsucc/account 判不完整（不合规）",
      "incomplete" in ssh.pam_lockout_value(_noauth_fx, True, False)[1]
      and engine.evaluate(_lock_rule, ssh.pam_lockout_value(_noauth_fx, True, False)[1])["status"] == "noncompliant")


class FakeLockoutSSH(ssh.SSHExecutor):
    def __init__(self, files, modules):
        self.files = dict(files)
        self.modules = set(modules)
        self.cmds = []

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        self.cmds.append(list(argv))
        if argv[0] == "cat":
            p = argv[1]
            if p in self.files:
                return 0, self.files[p], ""
            return 1, "", f"cat: {p}: No such file or directory"
        if argv[0] == "test" and len(argv) >= 3 and argv[1] == "-f":
            name = argv[2].rsplit("/", 1)[-1]
            return (0, "", "") if name in self.modules else (1, "", "")
        if argv[0] == "test" and len(argv) >= 3 and argv[1] == "-e":
            return (0, "", "") if argv[2] in self.files else (1, "", "")
        if argv[0] == "mkdir":
            return 0, "", ""
        if argv[0] == "cp" and len(argv) >= 4:
            src, dst = argv[-2], argv[-1]
            self.files[dst] = self.files.get(src, "")
            return 0, "", ""
        if argv[0] == "tee" and len(argv) >= 2:
            self.files[argv[1]] = stdin_text
            return 0, "", ""
        return 127, "", "unsupported"


_fx_lk = FakeLockoutSSH({"/etc/pam.d/system-auth": _sysauth_fx, "/etc/pam.d/password-auth": _pwauth_fx}, {"pam_faillock.so"})
_asset_lk = {"id": "AST-LK"}
_v_lk, _e_lk = _fx_lk._read_one(_asset_lk, _lock_rule, {})
check("真机形态（CTyunOS）：读取 faillock 参数而非报未安装 pam_tally2",
      _e_lk == "" and "deny=3" in _v_lk and ssh.parse_pam_options(_sysauth_fx, "pam_faillock.so") != "unset", (_v_lk, _e_lk))
_res_lk = _fx_lk.apply(_asset_lk, _lock_rule, _v_lk)
_after_sys = _fx_lk.files["/etc/pam.d/system-auth"]
_after_pw = _fx_lk.files["/etc/pam.d/password-auth"]
check("faillock 修复：改写三行参数保留原有 even_deny_root，并同步 password-auth 与 account 行",
      _res_lk.ok and ssh.pam_lockout_ok(_after_sys, "pam_faillock.so", ["audit", "deny=5", "unlock_time=180"])
      and "authfail" in _after_sys and "authsucc" in _after_sys and "preauth" in _after_sys
      and "even_deny_root" in _after_sys and "pam_unix.so" in _after_sys
      and ssh.pam_lockout_ok(_after_pw, "pam_faillock.so", ["audit", "deny=5", "unlock_time=180"])
      and "account" in _after_pw and "pam_faillock.so" in _after_pw.split("account", 1)[1]
      and engine.evaluate(_lock_rule, ssh.pam_lockout_value(_after_sys, True, False)[1])["status"] == "compliant",
      (_res_lk.ok, _res_lk.detail, _after_sys[:200]))
_rb_lk = _fx_lk.rollback(_asset_lk, _lock_rule, _v_lk, _res_lk.rollback_ref)
check("faillock 修复支持多文件回滚（system-auth 与 password-auth 均还原）",
      _rb_lk.ok and _fx_lk.files["/etc/pam.d/system-auth"] == _sysauth_fx
      and _fx_lk.files["/etc/pam.d/password-auth"] == _pwauth_fx, _rb_lk.detail)
_fx_t = FakeLockoutSSH({"/etc/pam.d/system-auth": _tally_content}, {"pam_tally2.so"})
_v_t, _e_t = _fx_t._read_one(_asset_lk, _lock_rule, {})
_res_t = _fx_t.apply(_asset_lk, _lock_rule, _v_t)
check("旧版 pam_tally2 修复：替换为 deny=5 unlock_time=180 且保留 pam_tally2 行",
      _e_t == "" and _res_t.ok and "pam_tally2.so onerr=fail audit silent deny=5 unlock_time=180" in _fx_t.files["/etc/pam.d/system-auth"]
      and engine.evaluate(_lock_rule, ssh.pam_lockout_value(_fx_t.files["/etc/pam.d/system-auth"], False, True)[1])["status"] == "compliant",
      _res_t.detail)
_fx_none = FakeLockoutSSH({"/etc/pam.d/system-auth": _sysauth_fx}, set())
_v_n, _ = _fx_none._read_one(_asset_lk, _lock_rule, {})
_res_n = _fx_none.apply(_asset_lk, _lock_rule, _v_n)
check("目标机未安装 faillock/tally2 时明确拒绝写入并保持原文件",
      "未安装" in _v_n and engine.evaluate(_lock_rule, _v_n)["status"] == "noncompliant"
      and (not _res_n.ok) and "未安装" in _res_n.detail and _fx_none.files["/etc/pam.d/system-auth"] == _sysauth_fx,
      _res_n.detail)

print("== PAM 口令策略：system-auth 与 password-auth 双文件同步/回滚 ==")
_pwq_sys = "auth required pam_unix.so\npassword requisite pam_pwquality.so try_first_pass local_users_only\n"
_pwq_pw = "auth required pam_unix.so\npassword requisite pam_pwquality.so try_first_pass local_users_only\n"
_fx_pwq = FakeLockoutSSH({"/etc/pam.d/system-auth": _pwq_sys, "/etc/pam.d/password-auth": _pwq_pw},
                          {"pam_pwquality.so"})
_v_pwq, _e_pwq = _fx_pwq._read_one(_asset_lk, pam_rule, {})
_res_pwq = _fx_pwq.apply(_asset_lk, pam_rule, _v_pwq)
try:
    _ref_map = json.loads(_res_pwq.rollback_ref or "")
except Exception:
    _ref_map = None
check("set_pam_policy 同步 password-auth 且 rollback_ref 含 2 个路径",
      _e_pwq == "" and _res_pwq.ok and isinstance(_ref_map, dict)
      and set(_ref_map) == {"/etc/pam.d/system-auth", "/etc/pam.d/password-auth"}
      and engine.evaluate(pam_rule, ssh.parse_pam_options(_fx_pwq.files["/etc/pam.d/system-auth"],
                                                        "pam_pwquality.so"))["status"] == "compliant"
      and engine.evaluate(pam_rule, ssh.parse_pam_options(_fx_pwq.files["/etc/pam.d/password-auth"],
                                                        "pam_pwquality.so"))["status"] == "compliant",
      (_res_pwq.ok, _res_pwq.detail, _res_pwq.rollback_ref))
_before_rb_sys = _fx_pwq.files["/etc/pam.d/system-auth"]
_before_rb_pw = _fx_pwq.files["/etc/pam.d/password-auth"]
_rb_pwq = _fx_pwq.rollback(_asset_lk, pam_rule, _v_pwq, _res_pwq.rollback_ref)
check("set_pam_policy 双文件回滚均还原",
      _before_rb_sys != _pwq_sys and _before_rb_pw != _pwq_pw
      and _rb_pwq.ok and _fx_pwq.files["/etc/pam.d/system-auth"] == _pwq_sys
      and _fx_pwq.files["/etc/pam.d/password-auth"] == _pwq_pw,
      (_before_rb_sys != _pwq_sys, _before_rb_pw != _pwq_pw, _rb_pwq.ok, _rb_pwq.detail))
_fx_pwq_one = FakeLockoutSSH({"/etc/pam.d/system-auth": _pwq_sys}, {"pam_pwquality.so"})
_v_pwq_one, _ = _fx_pwq_one._read_one(_asset_lk, pam_rule, {})
_res_pwq_one = _fx_pwq_one.apply(_asset_lk, pam_rule, _v_pwq_one)
try:
    _ref_one = json.loads(_res_pwq_one.rollback_ref or "")
except Exception:
    _ref_one = None
_pwq_one_ok = (_res_pwq_one.ok and "/etc/pam.d/password-auth" not in _fx_pwq_one.files
               and isinstance(_ref_one, dict) and set(_ref_one) == {"/etc/pam.d/system-auth"}
               and engine.evaluate(pam_rule, ssh.parse_pam_options(
                   _fx_pwq_one.files["/etc/pam.d/system-auth"], "pam_pwquality.so"))["status"] == "compliant")
_rb_one = _fx_pwq_one.rollback(_asset_lk, pam_rule, _v_pwq_one, _res_pwq_one.rollback_ref)
_legacy_bak = "/var/backups/chsm/etc_pam.d_system-auth.ACCT-014-1.bak"
_fx_pwq_legacy = FakeLockoutSSH({"/etc/pam.d/system-auth": pwq_line.strip(),
                                  _legacy_bak: _pwq_sys}, {"pam_pwquality.so"})
_rb_legacy = _fx_pwq_legacy.rollback(_asset_lk, pam_rule, _v_pwq_one, _legacy_bak)
check("set_pam_policy 无 sibling 时不误追加文件，并兼容旧单路径 rollback_ref",
      _pwq_one_ok
      and _rb_one.ok and _fx_pwq_one.files["/etc/pam.d/system-auth"] == _pwq_sys
      and _rb_legacy.ok and _fx_pwq_legacy.files["/etc/pam.d/system-auth"] == _pwq_sys,
      (_res_pwq_one.ok, _res_pwq_one.rollback_ref, sorted(_fx_pwq_one.files),
       _rb_one.detail, _rb_legacy.detail))

# 双文件写入中途失败：第二个文件（password-auth）tee 失败时，已写入的 system-auth 必须恢复原样
_fx_pwq_fail = FakeLockoutSSH({"/etc/pam.d/system-auth": _pwq_sys, "/etc/pam.d/password-auth": _pwq_pw},
                              {"pam_pwquality.so"})
_fx_pwq_fail_ok_run = _fx_pwq_fail._run


def _run_fail_on_pw(asset, argv, stdin_text=None, timeout=None):
    if argv and argv[0] == "tee" and len(argv) > 1 and argv[1] == "/etc/pam.d/password-auth":
        return 1, "", "tee: /etc/pam.d/password-auth: No space left on device"
    return _fx_pwq_fail_ok_run(asset, argv, stdin_text, timeout)


_fx_pwq_fail._run = _run_fail_on_pw
_res_pwq_fail = _fx_pwq_fail.apply(_asset_lk, pam_rule, _v_pwq)
check("set_pam_policy 第二个文件写入失败时恢复已写入的 system-auth",
      (not _res_pwq_fail.ok) and "password-auth" in _res_pwq_fail.detail
      and "已恢复原文件" in _res_pwq_fail.detail
      and _fx_pwq_fail.files["/etc/pam.d/system-auth"] == _pwq_sys
      and _fx_pwq_fail.files["/etc/pam.d/password-auth"] == _pwq_pw,
      (_res_pwq_fail.ok, _res_pwq_fail.detail, _fx_pwq_fail.files["/etc/pam.d/system-auth"]))

# C7：备份必须解引用符号链接（cp -aL）。PAM 文件是符号链接时 tee 写穿链接改的是目标文件，
# 若用 cp -a 备份的是链接本身，回滚/恢复无法还原目标内容。
_fx_ln = FakeLockoutSSH({"/etc/pam.d/system-auth": _pwq_sys, "/etc/pam.d/password-auth": _pwq_pw},
                        {"pam_pwquality.so"})
_fx_ln.apply(_asset_lk, pam_rule, _v_pwq)
_ln_bak_cmds = [c for c in _fx_ln.cmds if c and c[0] == "cp" and any("ACCT-014" in x for x in c)]
check("PAM 备份命令使用 cp -aL（符号链接时备份被指向的目标内容）",
      bool(_ln_bak_cmds) and all(c[:2] == ["cp", "-aL"] for c in _ln_bak_cmds)
      and {c[-2] for c in _ln_bak_cmds} == {"/etc/pam.d/system-auth", "/etc/pam.d/password-auth"}
      and all(c[-1].endswith(".bak") for c in _ln_bak_cmds),
      str(_ln_bak_cmds))

# C9-a：sibling 存在但读取失败必须在任何写入前中止，不能静默跳过
_fx_sib_err = FakeLockoutSSH({"/etc/pam.d/system-auth": _pwq_sys, "/etc/pam.d/password-auth": _pwq_pw},
                             {"pam_pwquality.so"})
_sib_ok_run = _fx_sib_err._run


def _run_sib_cat_err(asset, argv, stdin_text=None, timeout=None):
    if argv and argv[0] == "cat" and len(argv) > 1 and argv[1] == "/etc/pam.d/password-auth":
        _fx_sib_err.cmds.append(list(argv))
        return 1, "", "cat: /etc/pam.d/password-auth: Input/output error"
    return _sib_ok_run(asset, argv, stdin_text, timeout)


_fx_sib_err._run = _run_sib_cat_err
_res_sib_err = _fx_sib_err.apply(_asset_lk, pam_rule, _v_pwq)
check("sibling password-auth 存在但读取失败时中止变更且未写入任何文件",
      (not _res_sib_err.ok) and "读取 password-auth 失败" in _res_sib_err.detail
      and "未写入" in _res_sib_err.detail
      and not any(c and c[0] == "tee" for c in _fx_sib_err.cmds)
      and _fx_sib_err.files["/etc/pam.d/system-auth"] == _pwq_sys
      and _fx_sib_err.files["/etc/pam.d/password-auth"] == _pwq_pw,
      (_res_sib_err.ok, _res_sib_err.detail, [c for c in _fx_sib_err.cmds if c and c[0] == "tee"]))

# C9-b：恢复阶段 cp 失败必须如实报告“恢复失败：路径”，不得声称已恢复原文件
_fx_rb_fail = FakeLockoutSSH({"/etc/pam.d/system-auth": _pwq_sys, "/etc/pam.d/password-auth": _pwq_pw},
                             {"pam_pwquality.so"})
_rbf_ok_run = _fx_rb_fail._run


def _run_rb_fail(asset, argv, stdin_text=None, timeout=None):
    if argv and argv[0] == "tee" and len(argv) > 1 and argv[1] == "/etc/pam.d/password-auth":
        _fx_rb_fail.cmds.append(list(argv))
        return 1, "", "tee: /etc/pam.d/password-auth: No space left on device"
    if argv and argv[0] == "cp" and len(argv) >= 4 and argv[-1] == "/etc/pam.d/system-auth":
        _fx_rb_fail.cmds.append(list(argv))
        return 1, "", "cp: cannot create regular file '/etc/pam.d/system-auth': Permission denied"
    return _rbf_ok_run(asset, argv, stdin_text, timeout)


_fx_rb_fail._run = _run_rb_fail
_res_rb_fail = _fx_rb_fail.apply(_asset_lk, pam_rule, _v_pwq)
check("恢复阶段 cp 失败时如实报告恢复失败与路径，不声称已恢复原文件",
      (not _res_rb_fail.ok) and "恢复失败" in _res_rb_fail.detail
      and "/etc/pam.d/system-auth" in _res_rb_fail.detail
      and "已恢复原文件" not in _res_rb_fail.detail,
      (_res_rb_fail.ok, _res_rb_fail.detail))

print("== 蓝图与推荐 ==")
bps = {b["blueprint_id"]: b for b in (json.loads(p.read_text("utf-8"))
                                      for p in (ROOT / "rules" / "blueprints").glob("bp-*.json"))}
check("蓝图仅保留 3 套中性蓝图",
      set(bps) == {"bp-std-linux", "bp-hardened-linux", "bp-check-linux"}, sorted(bps))
check("三套蓝图均对齐 CHSM-HSB 与行业标准",
      all(bps[k].get("aligned_standards")
          and all(x.startswith("chsm-hsb#") for x in bps[k]["aligned_standards"][:1])
          and {"djbh-2-l3", "cis-linux", "iso27001-2022"} <= {x.split("#")[0] for x in bps[k]["aligned_standards"]}
          for k in bps))
check("三套蓝图均指向 rp-2026.12.4", all(b.get("rules_pack") == "rp-2026.12.4" for b in bps.values()))
from app.services import blueprints as bp_svc  # noqa: E402

bp_svc.invalidate()
check("生产环境推荐 CHSM-HSB L2（与部署形态/旧 provider 无关）",
      bp_svc.recommend({"compat": "verified", "provider": "aliyun", "environment": "production"}) == "bp-hardened-linux"
      and bp_svc.recommend({"compat": "verified", "provider": "public_cloud", "environment": "production"}) == "bp-hardened-linux")
check("预生产推荐 L2，测试与初始交付推荐 L1",
      bp_svc.recommend({"compat": "verified", "provider": "idc", "environment": "staging"}) == "bp-hardened-linux"
      and bp_svc.recommend({"compat": "verified", "provider": "public_cloud", "environment": "test"}) == "bp-std-linux"
      and bp_svc.recommend({"compat": "verified", "provider": "virtualization", "environment": "delivery"}) == "bp-std-linux")
check("L2 与只读核查展开为全量 70 条，L1 为 32 条",
      len(bp_svc.get("bp-hardened-linux")["rule_codes"]) == len(new_pack["rules"])
      and len(bp_svc.get("bp-check-linux")["rule_codes"]) == len(new_pack["rules"])
      and len(bp_svc.get("bp-std-linux")["rule_codes"]) == 32)
check("兼容性未验证只推荐只读核查",
      bp_svc.recommend({"compat": "pending", "provider": "public_cloud", "environment": "production"}) == "bp-check-linux")
from app.services import assets as assets_partial  # noqa: E402
check("快速纳管：仅凭系统族不再判 verified，缺少版本/架构信息一律 pending",
      all(assets_partial._initial_compat(f) == "pending"
          for f in ("debian", "rhel", "openeuler", "kylin", "suse", "other")))
_p02_cases = [
    (("debian", "Ubuntu", "26.04", "x86_64"), "verified"),
    (("debian", "Ubuntu", "22.04", "x86_64"), "verified"),
    (("rhel", "CentOS Linux", "8", "x86_64"), "verified"),
    (("rhel", "CentOS", "6.8", "x86_64"), "verified"),
    (("rhel", "CTyunOS", "4", "x86_64"), "verified"),
    (("openeuler", "openEuler", "22.03", "x86_64"), "verified"),
    (("suse", "openSUSE Leap", "16.0", "x86_64"), "verified"),
    (("debian", "Ubuntu", "24.04", "x86_64"), "pending"),
    (("rhel", "Rocky Linux", "9.4", "x86_64"), "pending"),
    (("rhel", "CentOS Linux", "8", "aarch64"), "pending"),
    (("kylin", "Kylin Linux Advanced Server", "V10", "x86_64"), "pending"),
    (("debian", "Ubuntu", "26.04", "aarch64"), "pending"),
    (("rhel", "CentOS Stream", "8", "x86_64"), "pending"),
    (("debian", "Debian GNU/Linux", "12.7", "x86_64"), "pending"),
    (("openeuler", "openEuler", "24.03", "x86_64"), "pending"),
    (("suse", "openSUSE Leap", "15.6", "x86_64"), "pending"),
]
_p02_bad = []
for _args, _want in _p02_cases:
    try:
        _got = assets_partial._initial_compat(*_args)
    except TypeError:
        _got = "TypeError"
    if _got != _want:
        _p02_bad.append((_args, _want, _got))
check("兼容性按「发行版+版本+架构」真机白名单判定，其余 pending",
      not _p02_bad, str(_p02_bad[:3]))
check("CentOS Stream 8 样本（os_name 不含 Stream）不被 _distro_token 误判为 verified",
      assets_partial._initial_compat("rhel", "CentOS", "8", "x86_64") == "pending"
      and assets_partial._initial_compat("rhel", "CentOS 8", "8", "x86_64") == "pending"
      and assets_partial._initial_compat("rhel", "CentOS", "6.8", "x86_64") == "verified",
      (assets_partial._initial_compat("rhel", "CentOS", "8", "x86_64"),
       assets_partial._initial_compat("rhel", "CentOS 8", "8", "x86_64")))

print("== 部署形态去厂商化 ==")
from app.services import assets as assets_svc  # noqa: E402

check("部署形态新取值合法", all(assets_svc._check_provider(v) == v
                          for v in ("public_cloud", "private_cloud", "idc", "virtualization", "other")))
check("旧厂商/虚拟化取值导入时归并为部署形态",
      assets_svc._check_provider("aliyun") == "public_cloud"
      and assets_svc._check_provider("ctyun") == "public_cloud"
      and assets_svc._check_provider("vmware") == "virtualization"
      and assets_svc._check_provider("kvm") == "virtualization")
try:
    assets_svc._check_provider("unknown-x")
    bad_provider = False
except Exception:
    bad_provider = True
check("未知部署形态被拒绝", bad_provider)

print("== 校验器拒绝错误包 ==")
bad_pack = json.loads(json.dumps(new_pack)) if new_pack else None
if bad_pack:
    bad_pack["rules"][0]["standards"] = ["unknown-std"]
    bad_pack["rules"][1]["check"]["op"] = "bogus"
    be = engine.validate_pack(bad_pack)
    check("拒绝未声明标准与非法 op", any("未声明的标准" in e for e in be) and any("check.op 非法" in e for e in be), str(be[:3]))

print("== 执行器失败自愈与无操作识别 ==")


class FakeSSHD(ssh.SSHExecutor):
    """模拟远端：文件字典 + 可配置 sshd -T 输出。"""

    def __init__(self, files=None, sshd_out="PermitRootLogin yes\n", has_dropin=False):
        self.files = dict(files or {})
        self.sshd_out = sshd_out
        self.has_dropin = has_dropin

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        if argv[:2] == ["mkdir", "-p"]:
            return 0, "", ""
        if argv[0] == "cat":
            return (0, self.files[argv[1]], "") if argv[1] in self.files else (1, "", "No such file or directory")
        if argv[0] == "tee" and stdin_text is not None:
            self.files[argv[1]] = stdin_text
            return 0, stdin_text, ""
        if argv[0] == "cp" and len(argv) >= 4:
            src, dst = argv[2], argv[3]
            if src not in self.files:
                return 1, "", "No such file"
            self.files[dst] = self.files[src]
            return 0, "", ""
        if argv[:2] == ["rm", "-f"]:
            self.files.pop(argv[2], None)
            return 0, "", ""
        if argv[:2] == ["sshd", "-T"]:
            return 0, self.sshd_out, ""
        return 127, "", "unsupported in fake"


sshd_rule = {
    "code": "SSH-001", "name": "禁止 root 登录", "check": {"kind": "sshd_config", "key": "PermitRootLogin", "expect": "no"},
    "remediate": {"action": "set_sshd", "value": "no", "mode": "confirm", "rollback": "auto"},
}
# 主配置无 drop-in：写入后回读生效值仍是 yes（被更早设置压过）→ 必须恢复原文件
orig_main = "PermitRootLogin yes\n"
exs = FakeSSHD(files={ssh.SSHD_CONFIG: orig_main}, sshd_out="PermitRootLogin yes\n")
res = exs.apply({"id": "AST-1", "privilege": "none"}, sshd_rule, "yes")
check("set_sshd 回读不符判失败", res.ok is False and "恢复" in res.detail, res.detail)
check("set_sshd 失败后不留残留", exs.files[ssh.SSHD_CONFIG] == orig_main, str(exs.files.get(ssh.SSHD_CONFIG)))
# 写入后回读为 no → 成功
exs2 = FakeSSHD(files={ssh.SSHD_CONFIG: orig_main}, sshd_out="PermitRootLogin no\n")
res2 = exs2.apply({"id": "AST-1", "privilege": "none"}, sshd_rule, "yes")
check("set_sshd 回读一致判成功", res2.ok is True and "PermitRootLogin no" in exs2.files[ssh.SSHD_CONFIG])


class FakeServiceSSH(ssh.SSHExecutor):
    def __init__(self):
        self.calls = []

    def _unit_exists(self, asset, unit):
        return False, "not-found"

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        self.calls.append(argv)
        return 0, "", ""


fs = FakeServiceSSH()
ds_rule = {"code": "SVC-001", "name": "停用 telnet", "check": {"kind": "service_state", "key": "telnet.socket", "expect": "disabled"},
           "remediate": {"action": "disable_service", "value": "disabled", "mode": "auto", "rollback": "auto"}}
dres = fs.apply({"id": "AST-1"}, ds_rule, "disabled")
check("disable_service 不存在的 unit 记为无操作", dres.ok is True and dres.changed is False, str(dres))
rb = fs.rollback({"id": "AST-1"}, ds_rule, "not-found", None)
check("disable_service 无操作回滚不发 systemctl", rb.ok is True and not fs.calls, str(fs.calls))

print("== 状态读取：缺失/未挂载不是读取失败 ==")


class FakeReadSSH(ssh.SSHExecutor):
    def __init__(self, replies):
        self.replies = replies

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        for k, res in self.replies.items():
            if tuple(argv[:len(k)]) == k:
                return res
        return 127, "", "unsupported in fake"


fp_rule = {"code": "LOG-005", "name": "cron 配置权限", "category": "account", "category_label": "账户",
           "severity": "medium",
           "check": {"kind": "file_permission", "key": "/etc/crontab", "expect": "600", "op": "no_more",
                     "display": "/etc/crontab 权限 {value}", "target_display": "/etc/crontab 权限不宽于 600"},
           "remediate": {"action": "set_file_mode", "value": "600", "mode": "confirm", "rollback": "auto"}}
auditd_rule = {"code": "LOG-003", "name": "审计日志上限", "category": "audit", "category_label": "日志",
               "severity": "low",
               "check": {"kind": "config_value", "key": "/etc/audit/auditd.conf", "param": "max_log_file",
                         "expect": "8", "op": "ge",
                         "display": "max_log_file = {value}", "target_display": "max_log_file ≥ 8"},
               "remediate": {"action": "set_config", "value": "8", "mode": "confirm", "rollback": "auto"}}
pwq_rule = {"code": "ACCT-011", "name": "口令复杂度", "category": "account", "category_label": "账户",
            "severity": "medium",
            "check": {"kind": "config_value", "key": "/etc/security/pwquality.conf", "param": "minlen",
                      "expect": "8", "op": "ge",
                      "display": "pwquality minlen = {value}", "target_display": "pwquality minlen ≥ 8"},
            "remediate": {"action": "set_config", "value": "8", "mode": "confirm", "rollback": "auto"}}
exr = FakeReadSSH({
    ("stat", "-c", "%a", "/etc/crontab"): (1, "", "stat: cannot statx '/etc/crontab': No such file or directory"),
    ("cat", "/etc/audit/auditd.conf"): (1, "", "cat: /etc/audit/auditd.conf: No such file or directory"),
    ("test", "-d", "/etc/audit"): (1, "", ""),
    ("cat", "/etc/security/pwquality.conf"): (1, "", "cat: /etc/security/pwquality.conf: No such file or directory"),
    ("test", "-d", "/etc/security"): (0, "", ""),
})
asset_r = {"id": "AST-R", "privilege": "none"}
read = exr.read_states(asset_r, [fp_rule, auditd_rule, pwq_rule])
check("缺文件/未挂载不记为读取错误", read.errors == {}, str(read.errors))
check("file_permission 缺文件返回 missing", read.values[engine.state_key(fp_rule)] == "missing", str(read.values))
check("缺文件的权限项按不适用视为合规", engine.evaluate(fp_rule, read.values[engine.state_key(fp_rule)])["status"] == "compliant")
check("配置目录缺失返回 missing-dir", read.values[engine.state_key(auditd_rule)] == "missing-dir", str(read.values))
check("missing-dir 按未知处理（不自动新建孤立配置）", engine.evaluate(auditd_rule, "missing-dir")["status"] == "unknown")
check("目录存在时缺配置返回 missing", read.values[engine.state_key(pwq_rule)] == "missing", str(read.values))
check("缺配置文件的合法项仍判不合规可修", engine.evaluate(pwq_rule, "missing")["status"] == "noncompliant")

print("== 高危端口 / GID0 / 日志服务 ==")
_ss_out = """Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
tcp LISTEN 0 4096 [::]:22 [::]:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
tcp LISTEN 0 4096 127.0.0.1:3306 0.0.0.0:*
tcp LISTEN 0 4096 0.0.0.0:445 0.0.0.0:*
"""
_ls = ssh.parse_listeners(_ss_out)
check("ss 输出解析监听端口",
      ("tcp", "0.0.0.0", 22) in _ls and ("tcp", "::", 22) in _ls
      and ("udp", "127.0.0.53", 53) in _ls and len(_ls) == 5, str(_ls))
check("高危端口命中 445",
      ssh.listening_ports_value(_ls, ["135", "137", "138", "139", "445"], "any") == "445/tcp@0.0.0.0",
      ssh.listening_ports_value(_ls, ["135", "137", "138", "139", "445"], "any"))
check("未监听高危端口返回 none", ssh.listening_ports_value(_ls, ["23", "21"], "any") == "none")
check("仅回环监听的数据端口按 external 放行",
      ssh.listening_ports_value(_ls, ["3306"], "external") == "none")
check("数据端口监听所有地址判对外暴露",
      ssh.listening_ports_value([("tcp", "0.0.0.0", 3306)], ["3306"], "external") == "3306/tcp@0.0.0.0")
_ns_out = """Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address Foreign Address State
tcp 0 0 0.0.0.0:23 0.0.0.0:* LISTEN
tcp6 0 0 :::445 :::* LISTEN
udp 0 0 0.0.0.0:69 0.0.0.0:*
"""
_ns = ssh.parse_listeners(_ns_out)
check("netstat 输出解析监听端口",
      ("tcp", "0.0.0.0", 23) in _ns and ("tcp", "::", 445) in _ns and ("udp", "0.0.0.0", 69) in _ns, str(_ns))
_port_rule = {"code": "PORT-001", "check": {"kind": "listening_port", "key": "135,137,138,139,445",
                                            "expect": "none", "scope": "any"}}
_ex_ports = FakeReadSSH({("ss", "-lntu"): (0, _ss_out, "")})
_pv, _pe = _ex_ports._read_one({"id": "A", "privilege": "none"}, _port_rule, {})
check("listening_port 读取命中 445", _pv == "445/tcp@0.0.0.0" and not _pe, f"{_pv} {_pe}")
_ex_ports2 = FakeReadSSH({("ss", "-lntu"): (127, "", "ss: command not found"),
                          ("netstat", "-lntu"): (0, _ns_out, "")})
_pv2, _pe2 = _ex_ports2._read_one({"id": "A", "privilege": "none"}, _port_rule, {})
check("ss 缺失时回退 netstat", _pv2 == "445/tcp@::" and not _pe2, f"{_pv2} {_pe2}")

_gid_rule = {"code": "ACCT-007", "check": {"kind": "account_check", "key": "gid0_unique", "expect": "root"}}
_ex_acct = FakeReadSSH({
    ("awk", "-F:", "$4==0{print $1}", "/etc/passwd"): (0, "root\n", ""),
    ("awk", "-F:", "$3==0{print $1}", "/etc/group"): (0, "root\n", ""),
})
_gv, _ge = _ex_acct._read_one({"id": "A", "privilege": "none"}, _gid_rule, {})
check("GID 0 唯一读取正确字段（正常仅 root）", _gv == "root" and not _ge, f"{_gv} {_ge}")
_ex_acct2 = FakeReadSSH({
    ("awk", "-F:", "$4==0{print $1}", "/etc/passwd"): (0, "root\nops2\n", ""),
    ("awk", "-F:", "$3==0{print $1}", "/etc/group"): (0, "root\n", ""),
})
_gv2, _ = _ex_acct2._read_one({"id": "A", "privilege": "none"}, _gid_rule, {})
check("存在额外 GID 0 账户判不合规", _gv2 == "ops2,root" and not engine.compare("account_check", _gv2, "root"), _gv2)
_ex_acct3 = FakeReadSSH({
    ("awk", "-F:", "$4==0{print $1}", "/etc/passwd"): (0, "root\nhalt\noperator\nshutdown\nsync\n", ""),
    ("awk", "-F:", "$3==0{print $1}", "/etc/group"): (0, "root\n", ""),
})
_gv3, _ge3 = _ex_acct3._read_one({"id": "A", "privilege": "none"}, _gid_rule, {})
check("GID 0 默认系统账户（halt/operator/shutdown/sync）视为正常",
      _gv3 == "root" and not _ge3 and engine.compare("account_check", _gv3, "root"), f"{_gv3} {_ge3}")
_ex_acct4 = FakeReadSSH({
    ("awk", "-F:", "$4==0{print $1}", "/etc/passwd"): (0, "root\nhalt\noperator\nshutdown\nsync\nbackdoor\n", ""),
    ("awk", "-F:", "$3==0{print $1}", "/etc/group"): (0, "root\n", ""),
})
_gv4, _ge4 = _ex_acct4._read_one({"id": "A", "privilege": "none"}, _gid_rule, {})
check("混有默认系统账户时仍能识别额外 GID 0 账户",
      _gv4 == "backdoor,root" and not _ge4 and not engine.compare("account_check", _gv4, "root"), f"{_gv4} {_ge4}")
_ex_acct5 = FakeReadSSH({
    ("awk", "-F:", "$4==0{print $1}", "/etc/passwd"): (0, "root\nhalt\n", ""),
    ("awk", "-F:", "$3==0{print $1}", "/etc/group"): (0, "root\nopsgrp\n", ""),
})
_gv5, _ = _ex_acct5._read_one({"id": "A", "privilege": "none"}, _gid_rule, {})
check("额外 GID 0 组仍判不合规", _gv5 == "opsgrp,root" and not engine.compare("account_check", _gv5, "root"), _gv5)

_log_rule = {"code": "LOG-002", "check": {"kind": "log_service", "key": "rsyslog",
                                          "expect": "enabled,journald", "op": "in"}}
_ex_log = FakeReadSSH({
    ("sh", "-c", "command -v systemctl"): (0, "/usr/bin/systemctl\n", ""),
    ("systemctl", "is-enabled", "rsyslog"): (1, "not-found\n", ""),
    ("systemctl", "is-active", "systemd-journald"): (0, "active\n", ""),
    ("test", "-d", "/var/log/journal"): (0, "", ""),
    ("cat", "/etc/systemd/journald.conf"): (1, "", "cat: /etc/systemd/journald.conf: No such file or directory"),
})
_lv, _le = _ex_log._read_one({"id": "A", "privilege": "none"}, _log_rule, {})
check("未装 rsyslog 但 journald 持久化时 LOG-002 合规",
      _lv == "journald" and not _le and engine.compare("log_service", _lv, "enabled,journald", "in"),
      f"{_lv} {_le}")
_ex_log2 = FakeReadSSH({
    ("sh", "-c", "command -v systemctl"): (0, "/usr/bin/systemctl\n", ""),
    ("systemctl", "is-enabled", "rsyslog"): (0, "enabled\n", ""),
})
_lv2, _ = _ex_log2._read_one({"id": "A", "privilege": "none"}, _log_rule, {})
check("rsyslog 已启用时 LOG-002 合规", _lv2 == "enabled" and engine.compare("log_service", _lv2, "enabled,journald", "in"), _lv2)

print("== 高危端口：L1 自动停用 / L2 仅告警 ==")

_pp_ss = """tcp LISTEN 0 4096 0.0.0.0:445 0.0.0.0:* users:((\"smbd\",pid=123,fd=20))
tcp LISTEN 0 4096 0.0.0.0:139 0.0.0.0:* users:((\"smbd\",pid=123,fd=21))
tcp LISTEN 0 4096 [::]:445 [::]:* users:((\"smbd\",pid=123,fd=22))
"""
_pp = ssh.parse_listener_procs(_pp_ss)
check("带进程信息的 ss 输出解析（多条同进程）",
      len(_pp) == 3 and _pp[0] == {"proto": "tcp", "host": "0.0.0.0", "port": 445, "proc": "smbd", "pid": 123}
      and _pp[2]["host"] == "::", str(_pp))
_pp_ns = """tcp 0 0 0.0.0.0:23 0.0.0.0:* LISTEN 456/xinetd
udp 0 0 0.0.0.0:69 0.0.0.0:* 789/in.tftpd
"""
_pp2 = ssh.parse_listener_procs(_pp_ns)
check("带进程信息的 netstat 输出解析",
      len(_pp2) == 2 and _pp2[0]["pid"] == 456 and _pp2[0]["proc"] == "xinetd"
      and _pp2[1]["proto"] == "udp" and _pp2[1]["port"] == 69 and _pp2[1]["pid"] == 789, str(_pp2))
check("socket unit 映射解析（无表头）", ssh.parse_socket_units(
    "0.0.0.0:23                   telnet.socket               telnet.service\n"
    "[::]:23                      telnet.socket               telnet.service\n"
    "@ISCSIADM_ABSTRACT_NAMESPACE iscsid.socket               iscsid.service\n") == {23: "telnet.socket"})
check("socket unit 映射解析（带 LISTEN 列）", ssh.parse_socket_units(
    "LISTEN 0.0.0.0:69 tftp.socket tftp.service\n") == {69: "tftp.socket"})
check("SSH/基础服务 unit 受保护", ssh.protected_port_unit("sshd.service", "sshd")
      and ssh.protected_port_unit("ssh.service", "sshd")
      and ssh.protected_port_unit("dbus.service", "dbus-daemon")
      and not ssh.protected_port_unit("smbd.service", "smbd")
      and not ssh.protected_port_unit("telnet.socket", "systemd"))


class FakePortSSH(ssh.SSHExecutor):
    def __init__(self, ss_out, cgroups=None, socket_units="", enabled=None, fail_disable=None):
        self.ss_out = ss_out
        self.cgroups = cgroups or {}
        self.socket_units = socket_units
        self.enabled = set(enabled or [])
        self.fail_disable = set(fail_disable or [])
        self.calls = []

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        self.calls.append(argv)
        if argv[:3] == ["sh", "-c", "command -v systemctl"]:
            return 0, "/usr/bin/systemctl\n", ""
        if argv[:2] == ["ss", "-lntup"]:
            return 0, self.ss_out, ""
        if argv[:2] == ["systemctl", "list-sockets"]:
            return 0, self.socket_units, ""
        if argv[:2] == ["systemctl", "show"]:
            return 0, "loaded\n", ""
        if argv[:2] == ["systemctl", "is-enabled"]:
            return (0, "enabled\n", "") if argv[2] in self.enabled else (1, "disabled\n", "")
        if argv[:2] == ["systemctl", "disable"]:
            if argv[-1] in self.fail_disable:
                return 1, "", f"Failed to stop {argv[-1]}.service: Unit not found"
            return 0, "", ""
        if argv[:2] in (["systemctl", "enable"], ["systemctl", "start"]):
            return 0, "", ""
        if argv[0] == "cat" and argv[1].startswith("/proc/"):
            pid = argv[1].split("/")[2]
            if pid in self.cgroups:
                return 0, self.cgroups[pid], ""
            return 1, "", "No such file"
        return 127, "", "unsupported in fake"


_port_auto_rule = {
    "code": "PORT-001", "name": "高危文件共享端口", "category": "network", "category_label": "网络安全",
    "severity": "high",
    "check": {"kind": "listening_port", "key": "135,137,138,139,445", "expect": "none", "scope": "any"},
    "remediate": {"action": "disable_port_service", "value": "135,137,138,139,445",
                  "mode": "auto", "rollback": "auto"},
}
_fp = FakePortSSH(_pp_ss, cgroups={"123": "0::/system.slice/smbd.service\n"},
                  enabled={"smbd.service"})
_fres = _fp.apply({"id": "A"}, _port_auto_rule, "445/tcp@0.0.0.0,139/tcp@0.0.0.0")
check("L1 自动停用监听 445/139 的 smbd 服务（只停一次）",
      _fres.ok and _fres.changed and ["systemctl", "disable", "--now", "smbd.service"] in _fp.calls
      and sum(1 for c in _fp.calls if c[:2] == ["systemctl", "disable"]) == 1,
      f"{_fres} {_fp.calls}")
check("停用结果记录回滚引用（原为 enabled）", _fres.rollback_ref == "smbd.service:enabled", _fres.rollback_ref)
_frb = _fp.rollback({"id": "A"}, _port_auto_rule, _fres.before, _fres.rollback_ref)
check("回滚恢复原为 enabled 的服务（enable --now）",
      _frb.ok and ["systemctl", "enable", "--now", "smbd.service"] in _fp.calls, f"{_frb} {_fp.calls}")

_fp_sock = FakePortSSH(
    'tcp LISTEN 0 4096 0.0.0.0:23 0.0.0.0:* users:(("systemd",pid=1,fd=42))\n',
    socket_units="LISTEN 0.0.0.0:23 telnet.socket telnet.service\n",
    enabled={"telnet.socket"},
)
_port2_rule = {**_port_auto_rule, "code": "PORT-002",
               "check": {"kind": "listening_port", "key": "21,23,69,512,513,514", "expect": "none", "scope": "any"},
               "remediate": {"action": "disable_port_service", "value": "21,23,69,512,513,514",
                             "mode": "auto", "rollback": "auto"}}
_fres2 = _fp_sock.apply({"id": "A"}, _port2_rule, "23/tcp@0.0.0.0")
check("socket 激活端口（telnet.socket）可自动停用",
      _fres2.ok and ["systemctl", "disable", "--now", "telnet.socket"] in _fp_sock.calls,
      f"{_fres2} {_fp_sock.calls}")

_fp_prot = FakePortSSH(
    'tcp LISTEN 0 4096 0.0.0.0:512 0.0.0.0:* users:(("sshd",pid=77,fd=3))\n',
    cgroups={"77": "0::/system.slice/ssh.service\n"},
)
_fres3 = _fp_prot.apply({"id": "A"}, _port2_rule, "512/tcp@0.0.0.0")
check("SSH 监听的高危端口拒绝自动停用",
      not _fres3.ok and "受保护" in _fres3.detail
      and not any(c[:2] == ["systemctl", "disable"] for c in _fp_prot.calls), f"{_fres3} {_fp_prot.calls}")

_fp_unk = FakePortSSH(
    'tcp LISTEN 0 4096 0.0.0.0:445 0.0.0.0:* users:(("python3",pid=999,fd=3))\n',
    cgroups={"999": "0::/user.slice/session-1.scope\n"},
)
_fres4 = _fp_unk.apply({"id": "A"}, _port_auto_rule, "445/tcp@0.0.0.0")
check("无法关联 systemd 服务时不做停用并交人工",
      not _fres4.ok and "人工" in _fres4.detail and "445/tcp" in _fres4.detail
      and not any(c[:2] == ["systemctl", "disable"] for c in _fp_unk.calls), f"{_fres4} {_fp_unk.calls}")

# 第二个服务停用失败时，本次已停用的第一个服务应恢复，且不落半成品
_fp_fail = FakePortSSH(
    _pp_ss,
    cgroups={"123": "0::/system.slice/smbd.service\n", "124": "0::/system.slice/nmbd.service\n"},
    enabled={"smbd.service", "nmbd.service"}, fail_disable={"nmbd.service"},
)
_fp_fail.ss_out += 'tcp LISTEN 0 4096 0.0.0.0:137 0.0.0.0:* users:(("nmbd",pid=124,fd=5))\n'
_fres5 = _fp_fail.apply({"id": "A"}, _port_auto_rule, "445/tcp@0.0.0.0,445/tcp@::,139/tcp@0.0.0.0,137/tcp@0.0.0.0")
check("停用中途失败会恢复已停服务并报错",
      not _fres5.ok and _fres5.before is None and "已恢复本次已停用的服务" in _fres5.detail,
      f"{_fres5} {_fp_fail.calls}")

# 非 enabled（手工启动）的服务回滚只 start，不擅自改成开机自启
_fp_manual = FakePortSSH(
    'tcp LISTEN 0 4096 0.0.0.0:445 0.0.0.0:* users:(("smbd",pid=123,fd=20))\n',
    cgroups={"123": "0::/system.slice/smbd.service\n"}, enabled=set(),
)
_fres6 = _fp_manual.apply({"id": "A"}, _port_auto_rule, "445/tcp@0.0.0.0")
_frb6 = _fp_manual.rollback({"id": "A"}, _port_auto_rule, _fres6.before, _fres6.rollback_ref)
check("原本非 enabled 的服务回滚只 start",
      _fres6.ok and _fres6.rollback_ref == "smbd.service:other"
      and _frb6.ok and ["systemctl", "start", "smbd.service"] in _fp_manual.calls
      and ["systemctl", "enable", "--now", "smbd.service"] not in _fp_manual.calls, f"{_fres6} {_fp_manual.calls}")

# 蓝图覆盖：L1 自动停用，L2 只告警（manual），只读核查（check）
from app.core import config as _pc, db as _pdb  # noqa: E402

_saved_pc = (_pc.VAR_DIR, _pc.DB_PATH)
_tmp_pc = pathlib.Path(tempfile.mkdtemp(prefix="chsm-port-bp-"))
try:
    _pc.VAR_DIR, _pc.DB_PATH = _tmp_pc, _tmp_pc / "chsm.db"
    _pdb.close()
    _pdb.init_db()
    engine.sync_packs(force=True)
    bp_svc.invalidate()
    _pm_l1 = {r["code"]: r["remediate"]["mode"] for r in bp_svc.resolve_rules(bp_svc.get("bp-std-linux"))}
    _pm_l2 = {r["code"]: r["remediate"]["mode"] for r in bp_svc.resolve_rules(bp_svc.get("bp-hardened-linux"))}
    _pm_ck = {r["code"]: r["remediate"]["mode"] for r in bp_svc.resolve_rules(bp_svc.get("bp-check-linux"))}
    _pcs = ("PORT-001", "PORT-002", "PORT-003")
    check("L1 蓝图高危端口项自动停用（auto）", all(_pm_l1[c] == "auto" for c in _pcs), str({c: _pm_l1[c] for c in _pcs}))
    check("L2 蓝图高危端口项只告警不修复（manual）",
          all(_pm_l2[c] == "manual" for c in _pcs), str({c: _pm_l2[c] for c in _pcs}))
    check("只读核查蓝图高危端口项仅检查（check）",
          all(_pm_ck[c] == "check" for c in _pcs), str({c: _pm_ck[c] for c in _pcs}))
    _pv_rule = next(r for r in bp_svc.resolve_rules(bp_svc.get("bp-hardened-linux")) if r["code"] == "PORT-001")
    check("L2 评估结果 mode 为 manual（计划阶段归为人工处理）",
          engine.evaluate(_pv_rule, "445/tcp@0.0.0.0")["mode"] == "manual")
finally:
    _pdb.close()
    _pc.VAR_DIR, _pc.DB_PATH = _saved_pc
    engine._PACK_CACHE.clear()
    bp_svc.invalidate()
    shutil.rmtree(_tmp_pc, ignore_errors=True)

print("== RHEL 系真机兼容：probe/老 systemd/rpm 虚拟提供 ==")


class FakeProbeSSH(ssh.SSHExecutor):
    def __init__(self, os_out):
        self.os_out = os_out

    def _known_hosts(self, asset):
        return pathlib.Path(__file__)

    def _fingerprint(self, kh):
        return "SHA256:FAKE"

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        return 0, self.os_out, ""


centos_release = (
    'NAME="CentOS Linux"\nVERSION="8"\nID="centos"\nID_LIKE="rhel fedora"\n'
    'VERSION_ID="8"\nPRETTY_NAME="CentOS Linux 8"\nANSI_COLOR="0;31"\nx86_64\n'
)
pr = FakeProbeSSH(centos_release).probe({"id": "A", "management_ip": "1.1.1.1", "ssh_port": 22})
check("probe 正确提取 PRETTY_NAME（多行 os-release）",
      pr.reachable is True and "CentOS Linux 8" in pr.detail and "(x86_64)" in pr.detail, pr.detail)
check("probe os_hint 为完整 PRETTY_NAME", pr.os_hint == "CentOS Linux 8", str(pr.os_hint))


class FakeCompatSSH(ssh.SSHExecutor):
    def __init__(self, replies):
        self.replies = replies

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        for k, res in self.replies.items():
            if tuple(argv[:len(k)]) == k:
                return res
        return 127, "", "unsupported in fake"


svc_rule = {"code": "SVC-001", "name": "停用 telnet", "category": "service", "category_label": "服务",
            "severity": "high",
            "check": {"kind": "service_state", "key": "telnet.socket", "expect": "disabled",
                      "display": "telnet.socket：{value}", "target_display": "已停用"},
            "remediate": {"action": "disable_service", "value": "disabled", "mode": "auto", "rollback": "auto"}}
ex_old_systemd = FakeCompatSSH({
    ("sh", "-c", "command -v systemctl"): (0, "/usr/bin/systemctl\n", ""),
    ("systemctl", "is-enabled", "telnet.socket"):
        (1, "", "Failed to get unit file state for telnet.socket: No such file or directory\n"),
})
v_old, e_old = ex_old_systemd._read_one({"id": "A", "privilege": "none"}, svc_rule, {})
check("老 systemd 的 No such file 判为 not-found", v_old == "not-found" and e_old == "", f"{v_old} / {e_old}")
check("not-found 满足停用要求", engine.evaluate(svc_rule, v_old)["status"] == "compliant")

pkg_rule = {"code": "PKG-001", "name": "基础工具", "category": "pkg", "category_label": "系统软件",
            "severity": "low",
            "check": {"kind": "package_state", "key": "curl,vim,chrony", "expect": "installed",
                      "display": "基础工具：{value}", "target_display": "已安装"},
            "remediate": {"action": "install_packages", "value": None, "mode": "auto", "rollback": "none"}}
ex_rpm = FakeCompatSSH({
    ("rpm", "-q", "--qf", "%{NAME};"): (1, "curl;chrony;", "package vim is not installed\n"),
    ("rpm", "-q", "--whatprovides", "vim"): (0, "vim-enhanced-8.0.1763-19.el8.4.x86_64\n", ""),
})
v_pkg, e_pkg = ex_rpm._read_one({"id": "A", "os_family": "rhel"}, pkg_rule, {})
check("rpm 虚拟提供：vim 由 vim-enhanced 提供视为已安装", v_pkg == "installed" and e_pkg == "", f"{v_pkg} / {e_pkg}")
ex_rpm2 = FakeCompatSSH({
    ("rpm", "-q", "--qf", "%{NAME};"): (1, "curl;chrony;", "package vim is not installed\n"),
    ("rpm", "-q", "--whatprovides", "vim"): (1, "", "no package provides vim\n"),
})
v_pkg2, _ = ex_rpm2._read_one({"id": "A", "os_family": "rhel"}, pkg_rule, {})
check("确实没有任何包提供时仍报缺失", v_pkg2 == "missing:vim", v_pkg2)

print("== config_value 的 unset 是确定状态 ==")
cv_unset = {"code": "ACCT-011", "name": "口令最小长度", "category": "account", "category_label": "账户",
            "severity": "medium",
            "check": {"kind": "config_value", "key": "/etc/security/pwquality.conf", "param": "minlen",
                      "expect": "8", "op": "ge", "display": "pwquality minlen = {value}",
                      "target_display": "pwquality minlen ≥ 8"},
            "remediate": {"action": "set_config", "value": "8", "mode": "confirm", "rollback": "auto"}}
check("config_value 未配置参数判不合规（可补写）", engine.evaluate(cv_unset, "unset")["status"] == "noncompliant")
check("sshd_config unset 仍按未知处理", engine.evaluate(rule(kind="sshd_config"), "unset")["status"] == "unknown")
check("config_value unknown 仍按未知处理", engine.evaluate(cv_unset, "unknown")["status"] == "unknown")

print("== 未安装服务的启用项降级为人工 ==")
act, note = planner._downgrade_unfixable({"value": "not-found"}, "confirm", {"action": "enable_service"})
check("auditd 未安装 → 降级 manual", act == "manual" and "安装" in note, f"{act} / {note}")
act2, note2 = planner._downgrade_unfixable({"value": "disabled"}, "confirm", {"action": "enable_service"})
check("服务存在但未启用 → 仍为 confirm", act2 == "confirm" and note2 == "", f"{act2} / {note2}")
act3, _ = planner._downgrade_unfixable({"value": "not-found"}, "auto", {"action": "disable_service"})
check("停用类不受影响", act3 == "auto")
act4, _ = planner._downgrade_unfixable({"value": "not-found"}, "auto", {"action": "enable_firewall"})
check("ufw 未安装启用的自动项 → 降级 manual", act4 == "manual")
act4b, note4b = planner._downgrade_unfixable({"value": "not-installed"}, "confirm", {"action": "enable_firewall"})
check("firewalld not-installed 的启用项 → 降级 manual", act4b == "manual" and "安装" in note4b, f"{act4b}/{note4b}")
root_rule = {"check": {"kind": "sshd_config", "key": "PermitRootLogin", "expect": "no"}}
set_root = {"action": "set_sshd", "value": "no", "mode": "confirm", "rollback": "auto"}
act5, note5 = planner._downgrade_unfixable({"value": "yes"}, "confirm", set_root, root_rule, {"credential_ref": "root"})
check("root 接入时禁止 root 登录 → 降级 manual（防锁死）", act5 == "manual" and "root" in note5, f"{act5} / {note5}")
act6, _ = planner._downgrade_unfixable({"value": "yes"}, "confirm", set_root, root_rule, {"credential_ref": "ops"})
check("非 root 接入时禁止 root 登录仍为 confirm", act6 == "confirm")
act7, _ = planner._downgrade_unfixable({"value": "yes"}, "auto", {"action": "set_sshd", "value": "no", "mode": "auto"},
                                       {"check": {"kind": "sshd_config", "key": "PasswordAuthentication"}}, {"credential_ref": "root"})
check("禁用口令登录不受 root 接入影响（公钥接入场景）", act7 == "auto")
pw_rule = {"check": {"kind": "sshd_config", "key": "PasswordAuthentication", "expect": "no"}}
set_pw_no = {"action": "set_sshd", "value": "no", "mode": "confirm"}
act8, note8 = planner._downgrade_unfixable({"value": "yes"}, "confirm", set_pw_no, pw_rule,
                                            {"credential_ref": "taoge", "has_password": True})
check("口令登录管理的主机：关闭口令认证 → 降级 manual（防断连无法回滚）",
      act8 == "manual" and "口令" in note8, f"{act8} / {note8}")
act9, _ = planner._downgrade_unfixable({"value": "yes"}, "confirm", set_pw_no, pw_rule,
                                       {"credential_ref": "taoge", "has_password": False})
check("公钥登录管理的主机：关闭口令认证仍为 confirm", act9 == "confirm")
login_access_rule = {"check": {"kind": "sshd_config", "key": "AllowUsers", "expect": "ops"}}
act10, note10 = planner._downgrade_unfixable({"value": "unset"}, "auto", {"action": "set_sshd", "value": "ops"},
                                             login_access_rule, {"credential_ref": "taoge"})
check("SSH 接入白名单类变更 → 降级 manual", act10 == "manual" and "SSH" in note10, f"{act10} / {note10}")
act11, _ = planner._downgrade_unfixable({"value": "100"}, "auto", {"action": "set_sshd", "value": "4"},
                                        {"check": {"kind": "sshd_config", "key": "MaxAuthTries"}},
                                        {"credential_ref": "taoge", "has_password": True})
check("MaxAuthTries 等非接入项仍可自动执行", act11 == "auto")
_ssh_guard = ssh.SSHExecutor().apply(
    {"id": "A", "ssh_password": "enc", "credential_ref": "taoge"},
    {"code": "SSH-002", "check": {"kind": "sshd_config", "key": "PasswordAuthentication"},
     "remediate": {"action": "set_sshd", "value": "no"}}, "yes")
check("执行器兜底：口令通道拒绝下发 PasswordAuthentication no",
      _ssh_guard.ok is False and "拒绝" in _ssh_guard.detail, _ssh_guard.detail)
from app.services import check_progress as _cp  # noqa: E402
_cp.start("A-PROG", "准备")
_cp.update("A-PROG", message="读取", percent=50, done=10, total=20)
_p1 = _cp.get("A-PROG")
_cp.finish("A-PROG", True)
_p2 = _cp.get("A-PROG")
check("体检进度：运行中可读到百分比/文案，结束后 running=False",
      _p1["running"] is True and _p1["percent"] == 50 and _p1["done"] == 10
      and _p2["running"] is False and _p2["percent"] == 100)
_cp.start("A-PROG", "准备复验…", key="verify:A-PROG")
_cp.update("A-PROG", key="verify:A-PROG", message="复验读取", percent=40)
_pv1 = _cp.get("A-PROG", key="verify:A-PROG")
_pc1 = _cp.get("A-PROG")
_cp.finish("A-PROG", True, message="复验完成", key="verify:A-PROG")
_pv2 = _cp.get("A-PROG", key="verify:A-PROG")
check("复验进度使用独立键，不影响体检进度",
      _pv1["running"] is True and _pv1["message"] == "复验读取" and _pv1["percent"] == 40
      and _pc1["message"] == "体检完成" and _pc1["running"] is False
      and _pv2["running"] is False and _pv2["percent"] == 100,
      (_pv1, _pc1, _pv2))

print("== 老系统兼容：OpenSSH 5.3 / SysV / openSUSE 16 ==")


class LegacySSH(ssh.SSHExecutor):
    def __init__(self, replies):
        self.replies = replies
        self.calls = []

    def _known_hosts(self, asset):
        return pathlib.Path("kh_test")

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        self.calls.append(list(argv))
        for k, res in self.replies.items():
            if tuple(argv[:len(k)]) == k:
                return res
        return 127, "", "bash: command not found"


argv = ssh.SSHExecutor()._ssh_argv({"id": "A", "management_ip": "1.2.3.4", "credential_ref": "root", "ssh_port": 22})
j = " ".join(argv)
check("SSH 参数保留主机指纹强校验", "StrictHostKeyChecking=yes" in j and "BatchMode=yes" in j, j)
check("SSH 参数允许老服务器 ssh-rsa 主机密钥/用户签名",
      "HostKeyAlgorithms=+ssh-rsa" in j and "PubkeyAcceptedAlgorithms=+ssh-rsa" in j, j)

# 新增主机自动识别：IP + 用户名 + 密码 → 系统解析 os-release / 指纹 / 口令加密
_u = ssh.parse_os_info('NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n')
check("识别 Ubuntu 系统名/版本/系统族",
      (_u["os_name"], _u["os_version"], _u["os_family"]) == ("Ubuntu", "24.04", "debian"), _u)
_r = ssh.parse_os_info('NAME="Rocky Linux"\nVERSION_ID="9.4"\nID="rocky"\nID_LIKE="rhel centos fedora"\n')
check("识别 Rocky Linux 系统族为 rhel",
      (_r["os_name"], _r["os_version"], _r["os_family"]) == ("Rocky Linux", "9.4", "rhel"), _r)
_k = ssh.parse_os_info('NAME="Kylin Linux Advanced Server"\nVERSION_ID="V10"\nID=kylin\nID_LIKE="rhel fedora"\n')
check("Kylin 优先归为 kylin（不被 ID_LIKE 归到 rhel）", _k["os_family"] == "kylin", _k)
_o = ssh.parse_os_info('NAME="openEuler"\nVERSION_ID="24.03"\nID="openEuler"\n')
check("识别 openEuler", _o["os_family"] == "openeuler" and _o["os_name"] == "openEuler", _o)
_ct = ssh.parse_os_info('NAME="CTyunOS"\nVERSION_ID="4"\nID="ctyunos"\nID_LIKE="rhel fedora"\nPRETTY_NAME="CTyunOS 4"\n')
check("识别 CTyunOS（天翼云系统）为 rhel 族并按真机白名单判兼容已验证",
      (_ct["os_family"], _ct["os_name"], _ct["os_version"]) == ("rhel", "CTyunOS", "4")
      and assets_svc._initial_compat(_ct["os_family"], _ct["os_name"], _ct["os_version"], "x86_64") == "verified",
      _ct)
check("ID=ctyunos 单独出现也归为 rhel 族", ssh.os_family_of("ctyunos") == "rhel")
_c6 = ssh.parse_os_info("CentOS release 6.10 (Final)\n")
check("老系统 redhat-release 单行兜底解析",
      (_c6["os_name"], _c6["os_version"], _c6["os_family"]) == ("CentOS", "6.10", "rhel"), _c6)
import base64 as _b64  # noqa: E402
import hashlib as _hl  # noqa: E402
_blob = _b64.b64encode(b"chsm-host-key").decode()
_fp_expect = "SHA256:" + _b64.b64encode(_hl.sha256(b"chsm-host-key").digest()).decode().rstrip("=")
check("known_hosts 行指纹与 ssh-keygen SHA256 格式一致",
      ssh.fingerprint_of_keyline(f"10.0.0.1 ssh-ed25519 {_blob}") == _fp_expect,
      ssh.fingerprint_of_keyline(f"10.0.0.1 ssh-ed25519 {_blob}"))

import importlib as _importlib  # noqa: E402
_vault = _importlib.import_module("app.core.vault")
from app.core import config as _vcfg  # noqa: E402
import shutil as _shutil  # noqa: E402
import tempfile as _tempfile  # noqa: E402
_saved_vdir = _vcfg.VAR_DIR
_vdir = pathlib.Path(_tempfile.mkdtemp(prefix="chsm-vault-"))
try:
    _vcfg.VAR_DIR = _vdir
    _enc = _vault.encrypt("P@ssw0rd-测试")
    check("口令加密后不含明文且可解回", _enc.startswith("v1:") and "P@ssw0rd" not in _enc
          and _vault.decrypt(_enc) == "P@ssw0rd-测试", _enc[:24])
    check("口令密文被篡改时解密返回空串", _vault.decrypt(_enc[:-1] + ("0" if _enc[-1] != "0" else "1")) == "")
    check("同一口令两次加密密文不同（随机 nonce）", _vault.encrypt("x") != _vault.encrypt("x"))
finally:
    _vcfg.VAR_DIR = _saved_vdir
    _shutil.rmtree(_vdir, ignore_errors=True)

pr6 = FakeProbeSSH("CentOS release 6.8 (Final)\nx86_64\n").probe({"id": "A", "management_ip": "1.1.1.1", "ssh_port": 22})
check("无 /etc/os-release 时 probe 用 redhat-release 兜底",
      pr6.reachable is True and "CentOS release 6.8 (Final)" in pr6.detail and "(x86_64)" in pr6.detail, pr6.detail)

sysv_no = {("sh", "-c", "command -v systemctl"): (1, "", "")}
ex_sysv = LegacySSH({
    **sysv_no,
    ("chkconfig", "--list", "auditd"): (0, "auditd         \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off\n", ""),
    ("chkconfig", "--list", "telnet.socket"): (1, "", "error reading information on service telnet.socket: No such file or directory\n"),
})
auditd_svc = {"code": "LOG-001", "check": {"kind": "service_state", "key": "auditd", "expect": "enabled"},
              "remediate": {"action": "enable_service", "value": "enabled", "mode": "confirm"}}
telnet_svc = {**svc_rule, "check": {**svc_rule["check"], "key": "telnet.socket"}}
v_aud, e_aud = ex_sysv._read_one({"id": "A", "privilege": "none"}, auditd_svc, {})
v_tel, e_tel = ex_sysv._read_one({"id": "A", "privilege": "none"}, telnet_svc, {})
check("SysV chkconfig 读服务自启：auditd → enabled", v_aud == "enabled" and e_aud == "", f"{v_aud}/{e_aud}")
check("SysV chkconfig 未知服务 → not-found（停用项合规）", v_tel == "not-found" and e_tel == "", f"{v_tel}/{e_tel}")

ex_sysv_tz = LegacySSH({
    **sysv_no,
    ("cat", "/etc/sysconfig/clock"): (0, 'ZONE="Asia/Shanghai"\nUTC=false\n', ""),
})
tz_rule = {"code": "SYS-001", "check": {"kind": "timezone", "key": "timezone", "expect": "Asia/Shanghai"},
           "remediate": {"action": "set_timezone", "value": "Asia/Shanghai", "mode": "auto"}}
v_tz, e_tz = ex_sysv_tz._read_one({"id": "A", "privilege": "none"}, tz_rule, {})
check("SysV 无 timedatectl 时从 /etc/sysconfig/clock 读时区", v_tz == "Asia/Shanghai" and e_tz == "", f"{v_tz}/{e_tz}")

ex_sysv_fw = LegacySSH({**sysv_no, ("rpm", "-q", "firewalld"): (1, "", "package firewalld is not installed\n")})
fw_rule = {"code": "FW-001", "check": {"kind": "firewall_state", "key": "firewalld", "expect": "active"},
           "remediate": {"action": "enable_firewall", "value": "active", "mode": "confirm"}}
v_fw, e_fw = ex_sysv_fw._read_one({"id": "A", "privilege": "none", "os_family": "rhel"}, fw_rule, {})
check("无 systemd 且未装 firewalld → not-installed（降级人工，不拖垮一键修复）",
      v_fw == "not-installed" and e_fw == "", f"{v_fw}/{e_fw}")

ex_os_logindefs = LegacySSH({
    ("cat", "/etc/login.defs"): (1, "", "cat: /etc/login.defs: No such file or directory"),
    ("cat", "/usr/etc/login.defs"): (0, "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\n", ""),
})
ld_rule = {"code": "ACCT-009", "check": {"kind": "config_value", "key": "/etc/login.defs", "param": "PASS_MAX_DAYS",
                                         "expect": "90", "op": "le"},
           "remediate": {"action": "set_config", "value": "90", "mode": "confirm"}}
v_ld, e_ld = ex_os_logindefs._read_one({"id": "A", "privilege": "none"}, ld_rule, {})
check("openSUSE vendor 路径 /usr/etc/login.defs 兜底读取", v_ld == "99999" and e_ld == "", f"{v_ld}/{e_ld}")

ex_pwq_usr = LegacySSH({
    ("cat", "/etc/security/pwquality.conf"): (1, "", "cat: /etc/security/pwquality.conf: No such file or directory"),
    ("test", "-d", "/etc/security"): (1, "", ""),
    ("test", "-d", "/usr/etc/security"): (0, "", ""),
})
v_pwq, _ = ex_pwq_usr._read_one({"id": "A", "privilege": "none"}, pwq_rule, {})
check("/etc 目录缺失但 /usr/etc 同名目录存在 → 按缺配置可补写", v_pwq == "missing", v_pwq)

# set_config：从 vendor 文件拷贝完整底稿写入 /etc，避免新建单行 login.defs 冲掉其它默认值
class FakeWriteSSH(LegacySSH):
    def __init__(self):
        super().__init__({})
        self.files = {"/usr/etc/login.defs": "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n"}
        self.stdin = ""

    def _run(self, asset, argv, stdin_text=None, timeout=None):
        self.calls.append(list(argv))
        if argv[:2] == ["cat", "/usr/etc/login.defs"]:
            return 0, self.files["/usr/etc/login.defs"], ""
        if argv[:2] == ["cat", "/etc/login.defs"]:
            if "/etc/login.defs" in self.files:
                return 0, self.files["/etc/login.defs"], ""
            return 1, "", "cat: /etc/login.defs: No such file or directory"
        if argv and argv[0] == "tee" and stdin_text is not None:
            self.files[argv[1]] = stdin_text
            return 0, "", ""
        if argv[:2] == ["cat", "/etc/login.defs"]:
            return 0, self.files["/etc/login.defs"], ""
        if argv[:2] == ["test", "-d"]:
            return 0, "", ""
        return 0, "", ""


ex_w = FakeWriteSSH()
res_w = ex_w.apply({"id": "A", "privilege": "none"}, ld_rule, "99999")
written = ex_w.files.get("/etc/login.defs", "")
check("set_config 写入 /etc/login.defs 时以 vendor 文件为底稿",
      res_w.ok is True and "PASS_MAX_DAYS\t90" in written and "UID_MIN\t1000" in written, written)

# install_packages：无 dnf 回退 yum；suse 用 zypper
class FakePkgSSH(LegacySSH):
    pass


ex_pkg = FakePkgSSH({
    ("dnf", "install", "-y", "chrony"): (127, "", "bash: dnf: command not found\n"),
    ("yum", "install", "-y", "chrony"): (0, "Complete!", ""),
})
pkg_rule_full = {**pkg_rule, "check": {**pkg_rule["check"], "key": "chrony"}}
res_pkg = ex_pkg.apply({"id": "A", "os_family": "rhel", "privilege": "none"}, pkg_rule_full, "missing:chrony")
check("install_packages 无 dnf 时回退 yum", res_pkg.ok is True and ["yum", "install", "-y", "chrony"] in ex_pkg.calls,
      str(ex_pkg.calls))
ex_zypper = FakePkgSSH({("zypper", "--non-interactive", "install", "-y", "chrony"): (0, "done", "")})
res_z = ex_zypper.apply({"id": "A", "os_family": "suse", "privilege": "none"}, pkg_rule_full, "missing:chrony")
check("install_packages 在 suse 上用 zypper", res_z.ok is True, str(ex_zypper.calls))

# reload_service：SysV 无 systemctl 时用 service sshd reload
ex_rl = LegacySSH({**sysv_no, ("service", "sshd", "reload"): (0, "Reloading sshd: [  OK  ]", "")})
rl = ex_rl.reload_service({"id": "A", "privilege": "none"}, sshd_rule)
check("SysV reload_service 回退 service sshd reload", rl.ok is True, rl.detail)

# enable_service：SysV 用 chkconfig + service
ex_en = LegacySSH({**sysv_no, ("chkconfig", "--list", "chronyd"): (0, "chronyd\t0:off\t2:on\t3:on\t5:on\n", ""),
                   ("chkconfig", "chronyd", "on"): (0, "", ""),
                   ("service", "chronyd", "start"): (0, "Starting chronyd: [  OK  ]", "")})
en_rule = {"code": "SYS-002", "check": {"kind": "service_state", "key": "chronyd", "expect": "enabled"},
           "remediate": {"action": "enable_service", "value": "enabled", "mode": "auto"}}
res_en = ex_en.apply({"id": "A", "privilege": "none"}, en_rule, "disabled")
check("SysV enable_service 用 chkconfig on + service start",
      res_en.ok is True and ["chkconfig", "chronyd", "on"] in ex_en.calls and ["service", "chronyd", "start"] in ex_en.calls,
      str(ex_en.calls))


# 远端写文件必须发原始 LF 字节：Windows 文本模式会把 \n 翻成 \r\n，
# openSUSE 的 shadow 解析 login.defs 时会因 \r 报 cannot parse（真机踩到过）
class _RunCaptureSSH(ssh.SSHExecutor):
    def _ssh_argv(self, asset):
        return ["ssh"]


_orig_run = ssh.subprocess.run
_captured = {}


class _Proc:
    returncode = 0
    stdout = b"ok\n"
    stderr = b""


def _fake_run(cmd, **kwargs):
    _captured.update(kwargs)
    return _Proc()


try:
    ssh.subprocess.run = _fake_run
    rc, out, err = _RunCaptureSSH()._run({"id": "A", "privilege": "none"}, ["tee", "/etc/login.defs"],
                                         stdin_text="PASS_MAX_DAYS\t90\nPASS_MIN_DAYS\t0\n")
finally:
    ssh.subprocess.run = _orig_run
check("_run 传 stdin 时按 UTF-8 原始字节发送（保持 LF）",
      rc == 0 and out == "ok\n" and _captured.get("input") == b"PASS_MAX_DAYS\t90\nPASS_MIN_DAYS\t0\n"
      and not _captured.get("text"), str(_captured.get("input"))[:80])

print("== 仿真修复：op=in 取满足判定的值 ==")
from app.executors import simulate as sim  # noqa: E402

cap = []
orig_set = sim.set_state
sim.set_state = lambda aid, k, v: cap.append((aid, k, v))
try:
    in_rule = rule(code="SSH-011", kind="sshd_config", expect="INFO,VERBOSE")
    in_rule["check"].update({"key": "LogLevel", "op": "in"})
    in_rule["remediate"] = {"action": "set_sshd", "value": "VERBOSE", "mode": "auto", "rollback": "auto"}
    r_in = sim.SimulateExecutor().apply({"id": "AST-SIM"}, in_rule, "QUIET")
    check("仿真写入候选值而非集合字符串", r_in.ok and cap and cap[-1][2] == "VERBOSE", str(cap))
    check("写入值满足 in 判定", engine.compare("sshd_config", cap[-1][2], "INFO,VERBOSE", "in") is True)
    no_val = rule(code="SSH-012", kind="sshd_config", expect="200,300")
    no_val["check"].update({"key": "ClientAliveCountMax", "op": "in"})
    no_val["remediate"] = {"action": "set_sshd", "value": "", "mode": "auto", "rollback": "auto"}
    sim.SimulateExecutor().apply({"id": "AST-SIM"}, no_val, "100")
    check("无修复值时取集合首项", cap[-1][2] == "200", str(cap[-1]))
finally:
    sim.set_state = orig_set

print("== 报告结果判定 ==")
from app.services.reports import _item_result  # noqa: E402

auto_item = {"action": "auto", "skipped": False}
manual_item = {"action": "manual", "skipped": False}
check("没跑任务写未执行", _item_result({}, auto_item, None) == "未执行")
check("任务成功才算已执行", _item_result({}, auto_item, {"status": "success"}) == "已执行")
check("失败且已回滚", _item_result({}, auto_item, {"status": "failed", "rolled_back": True}).startswith("失败（已回滚）"))
check("人工项不写已执行", _item_result({}, manual_item, {"status": "success"}) == "—")

# C8：旧计划缺 not_applicable 键时不能写成 0 条
from app.services import reports as _reports_svc  # noqa: E402
_na_cell = getattr(_reports_svc, "_na_cell", None)
_na_line = getattr(_reports_svc, "_na_line", None)
check("报告不适用规则：旧计划缺 not_applicable 键写「未记录」而非 0",
      _na_cell is not None and _na_line is not None
      and _na_cell({"hostname": "h"}) == "未记录"
      and "未记录" in _na_line({"hostname": "h"}) and "旧计划" in _na_line({"hostname": "h"}),
      (_na_cell({"hostname": "h"}) if _na_cell else "missing",))
check("报告不适用规则：显式 0 条写 0 / 0 条",
      _na_cell is not None and _na_cell({"not_applicable": {"count": 0, "codes": []}}) == 0
      and _na_line({"not_applicable": {"count": 0, "codes": []}}) == "不适用于该系统族的规则：0 条。",
      _na_line({"not_applicable": {"count": 0, "codes": []}}) if _na_line else "missing")
check("报告不适用规则：N 条列出条数与编号",
      _na_cell is not None and _na_cell({"not_applicable": {"count": 2, "codes": ["FW-001", "FW-003"]}}) == 2
      and "2 条" in _na_line({"not_applicable": {"count": 2, "codes": ["FW-001", "FW-003"]}})
      and "FW-001" in _na_line({"not_applicable": {"count": 2, "codes": ["FW-001", "FW-003"]}})
      and "FW-003" in _na_line({"not_applicable": {"count": 2, "codes": ["FW-001", "FW-003"]}}),
      _na_line({"not_applicable": {"count": 2, "codes": ["FW-001", "FW-003"]}}) if _na_line else "missing")

print("== 两段式主机指纹登记 ==")
from unittest.mock import patch  # noqa: E402
from types import SimpleNamespace  # noqa: E402
import tempfile  # noqa: E402
from app.core import config  # noqa: E402

old_var = config.VAR_DIR
config.VAR_DIR = pathlib.Path(tempfile.mkdtemp(prefix="chsm-kh-"))
try:
    exk = ssh.SSHExecutor()
    exk._fingerprint = lambda kh: "SHA256:TESTFP"
    asset_k = {"id": "AST-KH", "management_ip": "10.0.0.9", "ssh_port": 22}
    with patch.object(ssh.subprocess, "run", return_value=SimpleNamespace(stdout="10.0.0.9 ssh-ed25519 AAAA\n", returncode=0)):
        r1 = exk.trust_host(asset_k)
        kh_file = exk._known_hosts(asset_k)
        check("首次扫描只返回待确认指纹不落盘", r1.get("ok") is True and r1.get("pending") is True
              and r1.get("fingerprint") == "SHA256:TESTFP" and not kh_file.exists(), str(r1))
        r2 = exk.trust_host(asset_k, confirm=True, fingerprint="SHA256:WRONG")
        check("指纹不一致拒绝登记", r2.get("ok") is False and not kh_file.exists(), str(r2))
        r3 = exk.trust_host(asset_k, confirm=True, fingerprint="SHA256:TESTFP")
        check("指纹一致才写入 known_hosts", r3.get("ok") is True and r3.get("pending") is False and kh_file.exists(), str(r3))
finally:
    config.VAR_DIR = old_var

print("== 指纹扫描顺序无关 ==")
from unittest.mock import patch  # noqa: E402

exo = ssh.SSHExecutor()
exo._fingerprint = lambda kh: __import__("hashlib").sha256(kh.read_bytes()).hexdigest()[:16]
with tempfile.TemporaryDirectory() as td:
    old_var2 = config.VAR_DIR
    try:
        config.VAR_DIR = pathlib.Path(td)
        k_ecdsa = "10.0.0.8 ecdsa-sha2-nistp256 AAAAE2VjZHNh"
        k_ed = "10.0.0.8 ssh-ed25519 AAAAC3NzaC1lZDI"
        k_rsa = "10.0.0.8 ssh-rsa AAAAB3NzaC1yc2E"
        a8 = {"id": "AST-ORD", "management_ip": "10.0.0.8", "ssh_port": 22}
        outs = [k_rsa + "\n" + k_ecdsa + "\n" + k_ed + "\n", k_ed + "\n" + k_rsa + "\n" + k_ecdsa + "\n"]
        fps = []
        for out in outs:
            with patch.object(ssh.subprocess, "run", return_value=SimpleNamespace(stdout=out, returncode=0, stderr="")):
                fps.append(exo.trust_host(a8).get("fingerprint"))
        check("两次扫描顺序不同但指纹一致", fps[0] == fps[1] and fps[0] is not None, str(fps))
        with patch.object(ssh.subprocess, "run", return_value=SimpleNamespace(stdout=outs[1], returncode=0, stderr="")):
            rr = exo.trust_host(a8, confirm=True, fingerprint=fps[0])
        check("按第一次扫描指纹确认可登记", rr.get("ok") is True and rr.get("pending") is False, str(rr))
        kh_text = exo._known_hosts(a8).read_text(encoding="utf-8")
        check("known_hosts 按键排序去重", kh_text.strip().splitlines() == sorted([k_ecdsa, k_ed, k_rsa]), kh_text)
    finally:
        config.VAR_DIR = old_var2

print("== 报告、幂等键等纯函数 ==")
from app.services import execution as exec_svc  # noqa: E402

check("幂等键按运行隔离", exec_svc._idem_key("RUN-1", "K") != exec_svc._idem_key("RUN-2", "K"))
plan2 = {"plan_id": "PL-1", "blueprint_id": "bp", "blueprint_version": "1", "rules_pack_version": "rp",
         "executor": "simulate", "simulated": True, "hosts": []}
check("执行通道纳入计划指纹",
      planner.plan_digest(plan2) != planner.plan_digest({**plan2, "simulated": False}))

print("== 漏洞特征匹配与监听端口解析 ==")
from app.services import vulnscan  # noqa: E402

check("版本解析：epoch 与 p 修订号", vulnscan.parse_version("1:8.9p1-3ubuntu0.10") == (8, 9, 0, 1),
      str(vulnscan.parse_version("1:8.9p1-3ubuntu0.10")))
check("版本解析：短版本补零", vulnscan.parse_version("0.120") == (0, 120, 0, 0))
check("版本解析：非法输入返回 None", vulnscan.parse_version("abc") is None)
entry = {"id": "CVE-T", "packages": ["openssh-server"], "gte": "8.5p1", "lt": "9.8p1"}
check("特征命中：区间内版本",
      vulnscan.match_entry(entry, {"openssh-server": "1:8.9p1-3ubuntu0.10"}) ==
      {"package": "openssh-server", "version": "1:8.9p1-3ubuntu0.10"})
check("特征不命中：已到修复版本", vulnscan.match_entry(entry, {"openssh-server": "1:9.8p1-1"}) is None)
check("特征不命中：低于受影响下界", vulnscan.match_entry(entry, {"openssh": "8.0p1"}) is None)
vdemo = {"entries": [{"id": "CVE-X", "title": "示例", "severity": "high", "packages": ["sudo"],
                      "lt": "1.9.5p2", "fixed": "1.9.5p2", "advice": "升级", "confidence": "中"}],
         "risky_ports": [{"port": 6379, "proto": "tcp", "service": "Redis", "severity": "high", "advice": "限制来源"}]}
fs = vulnscan.evaluate_facts({
    "packages": {"sudo": "1.8.23-10.el7"},
    "ports": [
        {"proto": "tcp", "addr": "0.0.0.0", "port": 6379, "exposed": True},
        {"proto": "tcp", "addr": "127.0.0.1", "port": 6379, "exposed": False},
        {"proto": "tcp", "addr": "0.0.0.0", "port": 22, "exposed": True},
    ]}, vdemo)
check("事实评估：CVE 与暴露端口各命中一项，回环监听不报",
      sorted(f["kind"] for f in fs) == ["cve", "exposure"] and len(fs) == 2, str(fs))
check("事实评估：命中项带严重级别与可信度", all(f.get("severity") == "high" and f.get("confidence") for f in fs))
ports = ssh.parse_listening_ports(
    "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
    "tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*\n"
    "tcp   LISTEN 0      128    127.0.0.1:6379     0.0.0.0:*\n"
    "tcp6  LISTEN 0      128    [::]:9200          [::]:*\n"
    "udp   UNCONN 0      0      10.0.0.5:68        0.0.0.0:*\n")
check("ss 端口解析：区分对外与回环、IPv6 去括号",
      [(p["addr"], p["port"], p["exposed"]) for p in ports] ==
      [("0.0.0.0", 22, True), ("127.0.0.1", 6379, False), ("::", 9200, True), ("10.0.0.5", 68, True)],
      str(ports))
ns = ssh.parse_listening_ports(
    "Active Internet connections (only servers)\n"
    "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
    "tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN\n")
check("netstat 端口解析", [(p["addr"], p["port"], p["exposed"]) for p in ns] == [("0.0.0.0", 23, True)],
      str(ns))
pk = ssh.parse_package_versions("curl 7.61.1-34.el8\nopenssh 8.0p1-24.el8\n\nbadline\n")
check("包版本解析", pk == {"curl": "7.61.1-34.el8", "openssh": "8.0p1-24.el8"}, str(pk))

print("== 脚本字段校验 ==")
from app.services import scripts as scripts_svc  # noqa: E402

p1 = scripts_svc.validate_script_payload({"name": " 巡检 ", "source": "content", "content": "echo hi",
                                          "shell": "bash", "timeout": 60})
check("脚本字段归一化", p1.get("name") == "巡检" and p1.get("timeout") == 60 and p1.get("shell") == "bash")
bad = False
try:
    scripts_svc.validate_script_payload({"name": "x", "source": "content", "timeout": 1})
except ApiError as exc:
    bad = exc.status == 422
check("脚本超时越界 422", bad)
bad2 = False
try:
    scripts_svc.validate_script_payload({"name": "x", "source": "content", "path": "rel.sh"})
except ApiError as exc:
    bad2 = exc.status == 422
check("相对脚本路径 422", bad2)
_f2b = next(x for x in scripts_svc.BUILTIN_SCRIPTS if x["id"] == "SCR-BUILTIN-FAIL2BAN")
check("内置 fail2ban 脚本对时钟偏差导致的 apt 时间校验失败有兜底",
      "Acquire::Check-Date=false" in _f2b["content"]
      and "Acquire::Check-Valid-Until=false" in _f2b["content"]
      and "apt-get install -y fail2ban" in _f2b["content"])
check("内置 fail2ban 脚本重启生效并打印启用验证与使用示例",
      "systemctl enable fail2ban" in _f2b["content"]
      and "systemctl restart fail2ban" in _f2b["content"]
      and "fail2ban-client set sshd unbanip" in _f2b["content"]
      and "Banned IP list:" in _f2b["content"]
      and "示例输出" in _f2b["content"])
check("内置 fail2ban 默认策略为 1 分钟内失败 10 次封禁 1 小时且放行本机",
      'MAXRETRY="${1:-10}"' in _f2b["content"]
      and 'BANTIME="${2:-1h}"' in _f2b["content"]
      and 'FINDTIME="${3:-1m}"' in _f2b["content"]
      and "findtime = ${FINDTIME}" in _f2b["content"]
      and "ignoreip = 127.0.0.1/8 ::1" in _f2b["content"]
      and "1 分钟内失败 10 次 -> 封禁 1 小时" in _f2b["content"])
check("内置 fail2ban 已安装时跳过 apt，安装遇 dpkg 锁等待重试",
      "command -v fail2ban-client" in _f2b["content"]
      and "跳过安装步骤" in _f2b["content"]
      and "占用 dpkg 锁" in _f2b["content"]
      and "sleep 5" in _f2b["content"])
check("内置 fail2ban 发行版源无包时回退官方源码安装并支持镜像地址覆盖",
      "python3 setup.py install --prefix=/usr" in _f2b["content"]
      and 'F2B_SOURCE_VERSION="${F2B_SOURCE_VERSION:-1.1.1}"' in _f2b["content"]
      and "F2B_TARBALL_URL" in _f2b["content"]
      and "codeload.github.com/fail2ban/fail2ban/tar.gz" in _f2b["content"]
      and "gzip -t" in _f2b["content"]
      and "build/fail2ban.service" in _f2b["content"])
check("内置 fail2ban 源码回退时按本机实际日志显式设置 logpath 与 polling 后端",
      "for _lp in /var/log/secure /var/log/auth.log" in _f2b["content"]
      and "logpath = ${_lp}" in _f2b["content"]
      and "backend = polling" in _f2b["content"])
check("内置 fail2ban 启动后校验 sshd jail 就绪，未就绪返回非零",
      "_F2B_READY=0" in _f2b["content"]
      and "sshd jail 未就绪" in _f2b["content"]
      and 'exit 1' in _f2b["content"])

_saved_s = (_pc.VAR_DIR, _pc.DB_PATH)
_tmp_s = pathlib.Path(tempfile.mkdtemp(prefix="chsm-builtin-"))
try:
    _pc.VAR_DIR, _pc.DB_PATH = _tmp_s, _tmp_s / "chsm.db"
    _pdb.close()
    _pdb.init_db()
    scripts_svc.ensure_builtin()
    _brow = _pdb.query_one("SELECT * FROM scripts WHERE id=?", ("SCR-BUILTIN-FAIL2BAN",))
    check("内置脚本首次播种含最新 fail2ban 内容",
          "Acquire::Check-Date=false" in (_brow or {}).get("content", ""))
    _pdb.update("scripts", "id", "SCR-BUILTIN-FAIL2BAN", {"content": "#!/bin/bash\napt-get update -y\n"})
    scripts_svc.ensure_builtin()
    _brow2 = _pdb.query_one("SELECT * FROM scripts WHERE id=?", ("SCR-BUILTIN-FAIL2BAN",))
    check("未修改过的内置脚本随版本同步修正内容",
          "Acquire::Check-Date=false" in (_brow2 or {}).get("content", ""))
    _pdb.update("scripts", "id", "SCR-BUILTIN-FAIL2BAN",
                {"content": "# custom by user\n", "updated_at": "2099-01-01 00:00:00"})
    scripts_svc.ensure_builtin()
    _brow3 = _pdb.query_one("SELECT * FROM scripts WHERE id=?", ("SCR-BUILTIN-FAIL2BAN",))
    check("用户改过的内置脚本不被覆盖", (_brow3 or {}).get("content") == "# custom by user\n",
          (_brow3 or {}).get("content"))
finally:
    _pdb.close()
    _pc.VAR_DIR, _pc.DB_PATH = _saved_s
    shutil.rmtree(_tmp_s, ignore_errors=True)

print("== 版本比较与发行版同步库 ==")
import bz2  # noqa: E402
import gzip  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import zipfile  # noqa: E402

from app.services import vulnver, vulnsync  # noqa: E402

check("dpkg 比较：修订号与 epoch",
      [vulnver.compare_dpkg("1:8.9p1-3ubuntu0.10", "1:8.9p1-3ubuntu0.12"),
       vulnver.compare_dpkg("5.4.1-0.2", "5.4.1-0.2"),
       vulnver.compare_dpkg("1.0~rc1", "1.0"),
       vulnver.compare_dpkg("2:1.0", "1:9.9")] == [-1, 0, -1, 1])
check("rpm 比较：epoch、模块流与 ~ 后缀",
      [vulnver.compare_rpm("1:3.0.1-43.el9_0", "3.0.7-24.el9"),
       vulnver.compare_rpm("1.0~rc1-1", "1.0-1"),
       vulnver.compare_rpm("8.7p1-38.el9", "8.7p1-38.el9_4"),
       vulnver.compare_rpm("0.23-19.module+el8.5", "0.23-19.el8")] == [1, -1, -1, 1])
check("apk 比较：_rc 后缀低于正式版",
      [vulnver.compare_apk("1.2.3_rc1-r0", "1.2.3-r0"),
       vulnver.compare_apk("1.2.3-r1", "1.2.3-r0")] == [-1, 1])
check("CVSS v3 基础分换算",
      vulnver.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
      and vulnver.cvss3_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") == 7.5
      and vulnver.cvss3_score("bad") is None)
osr_ = vulnver.parse_os_release('ID=ubuntu\nVERSION_ID="22.04"\nVERSION="22.04.5 LTS (Jammy)"\n')
check("os-release 解析", osr_["id"] == "ubuntu" and osr_["version_id"] == "22.04", str(osr_))
check("发行版映射：Ubuntu / CentOS→RHEL / openEuler SP / 麒麟未收录",
      [vulnver.host_target("ubuntu", "22.04", "")[:2], vulnver.host_target("centos", "7.9", "")[:2],
       vulnver.host_target("openeuler", "22.03", "22.03 (LTS-SP3)")[:2], vulnver.host_target("kylin", "V10", "")[0]]
      == [("ubuntu", "22.04"), ("rhel", "7"), ("openeuler", "22.03-SP3"), None])
check("数据源版本归一化",
      [vulnsync.norm_release("rhel", "enterprise_linux:8::baseos"), vulnsync.norm_release("openeuler", "22.03-LTS-SP3"),
       vulnsync.norm_release("opensuse", "Leap 16.0"), vulnsync.norm_release("alpine", "v3.19"),
       vulnsync.norm_release("debian", "bookworm"), vulnsync.norm_release("rhel", "rhel_eus:9.4")]
      == ["8", "22.03-SP3", "16.0", "3.19", "12", ""])
_sys, _pk, _src = ssh.parse_scan_packages(
    "@@dpkg\nopenssh-server|1:8.9p1-3ubuntu0.17|openssh|1:8.9p1-3ubuntu0.17\nbash|5.1-6ubuntu1.1||\n")
check("dpkg 包与源包解析", _sys == "dpkg" and _pk["openssh-server"] == "1:8.9p1-3ubuntu0.17"
      and _src["openssh-server"] == ["openssh", "1:8.9p1-3ubuntu0.17"]
      and _src["bash"] == ["bash", "5.1-6ubuntu1.1"], str(_src))
_sys2, _pkr, _ = ssh.parse_scan_packages("@@rpm\nopenssl (none):1.0.2k-25.el7_9\nsudo 0:1.8.23-10.el7\n")
check("rpm 包解析：补齐 epoch", _sys2 == "rpm" and _pkr["sudo"] == "0:1.8.23-10.el7"
      and _pkr["openssl"] == "0:1.0.2k-25.el7_9", str(_pkr))
_, _pka, _ = ssh.parse_scan_packages("@@apk\nmusl-1.2.4-r2\n")
check("apk 包解析", _pka.get("musl") == "1.2.4-r2", str(_pka))

print("== 未收录发行版：仓库安全通告（dnf updateinfo）==")
check("CTyunOS 未收录同步库但缺省包体系为 rpm",
      vulnver.host_target("ctyunos", "23.01", "23.01 3") == (None, "23.01", "rpm"),
      str(vulnver.host_target("ctyunos", "23.01", "23.01 3")))
_dnf_list = (
    "Last metadata expiration check: 0:00:01 ago.\n"
    "CTyunOS-SA-2026-30649 Moderate/Sec.  bzip2-1.0.8-7.ctl3.x86_64\n"
    "CTyunOS-SA-2026-30665 Important/Sec. curl-7.79.1-49.ctl3.x86_64\n"
    "CTyunOS-SA-2026-30900 Low/Sec.       coreutils-9.0-27.ctl3.x86_64\n"
    "CTyunOS-SA-2026-30450 Important/Sec. bind-libs-9.16.23-31.ctl3.x86_64\n"
    "CTyunOS-SA-2026-39999 Critical/Sec.  not-installed-1.0-1.ctl3.x86_64\n"
    "CTyunOS-SA-2026-39998 Critical/Sec.  curl-7.79.1-40.ctl3.x86_64\n"
)
_pk_dnf = {"bzip2": "0:1.0.8-5.ctl3", "curl": "0:7.79.1-48.ctl3",
           "coreutils": "0:9.0-27.ctl3", "bind-libs": "32:9.16.23-28.ctl3"}
_adv_rows = ssh.parse_dnf_advisory_list(_dnf_list, _pk_dnf)
check("dnf updateinfo list 解析：只留候选版本更高的已安装包",
      set(_adv_rows) == {"CTyunOS-SA-2026-30649", "CTyunOS-SA-2026-30665", "CTyunOS-SA-2026-30450"}
      and _adv_rows["CTyunOS-SA-2026-30649"] == [{"package": "bzip2", "version": "0:1.0.8-7.ctl3"}],
      str(_adv_rows))
check("dnf updateinfo list 解析：候选版本缺 epoch 时沿用已安装包的 epoch",
      _adv_rows["CTyunOS-SA-2026-30450"] == [{"package": "bind-libs", "version": "32:9.16.23-31.ctl3"}],
      str(_adv_rows.get("CTyunOS-SA-2026-30450")))
_dnf_info = (
    "===============================================================================\n"
    "  bzip2 security update\n"
    "===============================================================================\n"
    "  Update ID: CTyunOS-SA-2026-30649\n"
    "       Type: security\n"
    "    Updated: 2026-08-18 02:10:31\n"
    "       CVEs: CVE-2026-42250\n"
    "           : CVE-2026-42251\n"
    "Description: bzip2 contains an off-by-one error\n"
    "           : in the recover utility.\n"
    "   Severity: Critical\n"
    "\n"
    "===============================================================================\n"
    "  bind-libs security update\n"
    "===============================================================================\n"
    "  Update ID: CTyunOS-SA-2026-30450\n"
    "       Type: security\n"
    "       CVEs: CVE-2024-39689,\n"
    "           : CVE-2024-39690\n"
    "Description: bind update\n"
    "   Severity: Important\n"
)
_infos = ssh.parse_dnf_advisory_info(_dnf_info)
check("dnf updateinfo info 解析：标题、多行 CVE 与描述、严重级映射",
      set(_infos) == {"CTyunOS-SA-2026-30649", "CTyunOS-SA-2026-30450"}
      and _infos["CTyunOS-SA-2026-30649"]["title"] == "bzip2 security update"
      and _infos["CTyunOS-SA-2026-30649"]["cves"] == ["CVE-2026-42250", "CVE-2026-42251"]
      and _infos["CTyunOS-SA-2026-30649"]["description"]
      == "bzip2 contains an off-by-one error in the recover utility."
      and _infos["CTyunOS-SA-2026-30649"]["severity"] == "critical"
      and _infos["CTyunOS-SA-2026-30450"]["severity"] == "high",
      str(_infos)[:300])
_advs = ssh.parse_dnf_advisories(
    _dnf_list + "CTyunOS-SA-2026-30999 Moderate/Sec.  curl-7.79.1-53.ctl3.x86_64\n", _dnf_info, _pk_dnf)
_by_adv = {a["id"]: a for a in _advs}
check("dnf 通告合并：仅保留有适用包的通告，缺 info 时按默认中危处理并按严重级降序",
      _advs[0]["id"] == "CTyunOS-SA-2026-30649" and _advs[0]["severity"] == "critical"
      and _by_adv["CTyunOS-SA-2026-30450"]["severity"] == "high"
      and _by_adv["CTyunOS-SA-2026-30999"]["severity"] == "medium"
      and _by_adv["CTyunOS-SA-2026-30999"]["cves"] == []
      and len(_advs) == 4, str([(a["id"], a["severity"]) for a in _advs]))
_ex = ssh.SSHExecutor()
_ex._run = lambda asset, argv, stdin_text=None, timeout=None: (
    0, _dnf_list + "@@LIST_RC=0\n@@INFO_MARK\n" + _dnf_info + "@@INFO_RC=0\n", "")
_nr = _ex._collect_native_advisories({}, _pk_dnf)
check("SSH 执行器：正常读取仓库安全通告并返回解析结果",
      _nr["native_advisory_ok"] is True and _nr["native_advisory_source"] == "dnf updateinfo"
      and len(_nr["native_advisories"]) == 3 and _nr["native_advisory_error"] == "", str(_nr)[:200])
_ex._run = lambda asset, argv, stdin_text=None, timeout=None: (0, "@@NODNF\n", "")
_nr2 = _ex._collect_native_advisories({}, _pk_dnf)
check("SSH 执行器：目标机无 dnf 时明确降级原因",
      _nr2["native_advisory_ok"] is False and "未安装 dnf" in _nr2["native_advisory_error"]
      and _nr2["native_advisories"] == [], str(_nr2))
_ex._run = lambda asset, argv, stdin_text=None, timeout=None: (
    0, "@@LIST_RC=1\n@@INFO_MARK\n@@INFO_RC=1\n", "Error: no enabled repositories")
_nr3 = _ex._collect_native_advisories({}, _pk_dnf)
check("SSH 执行器：仓库元数据读取失败时返回原因而不是空结果",
      _nr3["native_advisory_ok"] is False and "读取仓库安全通告失败" in _nr3["native_advisory_error"]
      and "no enabled repositories" in _nr3["native_advisory_error"], str(_nr3))
_facts_native = {
    "packages": _pk_dnf, "pkg_source": {}, "pkg_system": "rpm",
    "os_release": {"id": "ctyunos", "version_id": "23.01", "version": "23.01 3"},
    "ports": [], "native_advisory_ok": True, "native_advisory_source": "dnf updateinfo",
    "native_advisories": _advs,
}
_fs_native = vulnscan.evaluate_facts(_facts_native, {"entries": [], "risky_ports": []})
_native_by_id = {f["id"]: f for f in _fs_native}
check("未收录 RPM 主机：按仓库通告生成命中项（CVE、严重级、修复版本、通告号）",
      _native_by_id.get("CVE-2026-42250", {}).get("package") == "bzip2"
      and _native_by_id["CVE-2026-42250"]["severity"] == "critical"
      and _native_by_id["CVE-2026-42250"]["fixed"] == "0:1.0.8-7.ctl3"
      and _native_by_id["CVE-2026-42250"]["version"] == "0:1.0.8-5.ctl3"
      and _native_by_id["CVE-2026-42250"]["advisory"] == "CTyunOS-SA-2026-30649"
      and "CTyunOS-SA-2026-30649" in _native_by_id["CVE-2026-42250"]["evidence"]
      and _native_by_id["CVE-2026-42250"]["confidence"] == "高"
      and len(_fs_native) == 6, str(sorted(_native_by_id))[:300])
_native_dedupe = vulnscan.evaluate_native({
    "packages": {"curl": "0:7.79.1-48.ctl3"},
    "native_advisories": [
        {"id": "ADV-1", "severity": "medium", "title": "old", "cves": ["CVE-2099-0001"],
         "packages": [{"package": "curl", "version": "0:7.79.1-49.ctl3"}]},
        {"id": "ADV-2", "severity": "medium", "title": "new", "cves": ["CVE-2099-0001"],
         "packages": [{"package": "curl", "version": "0:7.79.1-53.ctl3"}]},
    ]}, "CTyunOS")
check("仓库通告同一 CVE 重复出现时保留更高修复版本",
      len(_native_dedupe) == 1 and _native_dedupe[0]["fixed"] == "0:7.79.1-53.ctl3",
      str(_native_dedupe)[:200])
_sc_native = vulnscan._host_scope(_facts_native, {"meta": {}})
check("比对基线：未收录 RPM 发行版标注仓库安全通告",
      "CTyunOS 23.01" in _sc_native and "发行版仓库安全通告（dnf updateinfo）" in _sc_native, _sc_native)
_sc_err = vulnscan._host_scope(dict(_facts_native, native_advisory_ok=False,
                                    native_advisory_error="读取仓库安全通告失败：超时",
                                    native_advisories=[]), {"meta": {}})
check("比对基线：仓库安全通告不可用时说明原因并保留未收录提示",
      "已同步库未收录" in _sc_err and "读取仓库安全通告失败" in _sc_err, _sc_err)
_meta_synced = {"format": vulnsync.FORMAT,
                "distros": {"ubuntu": ["20.04", "22.04", "24.04", "26.04"], "rhel": ["8"]}}


def _u_facts(vid, ver=""):
    return {"os_release": {"id": "ubuntu", "version_id": vid, "version": ver or vid},
            "native_advisory_ok": False}


_u16 = vulnscan._host_scope(_u_facts("16.04", "16.04.7 LTS"), _meta_synced)
_u18 = vulnscan._host_scope(_u_facts("18.04", "18.04.6 LTS"), _meta_synced)
_u20 = vulnscan._host_scope(_u_facts("20.04", "20.04.6 LTS"), _meta_synced)
check("Ubuntu 16.04/18.04 明确降级为已同步库未收录，不显示发行版修复版本库",
      "已同步库未收录" in _u16 and "发行版修复版本库" not in _u16
      and "已同步库未收录" in _u18 and "发行版修复版本库" not in _u18
      and "发行版修复版本库" in _u20 and "已同步库未收录" not in _u20,
      (_u16, _u18, _u20))
_u16_nometa = vulnscan._host_scope(_u_facts("16.04", "16.04.7 LTS"), {"format": vulnsync.FORMAT})
check("无 distros 元数据时仍按同步 series 白名单降级 Ubuntu 16.04",
      "已同步库未收录" in _u16_nometa and "发行版修复版本库" not in _u16_nometa, _u16_nometa)
_syn_old = {"meta": _meta_synced,
            "index": {("ubuntu", "16.04", "openssl"): [("9.9-1", "USN-X", "high", "old", "CVE-OLD", "")]}}
_fs_u16 = vulnscan.evaluate_synced({**_u_facts("16.04", "16.04.7 LTS"),
                                    "packages": {"openssl": "1.0-1"}, "pkg_source": {}, "pkg_system": "dpkg"},
                                   _syn_old)
check("Ubuntu 16.04 不在已同步 series 白名单时不做同步库匹配",
      _fs_u16 == [], str(_fs_u16)[:120])
_stream_facts = {"os_release": {"id": "centos", "version_id": "8", "version": "8",
                                "pretty_name": "CentOS Stream 8"},
                 "native_advisory_ok": False}
_sc_stream = vulnscan._host_scope(_stream_facts, _meta_synced)
check("CentOS Stream 套用 RHEL 数据的误报/漏报风险标注在比对基线中",
      "CentOS Stream" in _sc_stream and "误报" in _sc_stream and "漏报" in _sc_stream
      and "发行版修复版本库" in _sc_stream
      and vulnver.host_target("centos", "8", "8") == ("rhel", "8", "rpm"),
      _sc_stream)
# C5/C6：同步库比对前把版本归一到同步库实际 series（Alpine 3.19.1→3.19、Ubuntu 24.04.1→24.04、Debian 12.7→12），
# 仅用于同步库匹配，不改变 host_target 映射
_srk = getattr(vulnver, "synced_release_key", None)
check("同步库 series 归一：Alpine/Ubuntu 取主次版本、Debian 取主版本、其余原样",
      _srk is not None and _srk("alpine", "3.19.1") == "3.19" and _srk("alpine", "3.19") == "3.19"
      and _srk("ubuntu", "24.04.1") == "24.04" and _srk("debian", "12.7") == "12"
      and _srk("rhel", "8") == "8" and _srk("rocky", "9") == "9",
      str([_srk("alpine", "3.19.1"), _srk("ubuntu", "24.04.1"), _srk("debian", "12.7")]) if _srk else "missing")
_meta_alpine = {"format": vulnsync.FORMAT,
                "distros": {"alpine": ["3.19"], "ubuntu": ["20.04", "22.04", "24.04", "26.04"]}}
_al_facts = {"os_release": {"id": "alpine", "version_id": "3.19.1", "version": "3.19.1"},
             "native_advisory_ok": False}
_al_syn = {"meta": _meta_alpine,
           "index": {("alpine", "3.19", "openssl"): [("3.0.14-r0", "ALPINE-1", "high", "old", "CVE-ALP-1", "")]}}
_fs_alpine = vulnscan.evaluate_synced({**_al_facts, "packages": {"openssl": "3.0.13-r0"},
                                       "pkg_source": {}, "pkg_system": "apk"}, _al_syn)
_al_scope = vulnscan._host_scope(_al_facts, _meta_alpine)
check("Alpine 3.19.1 归一为 3.19 后命中同步库且基线不再误报未收录",
      getattr(vulnver, "synced_release_supported", None) is not None
      and vulnver.synced_release_supported("alpine", "3.19.1", _meta_alpine) is True
      and len(_fs_alpine) == 1 and _fs_alpine[0]["id"] == "CVE-ALP-1"
      and "发行版修复版本库" in _al_scope and "未收录" not in _al_scope
      and vulnver.host_target("alpine", "3.19.1") == ("alpine", "3.19.1", "apk"),
      (_al_scope, str(_fs_alpine)[:120]))
check("SUPPORTED_SERIES 与 vulnsync.UBUNTU_SERIES 绑定一致",
      tuple(vulnver.SUPPORTED_SERIES.get("ubuntu") or ()) == tuple(v for _, v in vulnsync.UBUNTU_SERIES),
      str(vulnver.SUPPORTED_SERIES.get("ubuntu")))
# C11：CentOS Stream 标记取 NAME；version_id 为空时 scope 也带风险提示
_osr_name = vulnver.parse_os_release('ID=centos\nNAME="CentOS Stream"\n')
check("os-release 解析保留 NAME，CentOS Stream 仅凭 NAME 也触发风险提示",
      _osr_name.get("name") == "CentOS Stream"
      and bool(vulnver.centos_stream_risk({"id": "centos", "name": "CentOS Stream", "version_id": "",
                                           "pretty_name": "", "version": ""}, "rhel")),
      str(_osr_name))
_stream_empty_ver = {"os_release": {"id": "centos", "name": "CentOS Stream", "version_id": "",
                                    "pretty_name": "", "version": ""},
                     "native_advisory_ok": False}
_sc_stream_empty = vulnscan._host_scope(_stream_empty_ver, _meta_synced)
check("CentOS Stream 版本号缺失（走未收录分支）时 scope 仍含风险提示",
      "未收录" in _sc_stream_empty and "风险提示" in _sc_stream_empty and "CentOS Stream" in _sc_stream_empty,
      _sc_stream_empty)
_appjs_n = (ROOT / "frontend/assets/app.js").read_text(encoding="utf-8")
check("前端：仓库安全通告无命中提示与底部说明覆盖未收录 RPM 发行版",
      "未发现适用的仓库安全通告" in _appjs_n and "改读目标机仓库安全通告" in _appjs_n)
# 通告描述清洗：CTyunOS 仓库元数据偶见 Python 列表字面量（含字面 \n 与转发邮件头）
from app.services import advisory_text  # noqa: E402
_list_desc = (
    "['-------- Forwarded Message --------', 'Date: Tue, 26 May 2026 14:29:50 +0200', "
    "'Release Announcements\\n--------------------\\n\\nThis is a security release in order to "
    "address the following defects:\\n\\no CVE-2026-3012:   auto-enrolment GPO installing CA "
    "certificate over http', 'Changes\\n-------\\n\\no  Douglas Bagnall']"
)
_dnf_info2 = (
    "===============================================================================\n"
    "  samba security update\n"
    "===============================================================================\n"
    "  Update ID: CTyunOS-SA-2026-30615\n"
    "       CVEs: CVE-2026-3012\n"
    "       CVEs: CVE-2026-3238\n"
    "Description: " + _list_desc + "\n"
    "   Severity: Critical\n"
)
_info2 = ssh.parse_dnf_advisory_info(_dnf_info2)["CTyunOS-SA-2026-30615"]
check("通告描述清洗：列表字面量还原为可读文本并去掉邮件头/变更日志",
      _info2["description"].startswith("This is a security release")
      and "auto-enrolment GPO" in _info2["description"]
      and "Forwarded Message" not in _info2["description"]
      and "\\n" not in _info2["description"] and "['" not in _info2["description"]
      and "Douglas" not in _info2["description"], _info2["description"][:200])
_trunc_desc = "['-------- Forwarded Message --------', 'Date: Tue, 26 May 2026 14:29:50 +0200', 'Hi, I would like to disclose CVE-2026-36849, a denial of service vulnerability in libtiff. An issue in libtiff v4.7.1 all"
_clean_trunc = advisory_text.clean_advisory_text(_trunc_desc, limit=150)
check("通告描述清洗：历史记录中被截断的列表字面量也能提取可读文本",
      _clean_trunc.startswith("Hi, I would like to disclose CVE-2026-36849")
      and "['" not in _clean_trunc and "Forwarded Message" not in _clean_trunc, _clean_trunc[:120])
check("通告描述清洗：普通文本中的字面 \\n 转义被还原为空格，超长截断带省略号",
      advisory_text.clean_advisory_text("line1\\nline2\\tline3", limit=12) == "line1 line2…",
      advisory_text.clean_advisory_text("line1\\nline2\\tline3", limit=12))
_old_scan = {"hosts": [{"findings": [
    {"advisory": "CTyunOS-SA-2026-30615", "title": _trunc_desc[:150],
     "note": "依据 CTyunOS 官方安全通告 CTyunOS-SA-2026-30615（dnf updateinfo）；rpm 版本语义。 " + _trunc_desc[:200]},
    {"advisory": "CTyunOS-SA-2026-30615", "title": "['-------- Forwarded Message --------', 'Date: Tue, 26 May 2026 14:29:50 +0200', 'Release Annou…",
     "note": ""},
    {"advisory": "", "title": "常规条目不受影响", "note": ""},
]}]}
_san = vulnscan._sanitize_scan_payload(_old_scan)["hosts"][0]["findings"]
check("历史扫描结果读取清洗：旧列表字面量标题被还原，碎片标题退回通告说明，非仓库条目不动",
      _san[0]["title"].startswith("Hi, I would like") and "['" not in _san[0]["title"]
      and "['" not in _san[0]["note"]
      and "CTyunOS-SA-2026-30615" in _san[1]["title"] and "['" not in _san[1]["title"]
      and _san[2]["title"] == "常规条目不受影响", str(_san)[:300])
_appcss_n = (ROOT / "frontend/assets/style.css").read_text(encoding="utf-8")
check("前端：漏洞汇总条文本包在独立块内，避免 flex 把整句拆成多列",
      '<div class="vuln-host-summary-text">本机共' in _appjs_n
      and ".vuln-host-summary-text" in _appcss_n)

_buf = pathlib.Path(tempfile.mkdtemp(prefix="chsm-vulnunit-"))
_zip = _buf / "rocky.zip"
with zipfile.ZipFile(_zip, "w") as _zf:
    _zf.writestr("T1.json", json.dumps({
        "id": "RLSA-TEST:1", "summary": "Important: openssl security update",
        "upstream": ["CVE-2099-0001", "CVE-2099-0002"],
        "affected": [{"package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.5.10-1.el9_9"}]}]}],
    }))
    _zf.writestr("T2.json", json.dumps({
        "id": "RLSA-TEST:2", "summary": "Moderate: openssl bugfix", "upstream": [],
        "affected": [{"package": {"name": "openssl", "ecosystem": "Rocky Linux:9"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1:3.5.11-1.el9"}]}]}],
    }))
_rows = vulnsync.osv_zip_records(_zip, vulnsync.OSV_SOURCES["rocky"])
check("OSV 转换：按通告聚合 CVE、无 CVE 的 bugfix 跳过",
      list(_rows.keys()) == [("9", "openssl", "1:3.5.10-1.el9_9", "RLSA-TEST:1")]
      and _rows[("9", "openssl", "1:3.5.10-1.el9_9", "RLSA-TEST:1")][0] == "high"
      and _rows[("9", "openssl", "1:3.5.10-1.el9_9", "RLSA-TEST:1")][3] == "CVE-2099-0001,CVE-2099-0002",
      str(_rows)[:240])

_oval_xml = (
    '<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" '
    'xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">'
    '<definitions>'
    '<definition id="d1" class="vulnerability"><metadata>'
    '<title>CVE-2099-0003 on Ubuntu 22.04 LTS (jammy) - high</title>'
    '<reference source="CVE" ref_id="CVE-2099-0003"/><description>openssl test issue</description>'
    '<advisory><severity>High</severity></advisory></metadata>'
    '<criteria><criterion test_ref="t1"/></criteria></definition>'
    '<definition id="d2" class="vulnerability"><metadata>'
    '<title>CVE-2099-0004 on Ubuntu 22.04 LTS (jammy) - low</title>'
    '<reference source="CVE" ref_id="CVE-2099-0004"/><description>no fix yet</description></metadata>'
    '<criteria><criterion test_ref="t2"/></criteria></definition></definitions>'
    '<tests>'
    '<linux-def:dpkginfo_test id="t1" check="at least one"><linux-def:object object_ref="o1"/>'
    '<linux-def:state state_ref="s1"/></linux-def:dpkginfo_test>'
    '<linux-def:dpkginfo_test id="t2" check="at least one"><linux-def:object object_ref="o2"/>'
    '</linux-def:dpkginfo_test></tests>'
    '<objects>'
    '<linux-def:dpkginfo_object id="o1"><linux-def:name>libssl3</linux-def:name></linux-def:dpkginfo_object>'
    '<linux-def:dpkginfo_object id="o2"><linux-def:name>curl</linux-def:name></linux-def:dpkginfo_object>'
    '</objects>'
    '<states><linux-def:dpkginfo_state id="s1">'
    '<linux-def:evr operation="less than" datatype="debian_evr_string">3.0.2-0ubuntu1.15</linux-def:evr>'
    '</linux-def:dpkginfo_state></states></oval_definitions>'
).encode("utf-8")
_oval_path = _buf / "ubuntu-jammy.oval.xml.bz2"
_oval_path.write_bytes(bz2.compress(_oval_xml))
_oval_rows = vulnsync.ubuntu_oval_records(_oval_path, "jammy", "22.04")
check("Ubuntu OVAL 转换：仅收录带修复版本的定义",
      list(_oval_rows.keys()) == [("22.04", "libssl3", "3.0.2-0ubuntu1.15", "CVE-2099-0003")]
      and _oval_rows[("22.04", "libssl3", "3.0.2-0ubuntu1.15", "CVE-2099-0003")][0] == "high",
      str(_oval_rows)[:200])

from app.core import config as _cfg  # noqa: E402

_saved_var = _cfg.VAR_DIR
_tmpvar = pathlib.Path(tempfile.mkdtemp(prefix="chsm-vulnsync-"))
_cfg.VAR_DIR = _tmpvar
try:
    _store = {("rocky", "9", "openssl", "1:3.5.10-1.el9_9", "RLSA-TEST:1"):
              ["high", "openssl security update", "https://osv.dev/vulnerability/RLSA-TEST%3A1", "CVE-2099-0001,CVE-2099-0002"]}
    vulnsync._write_db(_store, {"rocky": {"ok": True, "records": 1}}, _tmpvar / "vuln" / "vuln-db.jsonl.gz")
    vulnscan._SYNC_CACHE.update({"key": None, "data": None})
    _syn = vulnscan.load_synced_db()
    _vdb_demo = {"entries": [{"id": "CVE-OLD", "packages": ["openssl"], "lt": "99"}], "risky_ports": []}
    _facts = {"packages": {"openssl": "1:3.5.9-1.el9_9"}, "pkg_source": {}, "pkg_system": "rpm",
              "os_release": {"id": "rocky", "version_id": "9.4", "version": "9.4"}, "ports": []}
    _fs = vulnscan.evaluate_facts(_facts, _vdb_demo, _syn)
    check("同步库：按发行版修复版本比对并命中",
          _syn["meta"]["records"] == 1 and len(_fs) == 2
          and {f["id"] for f in _fs} == {"CVE-2099-0001", "CVE-2099-0002"}
          and all(f["fixed"] == "1:3.5.10-1.el9_9" and f["confidence"] == "高" for f in _fs),
          str(_fs)[:200])
    _fs2 = vulnscan.evaluate_facts(dict(_facts, packages={"openssl": "1:3.5.10-1.el9_9"}), _vdb_demo, _syn)
    check("同步库：已到修复版本不命中，内置基础规则不参与", _fs2 == [], str(_fs2)[:200])
    _fs3 = vulnscan.evaluate_facts(dict(_facts, os_release={"id": "kylin", "version_id": "V10", "version": ""}),
                                   _vdb_demo, _syn)
    check("同步库：未收录发行版不匹配", _fs3 == [], str(_fs3)[:200])
    _orig_lsd = vulnscan.load_synced_db
    vulnscan.load_synced_db = lambda: (_ for _ in ()).throw(AssertionError("db_info 不应构建全量索引"))
    try:
        _meta_info = vulnscan.db_info()
    finally:
        vulnscan.load_synced_db = _orig_lsd
    check("漏洞库信息接口只读元数据，不构建全量比对索引（避免首次打开页面卡顿）",
          _meta_info["mode"] == "synced" and _meta_info["synced"]["records"] == 1
          and _meta_info["synced"]["size_bytes"] > 0, str(_meta_info)[:200])
    _appjs_v = (ROOT / "frontend/assets/app.js").read_text(encoding="utf-8")
    check("漏洞结果按软件包归并展示：含建议升级版本、参考命令与展开明细",
          "function vulnGroupFindings" in _appjs_v and "按软件包归并为" in _appjs_v
          and "建议升级至" in _appjs_v and "toggleAllVulnPkgs" in _appjs_v)
finally:
    _cfg.VAR_DIR = _saved_var
    vulnscan._SYNC_CACHE.update({"key": None, "data": None})
    shutil.rmtree(_tmpvar, ignore_errors=True)
    shutil.rmtree(_buf, ignore_errors=True)

print("== 单管理员与首次初始化 ==")
from app.core import config as _cfg2  # noqa: E402
from app.core import db as _db2  # noqa: E402

check("角色仅保留管理员", set(auth.ROLE_PERMS) == {"admin"} and set(auth.ROLE_LABEL) == {"admin"})
check("默认执行通道为 SSH 真实执行", _cfg2.EXECUTOR == "ssh", _cfg2.EXECUTOR)
check("旧版 ops/viewer 角色已移除", "ops" not in auth.ROLE_PERMS and "viewer" not in auth.ROLE_PERMS)
check("管理员拥有全部功能权限",
      {"asset.read", "asset.write", "order.write", "task.run", "task.stop", "report.read",
       "audit.read", "system.admin", "user.admin", "rule.write"} <= auth.ROLE_PERMS["admin"])
_m7 = dict(_db2.MIGRATIONS).get(7, [])
check("迁移 v7 清理非 admin 账号与旧会话",
      any("DELETE FROM users WHERE username <> 'admin'" in x for x in _m7)
      and any("DELETE FROM sessions" in x for x in _m7), _m7)

_saved_cfg = (_cfg2.VAR_DIR, _cfg2.DB_PATH, _cfg2.ADMIN_PASSWORD)
_tmp_a = pathlib.Path(tempfile.mkdtemp(prefix="chsm-admin-fixed-"))
_tmp_b = pathlib.Path(tempfile.mkdtemp(prefix="chsm-admin-rand-"))
try:
    # 1) 指定初始口令：只建 admin，不写口令文件；顺带验证迁移 v7 清理旧演示账号
    _cfg2.VAR_DIR, _cfg2.DB_PATH, _cfg2.ADMIN_PASSWORD = _tmp_a, _tmp_a / "chsm.db", "Admin@12345"
    _db2.close()
    _db2.init_db()
    _created = auth.bootstrap_users()
    _rows = _db2.query("SELECT username, role FROM users ORDER BY username")
    check("首次启动只创建 admin 一个管理员",
          _created["created"] == ["admin"] and _rows == [{"username": "admin", "role": "admin"}], _rows)
    _login = auth.login("admin", "Admin@12345")
    check("管理员可用指定初始口令登录",
          _login["user"]["role"] == "admin" and "system.admin" in _login["user"]["permissions"])
    check("指定初始口令时不写 initial-admin.txt", not (_tmp_a / "initial-admin.txt").exists())
    _db2.insert("users", {"id": "U-OLD-OPS", "username": "zhangwei", "display": "张伟（操作员）",
                          "role": "ops", "password_hash": "x", "created_at": _db2.utcnow()})
    _db2.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at) VALUES ('h1','U-OLD-OPS','c',?,?)",
                 (_db2.utcnow(), _db2.utcnow()))
    for _stmt in _m7:
        _db2.execute(_stmt)
    _after = _db2.query("SELECT username, role FROM users")
    check("迁移 v7 清理旧演示账号并保留 admin",
          _after == [{"username": "admin", "role": "admin"}]
          and _db2.query_one("SELECT COUNT(*) AS n FROM sessions WHERE user_id='U-OLD-OPS'")["n"] == 0, _after)

    # 2) 未指定口令：使用内置默认初始口令，可直接登录，且不落任何口令文件
    _cfg2.VAR_DIR, _cfg2.DB_PATH, _cfg2.ADMIN_PASSWORD = _tmp_b, _tmp_b / "chsm.db", _cfg2.DEFAULT_ADMIN_PASSWORD
    _db2.close()
    _db2.init_db()
    _created2 = auth.bootstrap_users()
    _pw_file = _tmp_b / "initial-admin.txt"
    check("未指定口令时使用内置默认初始口令且不写口令文件",
          _created2["created"] == ["admin"] and not _pw_file.exists()
          and len(_cfg2.DEFAULT_ADMIN_PASSWORD) >= 8, _cfg2.DEFAULT_ADMIN_PASSWORD)
    _login2 = auth.login("admin", _cfg2.DEFAULT_ADMIN_PASSWORD)
    check("内置默认初始口令可登录", _login2["user"]["username"] == "admin")
finally:
    _db2.close()
    _cfg2.VAR_DIR, _cfg2.DB_PATH, _cfg2.ADMIN_PASSWORD = _saved_cfg
    shutil.rmtree(_tmp_a, ignore_errors=True)
    shutil.rmtree(_tmp_b, ignore_errors=True)

# 同版本规则包删减规则后，数据库快照必须同步删除旧规则（不能在体检/列表里残留）
_saved_cfg3 = (_cfg2.VAR_DIR, _cfg2.DB_PATH)
_tmp_c = pathlib.Path(tempfile.mkdtemp(prefix="chsm-pack-sync-"))
try:
    _cfg2.VAR_DIR, _cfg2.DB_PATH = _tmp_c, _tmp_c / "chsm.db"
    _db2.close()
    _db2.init_db()
    _active_ver = sorted(p["pack_version"] for p in engine.load_pack_files(force=True))[-1]
    engine.sync_packs(force=True)
    _db2.insert("rule_pack_rules", {"pack_version": _active_ver, "code": "MNT-001",
                                    "payload": json.dumps({"code": "MNT-001"})})
    engine._PACK_CACHE.clear()
    engine.sync_packs(force=False)
    _codes = {r["code"] for r in engine.pack_rules(_active_ver)}
    check("规则包删减规则后旧快照同步清理（无 MNT-001 残留）",
          "MNT-001" not in _codes and len(_codes) == len(engine.load_pack_files(force=True)[-1]["rules"]), len(_codes))
finally:
    _db2.close()
    _cfg2.VAR_DIR, _cfg2.DB_PATH = _saved_cfg3
    shutil.rmtree(_tmp_c, ignore_errors=True)

print("== 天翼云云主机识别与云侧只读检查 ==")
from app.services import ctyun  # noqa: E402

check("天翼云资源池列表 48 个且 ID 唯一", len(ctyun.REGIONS) == 48 and len(ctyun.REGION_IDS) == 48)
_h = ctyun.sign_headers("ak-test", "sk-test", "GET", {"regionID": "r1", "pageNo": 1}, None)
check("EOP 签名头包含 AK 与签名",
      _h["Eop-Authorization"].startswith("ak-test Headers=ctyun-eop-request-id;eop-date Signature=")
      and _h["Eop-date"].endswith("Z") and len(_h["ctyun-eop-request-id"]) == 36, str(_h))
check("EOP 签名相同输入同查询串时签名稳定（同一秒内）",
      ctyun.sign_headers("ak", "sk", "GET", {"a": "1", "b": "2"}, None)["Eop-date"]
      == ctyun.sign_headers("ak", "sk", "GET", {"b": "2", "a": "1"}, None)["Eop-date"])

def _sg(rules):
    return {"id": "sg-t", "securityGroupName": "测试组", "vpcID": "vpc-t", "vpcName": "vpc-test",
            "securityGroupRuleList": rules}

def _r(**kw):
    d = {"direction": "ingress", "action": "accept", "protocol": "TCP", "range": "22",
         "destCidrIp": "0.0.0.0/0", "remoteSecurityGroupID": "", "prefixListID": "", "id": "sgr-1"}
    d.update(kw)
    return d

a = ctyun.analyze_security_group(_sg([_r()]), "r1", "华东1")
check("安全组：入方向 TCP 22 对 0.0.0.0/0 放行判不合规",
      a["compliant"] is False and a["violations"] and "22(SSH)" in a["violations"][0]["reasons"][0], str(a["violations"]))
check("安全组：入方向 3389 对 ::/0 放行判不合规",
      ctyun.analyze_security_group(_sg([_r(range="3389", destCidrIp="::/0")]))["compliant"] is False)
check("安全组：仅出方向放行不算违规",
      ctyun.analyze_security_group(_sg([_r(direction="egress")]))["compliant"] is True)
check("安全组：22 仅对指定 IP 放行合规",
      ctyun.analyze_security_group(_sg([_r(destCidrIp="218.64.25.220/32")]))["compliant"] is True)
check("安全组：drop 规则不算违规",
      ctyun.analyze_security_group(_sg([_r(action="drop", protocol="ANY", range="1-65535")]))["compliant"] is True)
check("安全组：ANY 1-65535 对 0.0.0.0/0 全端口放行判不合规",
      ctyun.analyze_security_group(_sg([_r(protocol="ANY", range="1-65535")]))["compliant"] is False)
check("安全组：ANY 1-65535 对平台内网放行段不误报（100.89.0.0/16 / 198.19.128.0/20）",
      ctyun.analyze_security_group(_sg([_r(protocol="ANY", range="1-65535", destCidrIp="100.89.0.0/16"),
                                       _r(protocol="ANY", range="1-65535", destCidrIp="198.19.128.0/20"),
                                       _r(protocol="ANY", range="1-65535", destCidrIp="100::7:0:0:c613:8000/116")]))["compliant"] is True)
check("安全组：ANY 1-65535 对普通内网网段全放行判不合规（未最小化）",
      ctyun.analyze_security_group(_sg([_r(protocol="ANY", range="1-65535", destCidrIp="10.0.4.0/24")]))["compliant"] is False)
check("安全组：3306 对公网放行判不合规",
      ctyun.analyze_security_group(_sg([_r(range="3306")]))["compliant"] is False)
check("安全组：80/443 对公网放行属正常业务，不算违规",
      ctyun.analyze_security_group(_sg([_r(range="80"), _r(range="443", id="sgr-2")]))["compliant"] is True)

v_sub = ctyun._vpc_summary({"vpcID": "vpc-a", "name": "vpc-a", "CIDR": "10.0.0.0/8"}, [
    {"subnetID": "sub-1", "name": "sub-1", "CIDR": "10.0.0.0/24"}], "r1", "华东1")
v_eq = ctyun._vpc_summary({"vpcID": "vpc-c", "name": "vpc-c", "CIDR": "10.0.0.0/24"}, [
    {"subnetID": "sub-1", "name": "sub-1", "CIDR": "10.0.0.0/24"}], "r1", "华东1")
v_none = ctyun._vpc_summary({"vpcID": "vpc-d", "name": "vpc-d", "CIDR": "10.2.0.0/16"}, [], "r1", "华东1")
v2 = ctyun._vpc_summary({"vpcID": "vpc-b", "name": "vpc-b", "CIDR": "192.168.0.0/16"}, [
    {"subnetID": "sub-1", "name": "sub-1", "CIDR": "192.168.1.0/25"},
    {"subnetID": "sub-2", "name": "sub-2", "CIDR": "192.168.2.0/25"}], "r1", "华东1")
check("VPC 单子网为 VPC 真子集判合规；单子网与 VPC 全等或无子网判不合规；>=2 合规",
      v_sub["compliant"] is True and v_sub["expandable"] is True and "真子集" in v_sub["summary"]
      and v_eq["compliant"] is False and v_eq["expandable"] is False and "全等" in v_eq["summary"]
      and v_none["compliant"] is False and v_none["subnet_count"] == 0
      and v2["compliant"] is True and v2["subnet_count"] == 2)
_c1 = {"linked": True, "region_name": "华东1", "vpc": v_eq, "security_groups": [a], "missing_security_group_ids": []}
_c2 = {"linked": True, "region_name": "华东1", "vpc": v2,
       "security_groups": [ctyun.analyze_security_group(_sg([_r(destCidrIp="218.64.25.220/32")]))],
       "missing_security_group_ids": []}
_c3 = {"linked": True, "region_name": "华东1", "vpc": v_sub, "security_groups": [], "missing_security_group_ids": []}
_cloud_rule = next(r for r in new_pack["rules"] if r["code"] == "CLOUD-001")
_cloud_sg_rule = next(r for r in new_pack["rules"] if r["code"] == "CLOUD-002")
check("VPC 规则值格式与判定：单子网与 VPC 全等不合规、单子网为真子集合规、2 个子网合规",
      ctyun.cloud_vpc_value(_c1).startswith("noncompliant|")
      and engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value(_c1))["status"] == "noncompliant"
      and ctyun.cloud_vpc_value(_c3).startswith("compliant|")
      and engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value(_c3))["status"] == "compliant"
      and engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value(_c2))["status"] == "compliant")
check("安全组规则值格式与判定：不合规列出安全组与规则，合规通过",
      ctyun.cloud_security_group_value(_c1).startswith("noncompliant|")
      and "22(SSH)" in ctyun.cloud_security_group_value(_c1)
      and engine.evaluate(_cloud_sg_rule, ctyun.cloud_security_group_value(_c1))["status"] == "noncompliant"
      and ctyun.cloud_security_group_value(_c2).startswith("compliant|")
      and engine.evaluate(_cloud_sg_rule, ctyun.cloud_security_group_value(_c2))["status"] == "compliant")
_sg_missing = {"linked": True, "security_groups": [], "missing_security_group_ids": ["sg-gone"]}
check("关联的安全组在云侧不存在时判不合规（不当作合规）",
      ctyun.cloud_security_group_value(_sg_missing).startswith("noncompliant|")
      and "sg-gone" in ctyun.cloud_security_group_value(_sg_missing)
      and engine.evaluate(_cloud_sg_rule, ctyun.cloud_security_group_value(_sg_missing))["status"] == "noncompliant")
check("非云主机（未关联）云检查项判不适用视为合规，显示不适用文案",
      ctyun.cloud_vpc_value({"linked": False}).startswith("not-cloud|")
      and engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value({"linked": False}))["status"] == "compliant"
      and "不适用" in engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value({"linked": False}))["current"]
      and "不适用" in engine.evaluate(_cloud_sg_rule, "not-cloud|未关联天翼云主机，不适用")["current"])
check("云检查项 current 去掉判定头，不向用户暴露竖线编码",
      "|" not in engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value(_c1))["current"]
      and "共 1 个子网" in engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value(_c1))["current"]
      and "全等" in engine.evaluate(_cloud_rule, ctyun.cloud_vpc_value(_c1))["current"])
check("仿真模式云检查项初始化为不适用，不伪造云上合规结论",
      engine.initial_value(_cloud_rule, {"id": "AST-1"}).startswith("not-cloud|"))
check("云规则在规则包中为只读 check 模式且属于 L1/L2",
      _cloud_rule["check"]["kind"] == "cloud_vpc_subnet" and _cloud_sg_rule["check"]["kind"] == "cloud_security_group"
      and (_cloud_rule.get("remediate") or {}).get("mode") == "check"
      and (_cloud_sg_rule.get("remediate") or {}).get("mode") == "check"
      and "chsm-hsb#L1" in _cloud_rule["standards"] and "chsm-hsb#L1" in _cloud_sg_rule["standards"])
_inst = ctyun._normalize_instance({
    "instanceID": "ecs-1", "instanceName": "ecs-1", "displayName": "web-01", "privateIP": "10.0.0.5",
    "fixedIPList": ["10.0.0.5"], "floatingIP": "1.2.3.4", "vpcID": "vpc-a", "vpcName": "vpc-a",
    "subnetIDList": ["sub-1"], "secGroupList": [{"securityGroupID": "sg-t", "securityGroupName": "测试组"}],
    "instanceStatus": "RUNNING",
}, "华东1", "r1")
check("云主机实例解析：IP/VPC/子网/安全组",
      _inst["instance_name"] == "web-01" and "10.0.0.5" in _inst["ips"] and "1.2.3.4" in _inst["ips"]
      and _inst["vpc_id"] == "vpc-a" and _inst["subnet_ids"] == ["sub-1"]
      and _inst["security_groups"][0]["id"] == "sg-t", str(_inst))
_m, _note = ctyun._match_instance({"management_ip": "1.2.3.4", "business_ip": ""}, [_inst])
check("云主机按管理 IP/业务 IP 匹配实例", _m is not None and _m["instance_id"] == "ecs-1" and "IP 匹配" in _note, _note)
_m2, _ = ctyun._match_instance({"management_ip": "9.9.9.9", "cloud_instance_id": "ecs-1"}, [_inst])
check("云主机按已关联实例 ID 匹配", _m2 is not None and _m2["instance_id"] == "ecs-1")
check("无匹配实例返回 None", ctyun._match_instance({"management_ip": "9.9.9.9"}, [_inst])[0] is None)

# 未匹配到已有资产的云主机：识别时自动导入主机列表（只读，不改云上资源），重复识别不重复导入
_saved_ci = (_pc.VAR_DIR, _pc.DB_PATH)
_tmp_ci = pathlib.Path(tempfile.mkdtemp(prefix="chsm-cloud-import-"))
try:
    _pc.VAR_DIR, _pc.DB_PATH = _tmp_ci, _tmp_ci / "chsm.db"
    _pdb.close()
    _pdb.init_db()
    _orig_fetch = ctyun.fetch_instances
    ctyun.fetch_instances = lambda region_ids=None: {"instances": [_inst], "region_count": 1, "errors": []}
    try:
        _sr = ctyun.sync_hosts("tester", {})
        _crow = _pdb.query("SELECT * FROM assets WHERE deleted_at IS NULL")
        check("未匹配云主机自动导入主机列表（公网 IP 作管理 IP、私网 IP 作业务 IP）",
              _sr["imported_count"] == 1 and len(_crow) == 1
              and _crow[0]["cloud_instance_id"] == "ecs-1" and _crow[0]["management_ip"] == "1.2.3.4"
              and _crow[0]["business_ip"] == "10.0.0.5" and _crow[0]["os_family"] == "other"
              and _crow[0]["compat"] == "pending" and "云主机" in (_crow[0]["tags"] or ""), str(_sr)[:300])
        check("自动导入云主机环境不设默认（待补充）",
              _crow[0]["environment"] == "" and assets_svc.get_asset(_crow[0]["id"])["environment_label"] == "待补充")
        from app.services import orders as _orders_svc
        try:
            _orders_svc.check(_crow[0]["id"], {"username": "admin", "display": "平台管理员", "role": "admin"})
            _blocked = False
            _berr = ""
        except ApiError as _bexc:
            _blocked = True
            _berr = _bexc.message
        check("环境待补充时后端拒绝体检", _blocked and "环境待补充" in _berr, _berr)
        _sr2 = ctyun.sync_hosts("tester", {})
        _crow2 = _pdb.query("SELECT * FROM assets WHERE deleted_at IS NULL")
        check("再次识别不重复导入并按实例 ID 关联已有资产",
              _sr2["imported_count"] == 0 and _sr2["matched_count"] == 1 and len(_crow2) == 1
              and "实例 ID 匹配" in _sr2["matched"][0]["match"], str(_sr2)[:200])
        _sr3 = ctyun.sync_hosts("tester", {"import_unmatched": False})
        check("import_unmatched=false 时仅匹配不导入", _sr3["imported_count"] == 0 and _sr3["matched_count"] == 1)
        _orig_cac = ctyun.cloud_asset_context
        try:
            ctyun.cloud_asset_context = lambda asset: {
                "linked": True, "region_id": "r1", "region_name": "华东1", "instance_id": "ecs-1",
                "instance_name": "web-01", "vpc": v_eq, "security_groups": [a], "missing_security_group_ids": []}
            _ca_bad = ctyun.asset_cloud_check(_crow2[0]["id"])
            ctyun.cloud_asset_context = lambda asset: {
                "linked": True, "region_id": "r1", "region_name": "华东1", "instance_id": "ecs-1",
                "instance_name": "web-01", "vpc": v_sub, "security_groups": _c2["security_groups"],
                "missing_security_group_ids": []}
            _ca_good = ctyun.asset_cloud_check(_crow2[0]["id"])
            ctyun.cloud_asset_context = lambda asset: {"linked": False}
            _ca_none = ctyun.asset_cloud_check(_crow2[0]["id"])
        finally:
            ctyun.cloud_asset_context = _orig_cac
        check("主机云侧只读检查：按当前主机实际 VPC/安全组给出合规与不合规明细",
              _ca_bad["linked"] is True and _ca_bad["vpc_check"]["compliant"] is False
              and "全等" in _ca_bad["vpc_check"]["summary"] and "不符合要求" in _ca_bad["vpc_check"]["summary"]
              and _ca_bad["sg_check"]["compliant"] is False
              and "1/1 个安全组" in _ca_bad["sg_check"]["summary"]
              and "22(SSH)" in _ca_bad["sg_check"]["value"]
              and _ca_good["vpc_check"]["compliant"] is True and "真子集" in _ca_good["vpc_check"]["summary"]
              and "符合" in _ca_good["vpc_check"]["summary"]
              and _ca_good["sg_check"]["compliant"] is True and "符合" in _ca_good["sg_check"]["summary"]
              and _ca_none["linked"] is False and "不适用" in _ca_none["message"], str(_ca_bad)[:300])
        _pdb.insert("assets", {"id": "AST-CONFLICT", "hostname": "other", "management_ip": "1.2.3.4", "provider": "other",
                               "environment": "delivery", "os_family": "other", "os_name": "x", "os_version": "1",
                               "arch": "x86_64", "access_type": "ssh", "ssh_port": 22, "status": "unknown",
                               "compat": "pending", "lifecycle": "supported", "sim_profile": "typical", "tags": [],
                               "created_at": _pdb.utcnow(), "updated_at": _pdb.utcnow()})
        _aid, _reason = ctyun._import_cloud_instance(_inst, "tester")
        check("管理 IP 已被其它主机占用时跳过导入并说明原因", _aid is None and "占用" in _reason, _reason)
    finally:
        ctyun.fetch_instances = _orig_fetch
finally:
    _pdb.close()
    _pc.VAR_DIR, _pc.DB_PATH = _saved_ci
    shutil.rmtree(_tmp_ci, ignore_errors=True)

print("== 编辑主机：与新增主机一致的连接参数与口令回填 ==")
from app.core import vault  # noqa: E402
_saved_ed = (_pc.VAR_DIR, _pc.DB_PATH)
_tmp_ed = pathlib.Path(tempfile.mkdtemp(prefix="chsm-edit-host-"))
_ed_old_executor = _pc.EXECUTOR
try:
    _pc.VAR_DIR, _pc.DB_PATH = _tmp_ed, _tmp_ed / "chsm.db"
    _pdb.close()
    _pdb.init_db()
    _now_ed = _pdb.utcnow()
    _pdb.insert("assets", {
        "id": "AST-EDIT-1", "hostname": "old-name", "management_ip": "10.1.2.3", "provider": "other",
        "environment": "", "os_family": "other", "os_name": "未知", "os_version": "待探测",
        "arch": "x86_64", "access_type": "ssh", "credential_ref": "olduser",
        "ssh_password": vault.encrypt("OldPass#2026"), "ssh_port": 22, "status": "unknown",
        "compat": "pending", "lifecycle": "supported", "sim_profile": "typical", "tags": [],
        "created_at": _now_ed, "updated_at": _now_ed,
    })
    _admin = {"username": "admin", "display": "平台管理员", "role": "admin"}
    _viewer = {"username": "viewer", "display": "只读", "role": "viewer"}
    _ef = assets_svc.edit_form("AST-EDIT-1", _admin)
    check("编辑主机表单回填：已保存的 SSH 口令解密预填，不含兼容性/负责人",
          _ef["password"] == "OldPass#2026" and _ef["has_password"] is True
          and _ef["username"] == "olduser" and _ef["management_ip"] == "10.1.2.3"
          and _ef["ssh_port"] == 22 and _ef["environment"] == ""
          and "compat" not in _ef and "owner" not in _ef, str(_ef)[:200])
    try:
        assets_svc.edit_form("AST-EDIT-1", _viewer)
        _ef_blocked = False
    except ApiError as _ef_exc:
        _ef_blocked = _ef_exc.status == 403 or "权限" in _ef_exc.message or _ef_exc.code == "FORBIDDEN"
    check("无 asset.write 权限不能读取编辑表单与口令", _ef_blocked)
    _now_ed2 = _pdb.utcnow()
    _pdb.insert("assets", {
        "id": "AST-EDIT-2", "hostname": "cloud-ecs", "management_ip": "10.1.2.4", "provider": "other",
        "environment": "", "os_family": "other", "os_name": "未知", "os_version": "待探测",
        "arch": "x86_64", "access_type": "ssh", "credential_ref": None,
        "ssh_password": None, "ssh_port": 22, "status": "unknown",
        "compat": "pending", "lifecycle": "supported", "sim_profile": "typical", "tags": [],
        "created_at": _now_ed2, "updated_at": _now_ed2,
    })
    _ef2 = assets_svc.edit_form("AST-EDIT-2", _admin)
    check("未保存口令的云主机：编辑表单密码为空、用户默认 root",
          _ef2["password"] == "" and _ef2["has_password"] is False and _ef2["username"] == "root")
    # 未保存口令时留空密码被拒绝
    try:
        assets_svc.reconnect_asset("AST-EDIT-2", {"management_ip": "10.1.2.4", "username": "root",
                                                  "password": "", "fingerprint": "SHA256:x"}, _admin)
        _blank_blocked, _blank_msg = False, ""
    except ApiError as _blank_exc:
        _blank_blocked, _blank_msg = True, _blank_exc.message
    check("未保存口令的资产编辑时不允许密码留空", _blank_blocked and "SSH 密码" in _blank_msg, _blank_msg)
    # 以下用假探测验证指纹核对与写回
    _orig_discover = assets_svc._discover
    _fake_info = {"hostname": "new-host", "os_name": "Ubuntu", "os_version": "24.04", "os_family": "debian",
                  "arch": "x86_64", "privilege": "sudo", "sudo_mode": "nopass",
                  "fingerprint": "SHA256:fakefinger", "keys": ["host ssh-ed25519 AAAAC3NzaFake"]}
    assets_svc._discover = lambda ip, port, username, password: dict(_fake_info)
    _pc.EXECUTOR = "ssh"
    try:
        try:
            assets_svc.reconnect_asset("AST-EDIT-1", {"management_ip": "10.1.2.3", "username": "olduser",
                                                      "password": "OldPass#2026", "environment": "test"}, _admin)
            _fp_blocked = False
        except ApiError as _fp_exc:
            _fp_blocked = _fp_exc.status == 422 and "指纹" in _fp_exc.message
        check("编辑主机保存缺少指纹确认被拒绝", _fp_blocked)
        try:
            assets_svc.reconnect_asset("AST-EDIT-1", {"management_ip": "10.1.2.3", "username": "olduser",
                                                      "password": "OldPass#2026", "environment": "test",
                                                      "fingerprint": "SHA256:other"}, _admin)
            _fp2_blocked = False
        except ApiError as _fp2_exc:
            _fp2_blocked = _fp2_exc.status == 409 and "指纹不一致" in _fp2_exc.message
        check("编辑主机探测指纹与确认指纹不一致被拒绝", _fp2_blocked)
        try:
            assets_svc.reconnect_asset("AST-EDIT-1", {"management_ip": "10.1.2.3", "username": "olduser",
                                                      "password": "OldPass#2026", "environment": "",
                                                      "fingerprint": "SHA256:fakefinger"}, _admin)
            _env_blocked = False
        except ApiError as _env_exc:
            _env_blocked = _env_exc.status == 422 and "环境" in _env_exc.message
        check("编辑主机保存环境仍为必填", _env_blocked)
        try:
            assets_svc.reconnect_asset("AST-EDIT-1", {"management_ip": "10.1.2.4", "username": "olduser",
                                                      "password": "OldPass#2026", "environment": "test",
                                                      "fingerprint": "SHA256:fakefinger"}, _admin)
            _ipc_blocked = False
        except ApiError as _ipc_exc:
            _ipc_blocked = _ipc_exc.status == 409 and "已在纳管列表" in _ipc_exc.message
        check("编辑主机改成其他主机的管理 IP 被拒绝（不与自己冲突）", _ipc_blocked)
        _rec = assets_svc.reconnect_asset("AST-EDIT-1", {
            "management_ip": "10.1.2.3", "username": "olduser", "password": "NewPass#2026",
            "ssh_port": 2222, "environment": "test", "fingerprint": "SHA256:fakefinger",
            "note": "已补全连接",
        }, _admin)
        _erow = _pdb.query_one("SELECT * FROM assets WHERE id=?", ("AST-EDIT-1",))
        check("编辑主机重新连接成功后写回连接参数与探测信息（Ubuntu 24.04 不在真机白名单→pending）",
              _rec["environment"] == "test" and _rec["compat"] == "pending"
              and _rec["management_ip"] == "10.1.2.3" and _rec["ssh_port"] == 2222
              and _rec["owner"] is None and _rec["note"] == "已补全连接"
              and _rec["status"] == "online" and _rec["os_name"] == "Ubuntu"
              and _rec["privilege"] == "sudo" and _rec["hostname"] == "old-name"
              and _rec["has_password"] is True, str(_rec)[:300])
        check("编辑主机重新连接后新口令加密保存且可回填",
              vault.decrypt(_erow["ssh_password"]) == "NewPass#2026"
              and "NewPass" not in (_erow["ssh_password"] or "")
              and assets_svc.edit_form("AST-EDIT-1", _admin)["password"] == "NewPass#2026")
        check("编辑主机重新连接后写入主机指纹 known_hosts",
              (_pc.VAR_DIR / "known_hosts" / "AST-EDIT-1.hosts").exists())
        _rec2 = assets_svc.reconnect_asset("AST-EDIT-1", {
            "management_ip": "10.1.2.3", "username": "olduser", "password": "",
            "environment": "test", "fingerprint": "SHA256:fakefinger",
        }, _admin)
        check("编辑主机密码留空时沿用已保存口令", _rec2["has_password"] is True)
    finally:
        assets_svc._discover = _orig_discover
finally:
    _pc.EXECUTOR = _ed_old_executor
    _pdb.close()
    _pc.VAR_DIR, _pc.DB_PATH = _saved_ed
    shutil.rmtree(_tmp_ed, ignore_errors=True)

print("== 主机连通状态缓存与失败原因（不可达时体检不重复探测） ==")
_saved_st = (_pc.VAR_DIR, _pc.DB_PATH)
_tmp_st = pathlib.Path(tempfile.mkdtemp(prefix="chsm-status-"))
_orig_ge = assets_svc.get_executor
try:
    _pc.VAR_DIR, _pc.DB_PATH = _tmp_st, _tmp_st / "chsm.db"
    _pdb.close()
    _pdb.init_db()
    _now_st = _pdb.utcnow()
    _pdb.insert("assets", {
        "id": "AST-ST-1", "hostname": "st-1", "management_ip": "10.9.9.9", "provider": "other",
        "environment": "test", "os_family": "rhel", "os_name": "CTyunOS", "os_version": "4",
        "arch": "x86_64", "access_type": "ssh", "credential_ref": "root",
        "ssh_password": vault.encrypt("Pass#2026"), "ssh_port": 22, "status": "unknown",
        "compat": "verified", "lifecycle": "supported", "sim_profile": "typical", "tags": [],
        "created_at": _now_st, "updated_at": _now_st,
    })
    _st_admin = {"username": "admin", "display": "平台管理员", "role": "admin"}
    _a0 = assets_svc.get_asset("AST-ST-1")
    check("未检测主机状态为 unknown 且 status_detail 为空", _a0["status"] == "unknown" and _a0["status_detail"] == "")

    class _FakeOfflineExec:
        name = "ssh"
        simulated = False

        def probe(self, row):
            return ssh.Probe(False, "SSH 连接超时：目标不可达或 22 端口被防火墙拦截")

    assets_svc.get_executor = lambda: _FakeOfflineExec()
    _r_fail = assets_svc.test_connection("AST-ST-1", _st_admin)
    _a1 = assets_svc.get_asset("AST-ST-1")
    check("连通测试失败写入不可达状态与失败原因 status_detail",
          _r_fail["reachable"] is False and _a1["status"] == "offline"
          and _a1["status_detail"] == "SSH 连接超时：目标不可达或 22 端口被防火墙拦截", str(_a1)[:200])

    class _FakeOnlineExec:
        name = "ssh"
        simulated = False

        def probe(self, row):
            return ssh.Probe(True, "SSH 连通：CTyunOS 4 (x86_64)", fingerprint="SHA256:abc")

    assets_svc.get_executor = lambda: _FakeOnlineExec()
    _r_ok = assets_svc.test_connection("AST-ST-1", _st_admin)
    _a2 = assets_svc.get_asset("AST-ST-1")
    check("连通测试成功恢复在线并写入连通说明",
          _r_ok["reachable"] is True and _a2["status"] == "online"
          and "SSH 连通" in _a2["status_detail"], str(_a2)[:200])
    _app_js = (ROOT / "frontend/assets/app.js").read_text(encoding="utf-8")
    check("前端：不可达主机体检复用结论（不弹正在检查连通性提示），仅未知主机触发探测",
          "a.status === 'offline'" in _app_js and "本次体检直接复用已有结论" in _app_js
          and "_asset.status === 'offline'" in _app_js)
finally:
    assets_svc.get_executor = _orig_ge
    _pdb.close()
    _pc.VAR_DIR, _pc.DB_PATH = _saved_st
    shutil.rmtree(_tmp_st, ignore_errors=True)

print("== 迁移 v14：存量 verified 按真机白名单回填 pending ==")
import sqlite3 as _sqlite3  # noqa: E402
from app.services import assets as _assets_mig  # noqa: E402
from app.core import db as _db_mig  # noqa: E402
_v14_stmts = next((stmts for v, stmts in _db_mig.MIGRATIONS if v == 14), None)
# (id, os_family, os_name, os_version, arch, 迁移后期望)；C1 初始为 pending，用来验证“只降不升”
_mig_rows = [
    ("A1", "debian", "Ubuntu", "22.04", "x86_64", "verified"),
    ("A2", "debian", "Ubuntu", "26.04.1", "amd64", "verified"),
    ("A3", "rhel", "CTyunOS", "4", "x86_64", "verified"),
    ("A4", "rhel", "CTyunOS", "25.07", "x64", "verified"),
    ("A5", "openeuler", "openEuler", "22.03", "x86_64", "verified"),
    ("A6", "suse", "openSUSE Leap", "16.0", "x86_64", "verified"),
    ("A7", "rhel", "CentOS Linux", "8.5", "x86_64", "verified"),
    ("A8", "rhel", "CentOS", "6.8", "x86_64", "verified"),
    ("B1", "rhel", "CTyunOS", "23.01", "x86_64", "pending"),
    ("B2", "debian", "Debian GNU/Linux", "12.7", "x86_64", "pending"),
    ("B3", "debian", "Ubuntu", "18.04", "x86_64", "pending"),
    ("B4", "rhel", "Red Hat Enterprise Linux", "9.4", "x86_64", "pending"),
    ("B5", "debian", "Ubuntu", "22.04", "aarch64", "pending"),
    ("B6", "rhel", "CentOS Stream", "8", "x86_64", "pending"),
    ("B7", "openeuler", "openEuler", "22.03", "", "pending"),
    ("B8", "rhel", "Rocky Linux", "9.4", "x86_64", "pending"),
    ("B9", "kylin", "Kylin Linux Advanced Server", "V10", "x86_64", "pending"),
    ("B10", "suse", "openSUSE Leap", "15.6", "x86_64", "pending"),
    ("B11", "rhel", "CentOS Linux", "7.9", "x86_64", "pending"),
    ("B12", "openeuler", "openEuler", "22.03", "aarch64", "pending"),
    ("C1", "debian", "Ubuntu", "22.04", "x86_64", "pending"),
]
_v14_conn = _sqlite3.connect(":memory:")
_v14_conn.execute("CREATE TABLE assets (id TEXT PRIMARY KEY, os_family TEXT, os_name TEXT, "
                  "os_version TEXT, arch TEXT, compat TEXT)")
for _rid, _fam, _nm, _ver, _ar, _want in _mig_rows:
    _v14_conn.execute("INSERT INTO assets VALUES (?,?,?,?,?,?)",
                      (_rid, _fam, _nm, _ver, _ar, "pending" if _rid == "C1" else "verified"))
_bad_mig = []
if _v14_stmts is None:
    _bad_mig = ["v14 迁移缺失"]
else:
    for _stmt in _v14_stmts:
        _v14_conn.execute(_stmt)
    _got_mig = dict(_v14_conn.execute("SELECT id, compat FROM assets").fetchall())
    for _rid, _fam, _nm, _ver, _ar, _want in _mig_rows:
        _py = "verified" if _assets_mig._initial_compat(_fam, _nm, _ver, _ar) == "verified" else "pending"
        _exp = "pending" if _rid == "C1" else _py
        if _got_mig.get(_rid) != _want or _exp != _want:
            _bad_mig.append((_rid, _fam, _nm, _ver, _ar, "sql=", _got_mig.get(_rid), "want=", _want, "py=", _py))
_v14_conn.close()
check("迁移 v14：存量 verified 按真机白名单回填，每行与 _initial_compat 语义一致",
      not _bad_mig, str(_bad_mig)[:300])

print("== 应用漏洞扫描：纯标准库探测与规则匹配 ==")
import base64  # noqa: E402
import datetime as _dt  # noqa: E402
import http.server  # noqa: E402
import socket as _socket  # noqa: E402
import threading as _threading  # noqa: E402

from app.services import appvuln, netprobe  # noqa: E402
from app.services import appscan as appscan_svc  # noqa: E402
from app.services import assets as _assets_app  # noqa: E402
from app.core import config as _acfg, db as _adb  # noqa: E402

# 1) HTTP 响应解析与产品指纹
_raw_http = ("HTTP/1.1 200 OK\r\nServer: nginx/1.20.0\r\nContent-Type: text/html; charset=utf-8\r\n"
             "X-Powered-By: PHP/8.1.2\r\nLocation: /home\r\n\r\n"
             "<html><head><title>Hello &amp; 世界</title></head></html>").encode("utf-8")
_p = netprobe.parse_http_response(_raw_http)
check("HTTP 响应解析：状态/响应头/正文", bool(_p) and _p["status"] == 200
      and _p["headers"].get("server") == "nginx/1.20.0" and b"<title>" in _p["body"])
check("非 HTTP 响应返回 None", netprobe.parse_http_response(b"SSH-2.0-OpenSSH_8.8\r\n") is None
      and netprobe.parse_http_response(b"") is None)
check("HTML 标题提取并解码实体、去标签",
      netprobe.http_title("<html><title> Hello &amp; <b>世界</b> </title></html>") == "Hello & 世界")
_d = netprobe._http_details(_p, tls=True)
check("HTTP 指纹：nginx 版本、标题与缺失安全头",
      _d["product"] == "nginx" and _d["version"] == "1.20.0" and _d["title"] == "Hello & 世界"
      and "Content-Security-Policy" in _d["headers_missing"]
      and "Strict-Transport-Security" in _d["headers_missing"], str(_d))
_p_plain = netprobe.parse_http_response(_raw_http)
_d_plain = netprobe._http_details(_p_plain, tls=False)
check("非 HTTPS 不把 HSTS 计入缺失头",
      "Strict-Transport-Security" not in _d_plain["headers_missing"], str(_d_plain["headers_missing"]))
check("Server 头产品解析：nginx / Apache / Coyote / IIS",
      netprobe._server_product("nginx/1.20.0")[:2] == ("nginx", "1.20.0")
      and netprobe._server_product("Apache/2.4.50 (CentOS)")[:2] == ("apache", "2.4.50")
      and netprobe._server_product("Apache-Coyote/1.1")[:2] == ("tomcat", "")
      and netprobe._server_product("Microsoft-IIS/10.0")[:2] == ("iis", "10.0"))

# 2) 服务横幅识别
_ssh = netprobe._classify_banner(22, b"SSH-2.0-OpenSSH_8.8p1 Ubuntu-3ubuntu0.1\r\n")
check("SSH 横幅识别 OpenSSH 版本", _ssh and _ssh["product"] == "openssh" and _ssh["version"] == "8.8p1", str(_ssh))
_mysql_banner = b"\x4a\x00\x00\x00\x0a" + b"8.0.32-24\x00" + b"\x00" * 20
_mysql = netprobe._classify_banner(3306, _mysql_banner)
check("MySQL 握手包识别版本", _mysql and _mysql["product"] == "mysql" and _mysql["version"] == "8.0.32", str(_mysql))
_ftp = netprobe._classify_banner(21, b"220 (vsFTPd 3.0.3)\r\n")
check("FTP 横幅识别 vsftpd 版本", _ftp and _ftp["service"] == "ftp" and _ftp["version"] == "3.0.3", str(_ftp))

# 3) X.509 DER 证书解析（固定自签名证书：CN=test.example, SAN=DNS:test.example, IP:127.0.0.1）
_CERT_B64 = ("MIIDVjCCAj6gAwIBAgIULhWraqgZimS9jSedsacnfBXA04UwDQYJKoZIhvcNAQELBQAwKzEVMBMGA1UEAwwMdGVzdC5leGFtcGxl"
             "MRIwEAYDVQQKDAlDSFNNIFRlc3QwHhcNMjYxMjIzMDcwMzI0WhcNMjcwMTIyMDcwMzI0WjArMRUwEwYDVQQDDAx0ZXN0LmV4YW"
             "1wbGUxEjAQBgNVBAoMCUNIU00gVGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANqb7uB3oAytr+rD0Yv7ijU2"
             "LRKCaU+Q6Vq3C8gxmRCt2RMB5MhtZpcxhcmKKkTTeUF37azFxZ4hj1D/OBmv0SNVA5EMtAJ15opnShCRGWI5j1XnUIj2TPjbvZ"
             "hOF2n7KVAq/t3S2ySvctz+DGVphQOqd2Er1OOEfqkw3hhD8ldRz0qrRcnvPyrmXkkyG0czegeRYsJ7QxHB0841QXtl6NpmnDAEb"
             "YdnwGbHOEjk32Zhse/E6crtoUmQl8E4aAXNnG1d913SX7CI3flLoAB5QTJtOINn5uPei0HgvNIrb+kHxP25WNgel6mMApH3BMrm"
             "P6CdZaKhp5VFtYtOWV5aXi8CAwEAAaNyMHAwHQYDVR0OBBYEFOXAAnQSOV26vIz7vpFdOKAJ7oEfMB8GA1UdIwQYMBaAFOXAAnQS"
             "OV26vIz7vpFdOKAJ7oEfMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0RBBYwFIIMdGVzdC5leGFtcGxlhwR/AAABMA0GCSqGSIb3DQE"
             "BCwUAA4IBAQBbodTILVQTeddC+lYxGm1za76R9bkUDVndJG8hV2OPnZiaiEaQtu6E7/kCApm3uAfZ+5f1bbWyysV37tdYlBsT0Nt"
             "Te5zj6tW+kgGdrFycks50z3jD4dI/TTHM5W+IpLZ4UC1+5koQHrnOD3f26/2pFs2m2b0Pf341x+N29B60UjlzgEmmAeFqJYAUqOr1"
             "I1PY/X3Af7lyaIASXzHCYwTgfW7PEFmrGHxKlGFd8J9oV9KheqQ+PiCLApMMajTIPFa5nt2HbK1CnNCiQSUj1ruDoACZkBFcb1g/L"
             "PYYHNrBS772PHVRFdEzT2atfLFBE8i/5E/f4675rBiFri3Aun8h")
_cert_der = base64.b64decode(_CERT_B64)
_now_ts = _dt.datetime(2026, 12, 24, tzinfo=_dt.timezone.utc).timestamp()
_cert = netprobe.parse_der_certificate(_cert_der, now=_now_ts)
check("X.509 证书解析：主题/签发者/有效期/自签名",
      _cert.get("subject") == "CN=test.example, O=CHSM Test" and _cert.get("issuer") == _cert.get("subject")
      and _cert.get("self_signed") is True and _cert.get("not_after", "").startswith("2027-01-22")
      and _cert.get("expired") is False and 20 <= (_cert.get("days_left") or 0) <= 30, str(_cert))
check("X.509 证书解析：subjectAltName 含 DNS 与 IP",
      _cert.get("san") == ["test.example", "127.0.0.1"], str(_cert.get("san")))
_cert_expired = netprobe.parse_der_certificate(_cert_der, now=_dt.datetime(2027, 2, 1, tzinfo=_dt.timezone.utc).timestamp())
check("X.509 证书过期判定", _cert_expired.get("expired") is True and (_cert_expired.get("days_left") or 0) < 0, str(_cert_expired))

# 4) 应用漏洞规则包与版本区间
_app_pack = appvuln.load_pack()
check("应用漏洞规则包结构完整（6 条版本规则 / 29 条高危端口 / 4 类未授权）",
      len(_app_pack["rules"]) == 6 and len(_app_pack["risky_ports"]) == 29 and len(_app_pack["unauth_rules"]) == 4
      and all(r.get("id") and r.get("ref", "").startswith("https://nvd.nist.gov/") for r in _app_pack["rules"]))
check("版本区间匹配：OpenSSH 8.8p1 命中 regreSSHion，9.8p1 不再命中",
      bool(appvuln.match_rules({"product": "openssh", "version": "8.8p1"}, _app_pack))
      and "CVE-2024-6387" in [r["id"] for r in appvuln.match_rules({"product": "openssh", "version": "8.8p1"}, _app_pack)]
      and appvuln.match_rules({"product": "openssh", "version": "9.8p1"}, _app_pack) == [])
check("版本区间匹配：nginx 1.20.0 命中 CVE-2021-23017，1.20.1 不命中",
      [r["id"] for r in appvuln.match_rules({"product": "nginx", "version": "1.20.0"}, _app_pack)] == ["CVE-2021-23017"]
      and appvuln.match_rules({"product": "nginx", "version": "1.20.1"}, _app_pack) == [])
check("版本区间匹配：Apache 2.4.49 命中两条、2.4.50 只命中 42013",
      {r["id"] for r in appvuln.match_rules({"product": "apache", "version": "2.4.49"}, _app_pack)}
      == {"CVE-2021-41773", "CVE-2021-42013"}
      and [r["id"] for r in appvuln.match_rules({"product": "apache", "version": "2.4.50"}, _app_pack)] == ["CVE-2021-42013"])

_fake_probe = {"target": "203.0.113.10", "open_ports": [
    {"port": 22, "proto": "tcp", "service": "ssh", "service_label": "SSH", "product": "openssh", "version": "8.8p1",
     "product_label": "OpenSSH", "banner": "SSH-2.0-OpenSSH_8.8p1", "evidence": "SSH 横幅：SSH-2.0-OpenSSH_8.8p1",
     "tls": None, "http": None, "unauth": False},
    {"port": 6379, "proto": "tcp", "service": "redis", "service_label": "Redis", "product": "redis", "version": "7.0.11",
     "product_label": "", "banner": "", "evidence": "INFO server 返回 redis_version=7.0.11（未认证）",
     "tls": None, "http": None, "unauth": True},
    {"port": 443, "proto": "tcp", "service": "https", "service_label": "HTTPS", "product": "nginx", "version": "1.20.0",
     "product_label": "nginx", "banner": "", "evidence": "HTTP 200", "unauth": False,
     "tls": {"version": "TLSv1.2", "cipher": "X", "legacy": {"tls1_0": True, "tls1_1": False},
             "cert": {"subject": "CN=a", "issuer": "CN=a", "not_after": "2026-12-01T00:00:00Z",
                      "expired": True, "days_left": -5, "self_signed": True}},
     "http": {"status": 200, "title": "t", "server": "nginx/1.20.0", "powered_by": "", "content_type": "text/html",
              "headers_missing": ["X-Frame-Options"]}},
]}
_fs = appvuln.evaluate_probe(_fake_probe, _app_pack)
_ids = {f["id"] for f in _fs}
check("风险项覆盖：版本漏洞/高危端口/未授权/证书过期/旧协议/响应头",
      {"CVE-2024-6387", "CVE-2023-38408", "CVE-2023-48795", "CVE-2021-23017", "APP-EXPOSE-6379", "APP-UNAUTH-REDIS",
       "APPCFG-CERT-EXPIRED-443", "APPCFG-CERT-SELF-443", "APPCFG-TLS-LEGACY-443",
       "APPCFG-HTTP-HEADERS-443"} <= _ids, sorted(_ids))
check("风险项按严重级排序且计数一致",
      [f["severity"] for f in _fs] == sorted([f["severity"] for f in _fs], key=lambda s: -appvuln.SEV_RANK[s])
      and appvuln.count_severity(_fs)["critical"] == 2 and appvuln.count_severity(_fs)["high"] >= 3,
      appvuln.count_severity(_fs))

# 5) 本地真实套接字探测（临时 HTTP 服务）：端口状态、服务指纹、证据与风险项
class _AppHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>Demo Portal</title></head><body>ok</body></html>"
        self.send_response_only(200)
        self.send_header("Server", "nginx/1.20.0")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AppHandler)
_srv_port = _srv.server_address[1]
_threading.Thread(target=_srv.serve_forever, daemon=True).start()
_probe_live = None
try:
    _probe_live = netprobe.probe_host("127.0.0.1", ports=[_srv_port], connect_timeout=0.8, service_timeout=1.2)
    _sock_tmp = _socket.socket()
    _sock_tmp.bind(("127.0.0.1", 0))
    _closed_port = _sock_tmp.getsockname()[1]
    _sock_tmp.close()
    _state_open = netprobe.port_state("127.0.0.1", _srv_port, 0.8)
    _state_closed = netprobe.port_state("127.0.0.1", _closed_port, 0.8)
finally:
    _srv.shutdown()
    _srv.server_close()
_live_port = (_probe_live or {}).get("open_ports") or [{}]
_live = _live_port[0]
check("真实探测：open/closed 端口状态区分（关闭端口不误报为 open）",
      _state_open == "open" and _state_closed in ("closed", "filtered"),
      (_state_open, _state_closed))
check("连接错误码归类：拒绝为 closed，超时/不可达为 filtered",
      netprobe._classify_connect_error(10061) == "closed" and netprobe._classify_connect_error(111) == "closed"
      and netprobe._classify_connect_error(10060) == "filtered" and netprobe._classify_connect_error(110) == "filtered")
check("真实探测：HTTP 服务指纹、标题与证据",
      _probe_live["reachable"] is True and len(_live_port) == 1 and _live["service"] == "http"
      and _live["product"] == "nginx" and _live["version"] == "1.20.0"
      and (_live.get("http") or {}).get("title") == "Demo Portal" and "HTTP 200" in (_live.get("evidence") or ""),
      str(_live)[:300])
_live_findings = appvuln.evaluate_probe(_probe_live or {"open_ports": []}, _app_pack)
check("真实探测：命中 nginx 版本漏洞与安全响应头弱项",
      {f["id"] for f in _live_findings} == {"CVE-2021-23017", f"APPCFG-HTTP-HEADERS-{_srv_port}"},
      [f["id"] for f in _live_findings])

# 6) 服务层参数校验、目标地址选择与临时库闭环
check("端口参数校验：去重排序、非法输入 422",
      appscan_svc._clean_ports([443, 22, 443]) == [22, 443]
      and appscan_svc._clean_ports(None) == list(netprobe.DEFAULT_PORTS))
_bad_ports = []
for _bad in ("80", [0], [65536], [True], ["80"], [], [1] * 513):
    try:
        appscan_svc._clean_ports(_bad)
    except ApiError as _exc:
        _bad_ports.append(_exc.status)
check("端口参数非法时统一返回 422", _bad_ports == [422] * 7, _bad_ports)
check("目标地址选择：默认业务私网 IP，未登记回退管理 IP，可显式选管理 IP",
      appscan_svc._target_for({"business_ip": "192.168.0.8", "management_ip": "106.227.91.150"}, "business")
      == ("192.168.0.8", "业务私网 IP")
      and appscan_svc._target_for({"business_ip": "", "management_ip": "192.168.171.136"}, "business")
      == ("192.168.171.136", "管理 IP（未登记业务 IP）")
      and appscan_svc._target_for({"business_ip": "192.168.0.8", "management_ip": "106.227.91.150"}, "management")
      == ("106.227.91.150", "管理 IP"))
check("目标 IP 合法性校验", appscan_svc._valid_ip("192.168.0.8") and appscan_svc._valid_ip("::1")
      and not appscan_svc._valid_ip("not-an-ip") and not appscan_svc._valid_ip(""))
check("业务私网 IP 无响应时的回退目标：仅业务模式且管理 IP 不同且合法才回退",
      appscan_svc._fallback_target({"management_ip": "203.0.113.9"}, "business", "10.0.0.5")
      == ("203.0.113.9", "管理 IP（业务私网 IP 无响应回退）")
      and appscan_svc._fallback_target({"management_ip": "10.0.0.5"}, "business", "10.0.0.5") is None
      and appscan_svc._fallback_target({"management_ip": "203.0.113.9"}, "management", "10.0.0.5") is None
      and appscan_svc._fallback_target({"management_ip": ""}, "business", "10.0.0.5") is None
      and appscan_svc._fallback_target({"management_ip": "bad-ip"}, "business", "10.0.0.5") is None,
      str(appscan_svc._fallback_target({"management_ip": "203.0.113.9"}, "business", "10.0.0.5")))

_saved_app_cfg = (_acfg.VAR_DIR, _acfg.DB_PATH)
_tmp_app = pathlib.Path(tempfile.mkdtemp(prefix="chsm-appscan-"))
_srv2 = None
try:
    _acfg.VAR_DIR, _acfg.DB_PATH = _tmp_app, _tmp_app / "chsm.db"
    _adb.close()
    _adb.init_db()
    check("迁移 v13 创建应用漏洞扫描记录表 app_scans", _adb.schema_version() >= 13
          and bool(_adb.query_one("SELECT name FROM sqlite_master WHERE type='table' AND name='app_scans'")))
    _app_user = {"username": "admin", "display": "管理员", "role": "admin",
                 "permissions": ["asset.read", "asset.write", "order.write", "system.admin"]}
    _app_asset = _assets_app.create_asset({
        "hostname": "app-local", "management_ip": "127.0.0.1", "business_ip": "127.0.0.1",
        "os_name": "Ubuntu", "os_version": "22.04", "environment": "test", "os_family": "debian"}, _app_user)
    _srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AppHandler)
    _srv2_port = _srv2.server_address[1]
    _threading.Thread(target=_srv2.serve_forever, daemon=True).start()
    _scan_out = appscan_svc.scan([_app_asset["id"], "AST-NOPE"], _app_user, target_mode="business",
                                 ports=[_srv2_port, 1])
    _h_ok = next(h for h in _scan_out["hosts"] if h["asset_id"] == _app_asset["id"])
    _h_bad = next(h for h in _scan_out["hosts"] if h["asset_id"] == "AST-NOPE")
    check("应用扫描闭环：单台失败隔离、目标地址与开放端口/风险项输出",
          _h_ok["ok"] is True and _h_ok["target_ip"] == "127.0.0.1" and _h_ok["target_source"] == "业务私网 IP"
          and len(_h_ok["open_ports"]) == 1 and any(f["id"] == "CVE-2021-23017" for f in _h_ok["findings"])
          and _h_bad["ok"] is False and _scan_out["summary"]["hosts"] == 2
          and _scan_out["summary"]["hosts_failed"] == 1 and _scan_out["id"].startswith("ASCAN-"),
          (_h_ok.get("ok"), _scan_out["summary"]))
    check("应用扫描闭环：历史列表与按编号取回一致",
          appscan_svc.list_scans(5)[0]["id"] == _scan_out["id"]
          and appscan_svc.get_scan(_scan_out["id"])["summary"] == _scan_out["summary"])
    try:
        appscan_svc.scan([_app_asset["id"]], _app_user, target_mode="bad")
        _tm_ok = False
    except ApiError as _exc:
        _tm_ok = _exc.status == 422
    check("非法的目标地址模式返回 422", _tm_ok)

    # 业务私网 IP 无响应时自动回退管理 IP（用假 probe_host，不触达真实网络）
    _fb_asset = _assets_app.create_asset({
        "hostname": "app-fallback", "management_ip": "203.0.113.50", "business_ip": "10.0.0.5",
        "os_name": "Ubuntu", "os_version": "22.04", "environment": "test", "os_family": "debian"}, _app_user)
    _orig_probe_host = netprobe.probe_host
    _fb_calls = []
    _unreach = {"target": "x", "open_ports": [], "reachable": False, "all_filtered": True,
                "states": {"open": 0, "closed": 0, "filtered": 1}, "ports_scanned": 1,
                "duration_ms": 1, "engine": "fake-probe/1.0"}
    _reach = {"target": "x", "open_ports": [{
        "port": 80, "proto": "tcp", "service": "http", "service_label": "HTTP", "product": "nginx",
        "version": "1.20.0", "product_label": "nginx", "banner": "", "evidence": "fake", "tls": None,
        "http": None, "unauth": False}], "reachable": True, "all_filtered": False,
        "states": {"open": 1, "closed": 0, "filtered": 0}, "ports_scanned": 1,
        "duration_ms": 1, "engine": "fake-probe/1.0"}

    def _fake_probe_ok(target, ports=None, deep=False, **_kw):
        _fb_calls.append(target)
        return _reach if target == "203.0.113.50" else _unreach

    try:
        netprobe.probe_host = _fake_probe_ok
        _fb_out = appscan_svc.scan([_fb_asset["id"]], _app_user, target_mode="business", ports=[80])
        _fb_h = _fb_out["hosts"][0]
        check("业务私网 IP 无响应时自动回退管理 IP 并标注来源",
              _fb_h["reachable"] is True and _fb_h["target_ip"] == "203.0.113.50"
              and _fb_h["target_source"] == "管理 IP（业务私网 IP 无响应回退）"
              and _fb_h.get("fallback_from") == "10.0.0.5" and "fallback_tried_ip" not in _fb_h
              and len(_fb_h["open_ports"]) == 1 and _fb_calls == ["10.0.0.5", "203.0.113.50"]
              and _fb_out["summary"]["hosts_no_response"] == 0,
              (_fb_h.get("target_ip"), _fb_h.get("target_source"), _fb_calls, _fb_out["summary"]))
        _fb_calls.clear()
        netprobe.probe_host = lambda target, ports=None, deep=False, **_kw: (_fb_calls.append(target) or _unreach)
        _fb_bad = appscan_svc.scan([_fb_asset["id"]], _app_user, target_mode="business", ports=[80])
        _fb_h2 = _fb_bad["hosts"][0]
        check("业务私网 IP 与管理 IP 均无响应时保留业务 IP 结果并记录已尝试回退地址",
              _fb_h2["reachable"] is False and _fb_h2["target_ip"] == "10.0.0.5"
              and _fb_h2.get("fallback_tried_ip") == "203.0.113.50" and "fallback_from" not in _fb_h2
              and _fb_bad["summary"]["hosts_no_response"] == 1
              and _fb_calls == ["10.0.0.5", "203.0.113.50"],
              (_fb_h2.get("target_ip"), _fb_h2.get("fallback_tried_ip"), _fb_calls))
    finally:
        netprobe.probe_host = _orig_probe_host
finally:
    if _srv2 is not None:
        _srv2.shutdown()
        _srv2.server_close()
    _adb.close()
    _acfg.VAR_DIR, _acfg.DB_PATH = _saved_app_cfg
    shutil.rmtree(_tmp_app, ignore_errors=True)

print("== 应用漏洞库（NVD CPE 同步、解析与匹配）==")
import gzip as _gzip  # noqa: E402

from app.services import appvulnsync as _appsync  # noqa: E402

check("应用版本键：支持 OpenSSH p 后缀与多段数字",
      appvuln.version_key("10.2p1") == ((10, 2, 0), 1)
      and appvuln.version_key("10.2") == ((10, 2, 0), 0)
      and appvuln.version_key("9.8p1") < appvuln.version_key("9.8.1")
      and appvuln.version_key("1.2.3.4")[0] == (1, 2, 3, 4)
      and appvuln.version_key("abc") is None)
_hit = appvuln.version_in_range
check("应用版本区间：左闭右开/精确/无界判定",
      _hit(appvuln.version_key("10.2p1"), ["10.0", True, "10.3", False])
      and not _hit(appvuln.version_key("10.3"), ["10.0", True, "10.3", False])
      and _hit(appvuln.version_key("10.3"), ["10.0", True, "10.3", True])
      and not _hit(appvuln.version_key("10.0"), ["10.0", False, "10.3", False])
      and _hit(appvuln.version_key("10.2p1"), ["10.2p1", True, "10.2p1", True])
      and not _hit(appvuln.version_key("10.2p2"), ["10.2p1", True, "10.2p1", True])
      and _hit(appvuln.version_key("10.2p1"), ["", True, "10.6", False])
      and _hit(appvuln.version_key("10.2p1"), ["", True, "", True])
      and not _hit(appvuln.version_key("10.2p1"), ["", True, "badver", False]))


def _nvd_cve(cid, configs, score=8.1, sev="HIGH", desc="test description", status="Analyzed"):
    return {"cve": {
        "id": cid, "vulnStatus": status, "published": "2026-04-02T10:00:00.000",
        "descriptions": [{"lang": "en", "value": desc}, {"lang": "zh", "value": "中文描述"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": sev}}]},
        "configurations": configs,
    }}


_nvd_samples = [
    _nvd_cve("CVE-2099-0001", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "10.0", "versionEndExcluding": "10.3"}]}]}], 7.5, "HIGH"),
    _nvd_cve("CVE-2099-0002", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.8:p1:*:*:*:*:*:*:*"}]}]}], 9.8, "CRITICAL"),
    _nvd_cve("CVE-2099-0003", [{"nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                         "versionEndExcluding": "10.3"}]},
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*",
                                         "versionEndExcluding": "4.0"}]}]}]),
    _nvd_cve("CVE-2099-0004", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
         "versionEndExcluding": "10.3"}]}]}], status="Rejected"),
    # 配置级 OR：平台节点（Ubuntu OS）与目标产品节点并列，不构成平台限定，应保留
    _nvd_cve("CVE-2099-0005", [{"nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"}]},
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                         "versionEndExcluding": "10.4"}]}]}], 6.5, "MEDIUM"),
    # 无界区间：criteria 版本为 `*` 且无 versionStart/End → 不得当作全版本命中
    _nvd_cve("CVE-2099-0006", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"}]}]}], 5.0, "MEDIUM"),
    _nvd_cve("CVE-2099-0007", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndIncluding": "10.6"},
        {"vulnerable": False, "criteria": "cpe:2.3:a:openbsd:openssh:10.0:*:*:*:*:*:*:*"}]}]}], 4.0, "MEDIUM"),
    # 配置级 AND + 平台节点（RHEL，vulnerable=False）：平台限定，区间虽为有界也保守跳过
    _nvd_cve("CVE-2099-0008", [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                         "versionStartIncluding": "9.0", "versionEndExcluding": "10.5"}]},
        {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:redhat:enterprise_linux:7.0:*:*:*:*:*:*:*"}]}]}], 8.0, "HIGH"),
    # 节点级 AND：目标产品与 OS 条件在同一节点内 AND（vulnerable=True）→ 平台限定，保守跳过
    _nvd_cve("CVE-2099-0009", [{"nodes": [{"operator": "AND", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "9.0", "versionEndExcluding": "10.5"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"}]}]}], 8.0, "HIGH"),
    # 无界区间：criteria 版本为 `-`（NA）且无 versionStart/End → 同样丢弃
    _nvd_cve("CVE-2099-0010", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:-:*:*:*:*:*:*:*"}]}]}], 6.0, "MEDIUM"),
    # 节点级 OR：目标产品与 OS 条件并列（OR），不构成平台限定，应保留
    _nvd_cve("CVE-2099-0011", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "10.5"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*"}]}]}], 7.0, "HIGH"),
    # 配置级 AND + 其它应用节点：沿用既有保守策略跳过
    _nvd_cve("CVE-2099-0012", [{"operator": "AND", "nodes": [
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                         "versionEndExcluding": "10.5"}]},
        {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*",
                                         "versionEndExcluding": "4.0"}]}]}], 8.0, "HIGH"),
]
_nvd_by_id = {x["cve"]["id"]: x for x in _nvd_samples}
_parsed = _appsync.parse_nvd_records(_nvd_samples, ["openbsd:openssh"])
check("NVD 解析：跳过 Rejected、其它应用 AND、平台限定 AND 与无界区间，保留 OR 平台节点与正常区间",
      "CVE-2099-0004" not in _parsed and "CVE-2099-0003" not in _parsed
      and "CVE-2099-0006" not in _parsed and "CVE-2099-0008" not in _parsed
      and "CVE-2099-0009" not in _parsed and "CVE-2099-0010" not in _parsed
      and "CVE-2099-0012" not in _parsed
      and set(_parsed) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0005", "CVE-2099-0007", "CVE-2099-0011"},
      sorted(_parsed))
check("NVD 解析（无界区间）：`*`/`-` 且无 versionStart/End 丢弃，带起止版本的 `*` 仍正常解析",
      _appsync._range_from_match({"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"}) is None
      and _appsync._range_from_match({"criteria": "cpe:2.3:a:openbsd:openssh:-:*:*:*:*:*:*:*"}) is None
      and _appsync._range_from_match({"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                      "versionEndExcluding": "10.4"}) == ["", True, "10.4", False]
      and _appsync.parse_nvd_records([_nvd_by_id["CVE-2099-0006"], _nvd_by_id["CVE-2099-0010"]],
                                     ["openbsd:openssh"]) == {})
check("NVD 解析（平台限定）：OS 平台 AND 配置（配置级 AND 节点 / 节点级 AND）跳过，节点级 OR 与配置级 OR 不误杀",
      _appsync.parse_nvd_records([_nvd_by_id["CVE-2099-0008"]], ["openbsd:openssh"]) == {}
      and _appsync.parse_nvd_records([_nvd_by_id["CVE-2099-0009"]], ["openbsd:openssh"]) == {}
      and set(_appsync.parse_nvd_records([_nvd_by_id["CVE-2099-0011"]], ["openbsd:openssh"])) == {"CVE-2099-0011"}
      and set(_appsync.parse_nvd_records([_nvd_by_id["CVE-2099-0005"]], ["openbsd:openssh"])) == {"CVE-2099-0005"})
check("NVD 解析（正常区间）：versionStartIncluding/versionEndExcluding 解析为左闭右开并给出修复版本",
      _parsed["CVE-2099-0001"]["r"] == [["10.0", True, "10.3", False]] and _parsed["CVE-2099-0001"]["f"] == "10.3"
      and _parsed["CVE-2099-0011"]["r"] == [["", True, "10.5", False]] and _parsed["CVE-2099-0011"]["f"] == "10.5"
      and _parsed["CVE-2099-0005"]["r"] == [["", True, "10.4", False]] and _parsed["CVE-2099-0005"]["f"] == "10.4",
      (_parsed.get("CVE-2099-0001"), _parsed.get("CVE-2099-0011")))
_sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
check("NVD 解析：CVSS 严重级/分数/英文描述/修复版本提示/published",
      _parsed["CVE-2099-0002"]["s"] == "critical" and _parsed["CVE-2099-0002"]["c"] == 9.8
      and _parsed["CVE-2099-0001"]["s"] == "high" and _parsed["CVE-2099-0001"]["t"] == "test description"
      and _parsed["CVE-2099-0001"]["f"] == "10.3" and _parsed["CVE-2099-0001"]["pub"] == "2026-04-02"
      and _parsed["CVE-2099-0002"]["f"] == "", (_parsed["CVE-2099-0001"], _parsed["CVE-2099-0002"]))
check("NVD 解析：边界版本精确匹配与右闭区间",
      _parsed["CVE-2099-0002"]["r"] == [["9.8p1", True, "9.8p1", True]]
      and _parsed["CVE-2099-0007"]["r"][0][2] == "10.6" and _parsed["CVE-2099-0007"]["r"][0][3] is True)
_nvd_db = {"records": {"openssh": list(_parsed.values())}}
_probe_nvd = {"target": "192.168.171.136", "open_ports": [{
    "port": 22, "proto": "tcp", "service": "ssh", "service_label": "SSH", "product": "openssh",
    "version": "10.2p1", "product_label": "OpenSSH", "banner": "SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8",
    "evidence": "SSH 横幅：SSH-2.0-OpenSSH_10.2p1", "tls": None, "http": None, "unauth": False}]}
_hits_102 = {r["id"] for r in appvuln.match_library(_probe_nvd["open_ports"][0], _nvd_db)}
check("NVD 应用漏洞库匹配：OpenSSH 10.2p1 命中区间记录（含 OR 平台节点），不命中无界/平台限定/精确 9.8p1 记录",
      _hits_102 == {"CVE-2099-0001", "CVE-2099-0005", "CVE-2099-0007", "CVE-2099-0011"}, sorted(_hits_102))
_hits_98 = {r["id"] for r in appvuln.match_library(dict(_probe_nvd["open_ports"][0], version="9.8p1"), _nvd_db)}
check("NVD 应用漏洞库匹配：9.8p1 命中精确记录，不命中 10.0 起区间",
      "CVE-2099-0002" in _hits_98 and "CVE-2099-0001" not in _hits_98, sorted(_hits_98))
_fs_nvd = appvuln.evaluate_probe(_probe_nvd, appvuln.load_pack(), _nvd_db)
_f1 = next(f for f in _fs_nvd if f["id"] == "CVE-2099-0001")
check("NVD 库命中生成风险项：带来源说明/NVD 链接/修复版本/证据",
      _f1["kind"] == "appcve" and _f1["severity"] == "high" and _f1["ref"].endswith("/CVE-2099-0001")
      and "NVD" in _f1["note"] and "回移植" in _f1["note"] and "OpenSSH 10.3" in _f1["fixed"]
      and "10.2p1" in _f1["title"] and _f1["evidence"] and _f1["advice"],
      _f1)
_probe_97 = {"target": "x", "open_ports": [dict(_probe_nvd["open_ports"][0], version="9.7p1")]}
_fs_97 = appvuln.evaluate_probe(_probe_97, appvuln.load_pack(), _nvd_db)
_dup = [f for f in _fs_97 if f["id"] == "CVE-2024-6387"]
check("内置规则与 NVD 库同 CVE 去重（保留内置中文说明）",
      len(_dup) == 1 and "regreSSHion" in _dup[0]["title"], [f["title"] for f in _dup])

_tmp_lib = pathlib.Path(tempfile.mkdtemp(prefix="chsm-appvuln-lib-"))
_saved_lib_cfg = (_acfg.VAR_DIR, _acfg.DB_PATH)
try:
    _acfg.VAR_DIR, _acfg.DB_PATH = _tmp_lib, _tmp_lib / "chsm.db"
    _st0 = appvuln.library_status()
    _sync_ok = _appsync.sync(products=["openssh"], out_dir=_tmp_lib / "appvuln", fetch=lambda url: {
        "totalResults": 2, "vulnerabilities": _nvd_samples[:2]} if "openbsd%3Aopenssh" in url or "openbsd:openssh" in url else None)
    _st1 = appvuln.library_status()
    check("应用漏洞库同步：按产品拉取并写入数据目录，状态可读",
          _sync_ok["ok"] is True and _sync_ok["record_count"] >= 2
          and _st0["available"] is False and _st1["available"] is True
          and _st1["record_count"] == _sync_ok["record_count"] and _st1["product_count"] == 1
          and _st1["products"][0]["product"] == "openssh" and _st1["updated_at"], (_sync_ok, _st1))
    check("应用漏洞库同步：单产品同步成功且无 failed 项",
          _sync_ok["failed"] == {} and not _sync_ok.get("products", {}).get("nginx"))
    _before = appvuln.library_path().read_bytes()
    try:
        _appsync.sync(products=["openssh"], out_dir=_tmp_lib / "appvuln", fetch=lambda url: (_ for _ in ()).throw(RuntimeError("net down")))
        _fail_kept = False
    except RuntimeError as _exc:
        _fail_kept = "保留原有" in str(_exc)
    check("应用漏洞库同步：全部失败时保留原有库不变",
          _fail_kept and appvuln.library_path().read_bytes() == _before)

    # 全量同步（本地 mock）：57 个产品全部写入，用于验证后续增量同步失败时保留旧记录
    _lp_n = sum(1 for p in (appvuln.load_pack().get("library_products") or [])
                if isinstance(p, dict) and p.get("product") and isinstance(p.get("cpes"), list) and p.get("cpes"))
    _nvd_nginx = _nvd_cve("CVE-2099-0101", [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "1.20", "versionEndExcluding": "1.30"}]}]}], 7.5, "HIGH")

    def _fetch_full(url):
        if "openbsd" in url:
            return {"totalResults": 2, "vulnerabilities": _nvd_samples[:2]}
        if "nginx" in url:
            return {"totalResults": 1, "vulnerabilities": [_nvd_nginx]}
        return {"totalResults": 1, "vulnerabilities": _nvd_samples[0:1]}

    _full = _appsync.sync(out_dir=_tmp_lib / "appvuln", fetch=_fetch_full)
    _lib_full = appvuln.load_library() or {}
    check("应用漏洞库同步：全量同步写入规则包全部产品，openssh/nginx 记录正确",
          _full["ok"] is True and _lp_n == 57 and _full["product_count"] == _lp_n and _full["failed"] == {}
          and [r["id"] for r in (_lib_full.get("records") or {}).get("openssh") or []] == ["CVE-2099-0002", "CVE-2099-0001"]
          and [r["id"] for r in (_lib_full.get("records") or {}).get("nginx") or []] == ["CVE-2099-0101"]
          and _full["record_count"] == 3,
          (_full.get("product_count"), _full.get("record_count"), _full.get("failed")))
    _partial = _appsync.sync(products=["openssh", "nginx"], out_dir=_tmp_lib / "appvuln",
                             fetch=lambda url: {"totalResults": 1, "vulnerabilities": _nvd_samples[1:2]}
                             if "openbsd" in url else (_ for _ in ()).throw(RuntimeError("blocked")))
    _st2 = appvuln.library_status()
    _lib_after = appvuln.load_library() or {}
    check("应用漏洞库同步：部分产品失败仍写入成功产品并列出 failed",
          _partial["ok"] is True and "nginx" in _partial["failed"] and "openssh" in _partial["products"]
          and _partial["products"].get("openssh") == 1 and _st2["available"] is True, _partial)
    check("应用漏洞库同步：增量同步中失败的产品保留旧库记录，成功产品更新，其余产品不受影响",
          [r["id"] for r in (_lib_after.get("records") or {}).get("nginx") or []] == ["CVE-2099-0101"]
          and [r["id"] for r in (_lib_after.get("records") or {}).get("openssh") or []] == ["CVE-2099-0002"]
          and ((_lib_after.get("products") or {}).get("nginx") or {}).get("cves") == 1
          and _partial["product_count"] == _lp_n and _partial["record_count"] == 2
          and _st2["product_count"] == _lp_n and _st2["record_count"] == 2,
          (_partial.get("product_count"), _partial.get("record_count"),
           {k: len(v) for k, v in (_lib_after.get("records") or {}).items() if v}))
    try:
        _appsync.sync(products=["no-such-product"], fetch=lambda url: {})
        _unknown_ok = False
    except ValueError:
        _unknown_ok = True
    check("应用漏洞库同步：未知产品名被拒绝", _unknown_ok)
    _appvuln_meta = appscan_svc.meta()
    check("应用漏洞元数据包含漏洞库状态/产品映射与同步状态",
          _appvuln_meta["library"]["available"] is True and _appvuln_meta["library"]["record_count"] >= 1
          and "running" in _appvuln_meta["library"]["sync"]
          and _appvuln_meta["library_product_count"] == len(_appvuln_meta["library_products"]) >= 20
          and any(p["product"] == "openssh" and p["cpes"] == ["openbsd:openssh"] for p in _appvuln_meta["library_products"]))
    # 损坏库：状态报错、匹配按无库处理
    appvuln.library_path().write_bytes(b"not a gzip file")
    check("应用漏洞库损坏时状态给出错误且扫描不中断",
          appvuln.load_library() is None and appvuln.library_status()["available"] is False
          and bool(appvuln.library_status()["error"]))
finally:
    _acfg.VAR_DIR, _acfg.DB_PATH = _saved_lib_cfg
    shutil.rmtree(_tmp_lib, ignore_errors=True)

print("== 漏洞库落地与展示精简 ==")
_vdb_json = json.loads((ROOT / "rules/vulnerability/vuln-db.json").read_text(encoding="utf-8"))
_vnotes = str(_vdb_json.get("notes") or "")
check("内置基础规则库文案诚实：不再自称演示/兜底/示例，保留疑似与人工复核边界",
      "内置基础规则库" in _vnotes and "疑似" in _vnotes and "人工复核" in _vnotes
      and all(w not in _vnotes for w in ("演示", "兜底", "示例")), _vnotes[:120])
_v_entries = _vdb_json.get("entries") or []
_v_bad = [e.get("id") for e in _v_entries
          if not e.get("id") or not e.get("title") or e.get("severity") not in ("critical", "high", "medium", "low")
          or not e.get("packages")
          or not str(e.get("ref") or "").startswith("https://nvd.nist.gov/vuln/detail/CVE-")
          or any(vulnscan.parse_version(e[k]) is None for k in ("gte", "lt") if e.get(k))]
check("内置基础规则库条目字段完整、版本边界可解析、参考链接为 NVD 官方条目",
      len(_v_entries) >= 6 and not _v_bad, _v_bad[:5])

# 同步库（Ubuntu 26.04）：用临时 gz 小库覆盖命中 / 已修复 0 命中 / 未收录 三种分支（不依赖 var/ 下真实库）
_saved_sync_cfg = (_acfg.VAR_DIR, _acfg.DB_PATH)
_tmp_sync = pathlib.Path(tempfile.mkdtemp(prefix="chsm-vuln-2604-"))
try:
    _acfg.VAR_DIR, _acfg.DB_PATH = _tmp_sync, _tmp_sync / "chsm.db"
    _u2604_store = {
        ("ubuntu", "26.04", "openssl", "3.5.5-1ubuntu1", "USN-2604-1"):
            ["high", "openssl security update", "https://ubuntu.com/security/CVE-2099-2604", "CVE-2099-2604"],
        ("ubuntu", "26.04", "sudo", "1.9.17p2-1ubuntu3.1", "USN-2604-2"):
            ["medium", "sudo security update", "https://ubuntu.com/security/CVE-2099-2605", "CVE-2099-2605"],
    }
    vulnsync._write_db(_u2604_store, {"ubuntu": {"ok": True, "records": 2}},
                       _tmp_sync / "vuln" / "vuln-db.jsonl.gz")
    vulnscan._SYNC_CACHE.update({"key": None, "data": None})
    vulnscan._META_CACHE.update({"key": None, "meta": None})
    _syn2604 = vulnscan.load_synced_db()
    _u2604 = {"os_release": {"id": "ubuntu", "version_id": "26.04", "version": "26.04",
                             "pretty_name": "Ubuntu 26.04 LTS"},
              "pkg_system": "dpkg", "pkg_source": {},
              "packages": {"openssl": "3.5.1-1ubuntu1", "sudo": "1.9.17p2-1ubuntu1"}, "ports": []}
    _fs2604 = vulnscan.evaluate_facts(
        _u2604, {"entries": [{"id": "CVE-BUILTIN", "packages": ["openssl"], "lt": "99"}], "risky_ports": []}, _syn2604)
    check("同步库 Ubuntu 26.04：低于修复版本的已装包命中，并给出 CVE/修复版本/证据",
          len(_fs2604) == 2 and {f["id"] for f in _fs2604} == {"CVE-2099-2604", "CVE-2099-2605"}
          and all(f["confidence"] == "高" and f["fixed"] and f["evidence"] for f in _fs2604)
          and "CVE-BUILTIN" not in {f["id"] for f in _fs2604}, str(_fs2604)[:240])
    _sc2604 = vulnscan._host_scope(_u2604, _syn2604["meta"])
    _u2604_fixed = dict(_u2604, packages={"openssl": "3.5.5-1ubuntu1", "sudo": "1.9.17p2-1ubuntu3.1"})
    _fs2604_fixed = vulnscan.evaluate_facts(_u2604_fixed, vulnscan.load_vuln_db(), _syn2604)
    check("同步库 Ubuntu 26.04：已到修复版本不命中，基线明确标注发行版修复版本库",
          _fs2604_fixed == [] and "发行版修复版本库" in _sc2604 and "26.04" in _sc2604,
          (_sc2604, str(_fs2604_fixed)[:120]))
    _u1804 = dict(_u2604, os_release={"id": "ubuntu", "version_id": "18.04", "version": "18.04",
                                      "pretty_name": "Ubuntu 18.04"})
    _sc1804 = vulnscan._host_scope(_u1804, _syn2604["meta"])
    check("同步库未收录版本（Ubuntu 18.04）：不做同步库匹配，基线直接指向已同步库未收录",
          vulnscan.evaluate_facts(_u1804, vulnscan.load_vuln_db(), _syn2604) == []
          and "已同步库未收录" in _sc1804 and "发行版修复版本库" not in _sc1804, _sc1804)
    _db_synced_info = vulnscan.db_info()
    check("漏洞库信息（已同步）：返回精简 notes 与覆盖清单，不含演示/示例/兜底字样",
          _db_synced_info["mode"] == "synced" and _db_synced_info["synced"]["records"] == 2
          and "26.04" in (_db_synced_info["synced"]["distros"].get("ubuntu") or [])
          and all(w not in _db_synced_info["notes"] for w in ("演示", "示例", "兜底"))
          and len(_db_synced_info["notes"]) <= 120, _db_synced_info.get("notes"))
finally:
    _acfg.VAR_DIR, _acfg.DB_PATH = _saved_sync_cfg
    vulnscan._SYNC_CACHE.update({"key": None, "data": None})
    vulnscan._META_CACHE.update({"key": None, "meta": None})
    shutil.rmtree(_tmp_sync, ignore_errors=True)
_tmp_nosync = pathlib.Path(tempfile.mkdtemp(prefix="chsm-vuln-nosync-"))
try:
    _acfg.VAR_DIR, _acfg.DB_PATH = _tmp_nosync, _tmp_nosync / "chsm.db"
    _db_builtin_info = vulnscan.db_info()
    check("漏洞库信息（未同步）：回退内置基础规则库并如实标注未同步，文案不含演示/兜底",
          _db_builtin_info["mode"] == "builtin" and _db_builtin_info["synced"] is None
          and "内置基础规则库" in _db_builtin_info["notes"] and "未同步" in _db_builtin_info["notes"]
          and all(w not in _db_builtin_info["notes"] for w in ("演示", "兜底", "示例")),
          _db_builtin_info.get("notes"))
finally:
    _acfg.VAR_DIR, _acfg.DB_PATH = _saved_sync_cfg
    shutil.rmtree(_tmp_nosync, ignore_errors=True)

_pack_new = appvuln.pack_info()
_lp = {p["product"]: p for p in _pack_new["library_products"]}
_expect_new = {
    "vsftpd": "beasts:vsftpd", "proftpd": "proftpd:proftpd", "pure-ftpd": "pureftpd:pure-ftpd",
    "sendmail": "sendmail:sendmail", "gunicorn": "gunicorn:gunicorn", "uvicorn": "encode:uvicorn",
    "werkzeug": "palletsprojects:werkzeug", "envoy": "envoyproxy:envoy", "tengine": "alibaba:tengine",
    "bind": "isc:bind", "samba": "samba:samba", "dnsmasq": "thekelleys:dnsmasq", "haproxy": "haproxy:haproxy",
    "squid": "squid-cache:squid", "kafka": "apache:kafka", "zookeeper": "apache:zookeeper",
    "nacos": "alibaba:nacos", "minio": "minio:minio", "weblogic": "oracle:weblogic_server",
    "wildfly": "redhat:wildfly", "struts": "apache:struts", "phpmyadmin": "phpmyadmin:phpmyadmin",
    "wordpress": "wordpress:wordpress", "drupal": "drupal:drupal", "gitlab": "gitlab:gitlab",
    "gitea": "gitea:gitea", "grafana": "grafana:grafana", "keycloak": "keycloak:keycloak",
    "traefik": "traefik:traefik", "solr": "apache:solr", "couchdb": "apache:couchdb",
    "activemq": "apache:activemq", "openldap": "openldap:openldap",
}
_missing_new = sorted(k for k, cpe in _expect_new.items() if k not in _lp or cpe not in _lp[k]["cpes"])
check("应用漏洞库产品映射扩充：新增 33 个经 NVD 实测有条目的常见服务/组件 CPE（无条目的 kong 不收录）",
      _pack_new["library_product_count"] >= 57 and not _missing_new and "kong" not in _lp, _missing_new[:5])
check("应用漏洞规则包返回的 notes 精简为一行（含疑似/人工复核边界，不再输出长段规则说明）",
      len(_pack_new["notes"]) <= 90 and "疑似" in _pack_new["notes"] and "人工复核" in _pack_new["notes"],
      _pack_new["notes"])
_st_nolib = appvuln.library_status()
check("应用漏洞库状态结构包含精简 notes 字段（NVD 回移植边界说明，<=120 字）",
      "notes" in _st_nolib and len(_st_nolib.get("notes") or "") <= 120, _st_nolib.get("notes"))

# 应用库覆盖 vs 探测引擎实际可识别范围：用合成横幅/响应实测 netprobe 真正会产出的 product
from app.services import netprobe as _netprobe  # noqa: E402
_np_recognized_expected = {
    "openssh", "dropbear", "nginx", "openresty", "tengine", "apache", "tomcat", "iis", "lighttpd",
    "caddy", "jetty", "gunicorn", "uvicorn", "werkzeug", "envoy", "php", "jenkins", "docker",
    "elasticsearch", "vsftpd", "proftpd", "pure-ftpd", "postfix", "exim", "sendmail", "opensmtpd",
    "mysql", "mariadb", "redis", "memcached",
}
_np_seen = set()
for _srv in ("nginx/1.28.3 (Ubuntu)", "openresty/1.21.4.1", "Tengine/3.1.0", "Apache/2.4.58 (Ubuntu)",
             "Apache-Coyote/1.1", "Microsoft-IIS/10.0", "lighttpd/1.4.73", "Caddy", "Jetty(11.0.15)",
             "gunicorn/22.0.0", "uvicorn", "Werkzeug/3.0.1 Python/3.11", "envoy", "Kestrel"):
    _np_seen.add(_netprobe._server_product(_srv)[0])
for _p, _raw in (
        (22, b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8\r\n"), (22, b"SSH-2.0-dropbear_2022.83\r\n"),
        (21, b"220 (vsFTPd 3.0.5)\r\n"), (21, b"220 ProFTPD 1.3.8 Server ready\r\n"), (21, b"220 pure-ftpd 1.0.50\r\n"),
        (25, b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n"), (25, b"220 mail.example.com ESMTP Exim 4.96\r\n"),
        (25, b"220 mail.example.com ESMTP Sendmail 8.15.2/8.15.2\r\n"), (25, b"220 mail.example.com ESMTP OpenSMTPD\r\n"),
        (3306, b"\x4a\x00\x00\x00\x0a8.0.36\x00" + b"\x00" * 20),
        (3306, b"\x4a\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB\x00" + b"\x00" * 20)):
    _np_seen.add((_netprobe._classify_banner(_p, _raw) or {}).get("product") or "")
_np_seen.add(_netprobe._http_details({"status": 200, "headers": {"x-powered-by": "PHP/8.1.2"}, "body": b""}, False)["product"])
_np_seen.add(_netprobe._http_details({"status": 200, "headers": {"x-jenkins": "2.426.1"}, "body": b""}, False)["product"])
_np_seen.add(_netprobe._http_details({"status": 200, "headers": {"content-type": "application/json"},
                                      "body": b'{"Version":"24.0.7","ApiVersion":"1.43"}'}, False)["product"])
_np_seen.add(_netprobe._http_details({"status": 200, "headers": {"content-type": "application/json"},
                                      "body": b'{"version":{"number":"8.12.0"},"cluster_name":"c","tagline":"You Know, for Search"}'}, False)["product"])
_np_orig_send = _netprobe._send_recv
try:
    _netprobe._send_recv = lambda *a, **k: b"# Server\r\nredis_version:8.0.5\r\n"
    _np_seen.add((_netprobe._probe_redis("127.0.0.1", 6379, 0.1) or {}).get("product") or "")
    _netprobe._send_recv = lambda *a, **k: b"VERSION 1.6.22\r\n"
    _np_seen.add((_netprobe._probe_memcached("127.0.0.1", 11211, 0.1) or {}).get("product") or "")
finally:
    _netprobe._send_recv = _np_orig_send
_np_seen.discard("")
check("探测引擎指纹实测：合成横幅/响应经 netprobe 解析得到的 product 集合与 RECOGNIZED_PRODUCTS 声明一致",
      _np_seen == set(_netprobe.RECOGNIZED_PRODUCTS) and (_np_seen - {"kestrel"}) == _np_recognized_expected
      and "kestrel" not in {p["product"] for p in _pack_new["library_products"]}, sorted(_np_seen))
_meta_det = appscan_svc.meta()
_det_ids = set(_meta_det.get("library_detectable_products") or [])
_lib_ids = {p["product"] for p in _meta_det["library_products"]}
check("应用漏洞可探测范围如实：NVD 映射 57 个产品中探测引擎可自动识别 30 个，其余 27 个仅同步记录不产生命中",
      _meta_det["library_product_count"] == 57 and len(_lib_ids) == 57
      and _meta_det["library_detectable_count"] == 30 and _det_ids == _np_recognized_expected
      and _det_ids <= _lib_ids and len(_lib_ids - _det_ids) == 27,
      (_meta_det.get("library_detectable_count"), sorted(_det_ids)))

_js_new = (ROOT / "frontend/assets/app.js").read_text(encoding="utf-8")
_css_new = (ROOT / "frontend/assets/style.css").read_text(encoding="utf-8")
check("前端系统漏洞页：库状态精简为统一状态条，不再整段展示 notes/兜底提示与示例 CVE 标签墙",
      'id="vulnLibCard"' in _js_new and 'class="vuln-lib-stats"' in _js_new and 'vuln-more' in _js_new
      and "内置基础规则库" in _js_new
      and all(w not in _js_new for w in ("当前只有内置兜底特征库", "内置示例", "演示兜底")), "")
check("前端应用漏洞页：库状态合并为状态条，产品标签与说明折叠到 details",
      'id="appLibCard"' in _js_new and "覆盖产品（" in _js_new and "探测方式与覆盖边界" in _js_new
      and "未考虑发行版回移植补丁" in _js_new and "不执行登录后验证与漏洞利用验证" in _js_new
      and '<div class="banner info" style="margin-top:10px">' not in _js_new, "")
check("前端漏洞结果 0 命中分支：按同步库/未收录/内置基础规则分别说明包数、端口数与比对基线",
      all(s in _js_new for s in ("未发现命中项", "已装版本均不低于同步库修复版本", "当前发行版未收录于同步库",
                                 "未命中内置基础规则", "未发现适用的仓库安全通告", "比对基线：")))
check("前端两页底部说明压缩为一行 + 折叠边界说明（保留疑似/人工复核/只读告知）",
      "vuln-result-foot" in _js_new and "命中项属于疑似，需人工复核" in _js_new
      and "只读探测，不登录、不爆破、不利用、不修改主机" in _js_new and "改读目标机仓库安全通告" in _js_new)
check("漏洞库状态条样式：统一卡片/统计栅格/折叠明细，窄屏两列不溢出",
      all(s in _css_new for s in (".vuln-lib {", ".vuln-lib-stats {", ".vuln-stat {", ".vuln-more > summary",
                                  ".vuln-result-foot {", ".tag-wrap {", ".vuln-stat-v .nw { white-space: nowrap; }"))
      and "grid-template-columns: repeat(auto-fit, minmax(118px, 1fr))" in _css_new
      and "minmax(128px, 1fr)" not in _css_new
      and ".vuln-lib-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }" in _css_new)
# 统计卡栅格：800px 视口下可用宽约 654px（800 - 68 侧栏 - 36 页边距 - 42 卡片内边距/边框），
# 5 卡一行需 5*118 + 4*8 = 622px ≤ 654px（旧的 128px 需 672px，会排成 4+1）
_sys_stats_src = _js_new.split("const libStats = syn ? `", 1)[1].split("`;", 1)[0]
_sys_synced_src, _sys_builtin_src = _sys_stats_src.split("` : `", 1)
_app_stats_src = _js_new.split("const appStats = `", 1)[1].split("`;", 1)[0]
_stat_card_re = r'class="vuln-stat(?:\s[^"]*)?"'
_sys_synced_n = len(re.findall(_stat_card_re, _sys_synced_src))
_sys_builtin_n = len(re.findall(_stat_card_re, _sys_builtin_src))
_app_stats_n = len(re.findall(_stat_card_re, _app_stats_src))
check("漏洞库统计卡：两页均 5 卡一行（系统页同步/内置各 5 卡；应用页去掉更新时间卡并入 libLine），覆盖范围与应用覆盖产品文案如实",
      _sys_synced_n == 5 and _sys_builtin_n == 5 and _app_stats_n == 5
      and "更新时间" not in _app_stats_src
      and "${syncedDistros.length}<small>个发行版</small>" in _sys_synced_src
      and "${seriesCount}<small>个系列</small>" in _sys_synced_src and "个版本系列" not in _sys_synced_src
      and "个已同步</small>" in _app_stats_src and "个可识别</small>" in _app_stats_src
      and "meta.library_detectable_count ?? (meta.library_detectable_products || []).length" in _js_new
      and " · 更新于 ${esc(libUpdatedAt)}" in _js_new and "${libUpdatedAt ?" in _js_new,
      (_sys_synced_n, _sys_builtin_n, _app_stats_n))
check("前端未同步文案动态化：系统页写实际 CVE 特征/端口规则条数，应用页写实际内置规则条数",
      "尚未同步发行版漏洞库：当前仅 ${esc(db.cve_count ?? 0)} 条 CVE 特征 + ${esc(db.port_count ?? 0)} 条端口规则，覆盖有限" in _js_new
      and "尚未同步 NVD 应用漏洞库：当前仅使用内置 ${esc(meta.rule_count ?? 0)} 条版本规则" in _js_new
      and "当前仅做少量常见组件的版本区间比对" not in _js_new, "")
check("前端覆盖产品说明如实标注库覆盖与引擎可识别差异（本轮未扩展指纹）",
      "可自动识别其中" in _js_new and "library_detectable_count" in _js_new
      and "library_detectable_products" in _js_new and "本轮未扩展指纹" in _js_new, "")
# 0 命中头部标签 / 应用页 0 命中状态：抽取 app.js 内 @pure 区块在 node 中执行，验证真实行为
_pure_start, _pure_end = "/* @pure:vuln-zero:start */", "/* @pure:vuln-zero:end */"
_node_bin = shutil.which("node")
_js_zero = ""
_js_zero_res = None
if _pure_start in _js_new and _pure_end in _js_new and _node_bin:
    _js_zero = _js_new.split(_pure_start, 1)[1].split(_pure_end, 1)[0]
    _probe_js = r"""
const fs = require('fs'), vm = require('vm');
const ctx = {};
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(0, 'utf8'), ctx);
const out = {
  sys: [
    ctx.vulnZeroHeadTag({db: {mode: 'synced'}}, {scope: '发行版修复版本库（Ubuntu 22.04）'}),
    ctx.vulnZeroHeadTag({db: {mode: 'synced'}}, {scope: '已同步库未收录（Ubuntu 18.04），仅检查端口'}),
    ctx.vulnZeroHeadTag({db: {mode: 'builtin'}}, {scope: '内置基础规则库（上游版本区间）'}),
    ctx.vulnZeroHeadTag({db: {mode: 'synced'}}, {scope: '目标机仓库安全通告（dnf updateinfo）'}),
  ],
  app: [
    ctx.appZeroState({library: {available: true}}, {open_ports: [{port: 80}]}),
    ctx.appZeroState({library: {available: false}}, {open_ports: [{port: 80}]}),
    ctx.appZeroState({}, {open_ports: []}),
  ],
};
console.log(JSON.stringify(out));
"""
    _pr = subprocess.run([_node_bin, "-e", _probe_js], input=_js_zero, capture_output=True, text=True, timeout=30)
    if _pr.returncode == 0:
        try:
            _js_zero_res = json.loads(_pr.stdout.strip())
        except ValueError:
            _js_zero_res = None
check("前端系统页 0 命中头部标签与正文同口径：同步库已比对→无命中；内置规则/已同步库未收录→未比对（warn）；仓库安全通告→无命中",
      _js_zero_res is not None
      and _js_zero_res["sys"][0] == {"text": "无命中", "cls": "info"}
      and _js_zero_res["sys"][1] == {"text": "未比对", "cls": "medium"}
      and _js_zero_res["sys"][2] == {"text": "未比对", "cls": "medium"}
      and _js_zero_res["sys"][3] == {"text": "无命中", "cls": "info"}, str(_js_zero_res))
check("前端应用页 0 命中状态：NVD 库已同步→无命中/ok；未同步→未比对/warn（不再纯绿色无命中）",
      _js_zero_res is not None
      and _js_zero_res["app"][0] == {"tag": "无命中", "tagCls": "info", "tone": "ok"}
      and _js_zero_res["app"][1] == {"tag": "未比对", "tagCls": "medium", "tone": "warn"}
      and _js_zero_res["app"][2] == {"tag": "未比对", "tagCls": "medium", "tone": "warn"}, str(_js_zero_res))
check("前端 0 命中头部标签改为调用纯函数（不再硬编码 sev info 无命中），应用页 banner 按库状态切换 ok/warn",
      'vulnZeroHeadTag(v, h)' in _js_new and 'appZeroState(S.appMeta, h)' in _js_new
      and '<span class="sev info">无命中</span>' not in _js_new
      and '<div class="banner ok mt12">' not in _js_new.split('function appHostCard', 1)[1].split('function paintAppPicks', 1)[0],
      "")

print("== Python 3.11 语法兼容 ==")
import ast  # noqa: E402

bad_files = []
for p in list(ROOT.rglob("*.py")):
    if ".git" in p.parts or "__pycache__" in p.parts:
        continue
    try:
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p), feature_version=(3, 11))
    except SyntaxError as exc:
        bad_files.append(f"{p.name}:{exc.lineno}")
check("全部源码兼容 Python 3.11", not bad_files, str(bad_files[:5]))


print(f"\n单测结果：{PASS} 通过，{FAIL} 失败")
sys.exit(1 if FAIL else 0)
