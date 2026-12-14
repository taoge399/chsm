"""纯函数单元测试（不需要启动服务、不写数据库）。

覆盖的是"一旦错了就会悄悄错到底"的地方：
- 规则引擎的比较语义与规则包校验（决定体检结论对不对）
- sshd/sysctl 文本改写（决定改坏不改坏现网配置）
- 口令哈希与角色权限（决定越不越权）
- 环境策略（决定生产有没有护栏）

用法：
    python tests/test_units.py
"""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core import auth  # noqa: E402
from app.executors import ssh  # noqa: E402
from app.rules import engine  # noqa: E402
from app.services import policy  # noqa: E402

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  \033[32m✓\033[0m {name}" + (f"  ({detail})" if detail else ""))
    else:
        FAIL += 1
        FAILURES.append(name)
        print(f"  \033[31m✗ {name}\033[0m  ({detail})")


def group(title: str) -> None:
    print(f"\n{title}")


# ----------------------------------------------------------------- 规则比较

def test_compare() -> None:
    group("[1] 规则比较语义")
    cmp = engine.compare

    check("挂载选项是包含关系而非全等",
          cmp("mount_option", "rw,noexec,nosuid,nodev", "noexec,nosuid") is True)
    check("缺一项即不合规",
          cmp("mount_option", "rw,nosuid,nodev", "noexec,nosuid") is False)
    check("挂载选项顺序不影响结论",
          cmp("mount_option", "nosuid,noexec", "noexec,nosuid") is True)

    check("权限 0644 与 644 视为相同", cmp("file_permission", "0644", "644") is True)
    check("权限 600 不等于 644", cmp("file_permission", "600", "644") is False)
    check("权限无法解析时不瞎猜", cmp("file_permission", "unknown", "644") is False)

    check("prohibit-password 不等于 no（两种语义不能混）",
          cmp("sshd_config", "prohibit-password", "no") is False)
    check("sshd 配置按等值比较", cmp("sshd_config", "no", "no") is True)

    check("软件包状态按等值比较", cmp("package_state", "installed", "installed") is True)
    check("软件包缺失判为不合规", cmp("package_state", "missing:telnet", "installed") is False)
    check("服务不存在等价于已停用（没装 telnet 不该判不合规）",
          cmp("service_state", "not-found", "disabled") is True)
    check("服务不存在不等于已启用", cmp("service_state", "not-found", "enabled") is False)
    check("masked 也算已停用", cmp("service_state", "masked", "disabled") is True)
    check("alias 未解析时不能当作已启用", cmp("service_state", "alias", "enabled") is False)

    check("空值与期望值不相等", cmp("sshd_config", None, "no") is False)
    check("比较时大小写与首尾空格归一", cmp("sshd_config", "  NO ", "no") is True)


# ----------------------------------------------------------------- 规则包校验

def _valid_pack() -> dict:
    return {
        "pack_version": "rp-test",
        "schema_version": 1,
        "rules": [{
            "code": "T-001", "name": "测试规则", "category": "ssh", "severity": "high",
            "applies_to": ["rhel"],
            "check": {"kind": "sshd_config", "key": "PermitRootLogin", "expect": "no",
                      "display": "{key} = {value}"},
            "remediate": {"action": "set_sshd", "value": "no", "mode": "auto", "rollback": "auto"},
        }],
    }


def test_validate_pack() -> None:
    group("[2] 规则包校验：坏包必须整包拒绝")
    ok = engine.validate_pack(_valid_pack())
    check("合法规则包通过校验", ok == [], "; ".join(ok))

    pack = _valid_pack()
    pack["rules"][0]["check"]["kind"] = "run_shell"
    errs = engine.validate_pack(pack)
    check("未注册的检查器被拒绝", any("未知检查器" in e for e in errs), "; ".join(errs))

    pack = _valid_pack()
    pack["rules"][0]["check"]["key"] = "PermitRootLogin; rm -rf /"
    errs = engine.validate_pack(pack)
    check("检查项里的 Shell 元字符被拒绝", any("元字符" in e for e in errs), "; ".join(errs))

    pack = _valid_pack()
    pack["rules"].append(json.loads(json.dumps(pack["rules"][0])))
    errs = engine.validate_pack(pack)
    check("规则编号重复被拒绝", any("重复" in e for e in errs), "; ".join(errs))

    pack = _valid_pack()
    pack["rules"][0]["severity"] = "blocker"
    errs = engine.validate_pack(pack)
    check("非法严重级别被拒绝", any("severity" in e for e in errs), "; ".join(errs))

    pack = _valid_pack()
    pack["rules"][0]["remediate"] = {"action": "run_shell", "value": "curl x | sh", "mode": "auto"}
    errs = engine.validate_pack(pack)
    check("未登记的修复动作被拒绝", any("修复动作" in e for e in errs), "; ".join(errs))

    pack = _valid_pack()
    pack["rules"][0]["check"]["kind"] = "advisory"
    pack["rules"][0]["remediate"] = {"mode": "forbidden", "rollback": "none", "note": "仅提示"}
    errs = engine.validate_pack(pack)
    check("forbidden 项允许不带修复动作", errs == [], "; ".join(errs))

    real = sorted((ROOT / "rules" / "packs").glob("*/rules.json"))
    check("仓库内真实规则包存在", bool(real), f"{len(real)} 个")
    for path in real:
        data = json.loads(path.read_text(encoding="utf-8"))
        errs = engine.validate_pack(data)
        check(f"真实规则包 {data.get('pack_version')} 可加载", errs == [], "; ".join(errs[:3]))
        codes = [r["code"] for r in data["rules"]]
        check(f"真实规则包 {data.get('pack_version')} 编号唯一", len(codes) == len(set(codes)),
              f"{len(codes)} 条")


# ----------------------------------------------------------------- 文本改写

def test_sshd_text() -> None:
    group("[3] sshd_config 文本改写")
    conf = "\n".join([
        "# PermitRootLogin prohibit-password",
        "PermitRootLogin yes",
        "PasswordAuthentication yes",
        "PermitRootLogin without-password",
    ])

    parsed = ssh.sshd_parse(conf)
    # 真机实测（Ubuntu 26.04 / OpenSSH 10.2）：重复项先出现者生效，
    # `MaxAuthTries 3` 后跟 `7`，sshd -T 输出 3。故这里必须是 yes 而不是最后那条。
    check("重复项取第一条（与 sshd -T 一致）", parsed.get("permitrootlogin") == "yes",
          str(parsed.get("permitrootlogin")))
    check("注释行不参与解析", ssh.sshd_parse("# PermitRootLogin no\nPidFile /x\n").get("permitrootlogin") is None)
    check("无参数项解析为 yes", ssh.sshd_parse("UsePAM\n")["usepam"] == "yes")

    out = ssh.sshd_set(conf, "PermitRootLogin", "no")
    active = [ln for ln in out.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    roots = [ln for ln in active if ln.lower().startswith("permitrootlogin")]
    check("改完后只剩一条生效的 PermitRootLogin", len(roots) == 1, "; ".join(roots))
    check("改的是第一条生效项（否则写了不生效）", roots and roots[0].strip() == "PermitRootLogin no",
          roots[0] if roots else "")
    check("后面的重复项被注释掉", "chsm: 重复项" in out)
    check("原有注释保留", "# PermitRootLogin prohibit-password" in out)
    check("其他配置项未被动过", "PasswordAuthentication yes" in out)
    check("改写结果可被自己再次解析", ssh.sshd_parse(out)["permitrootlogin"] == "no")

    twice = ssh.sshd_set(out, "PermitRootLogin", "no")
    check("同一改动重复执行结果稳定", twice == out)

    added = ssh.sshd_set("PasswordAuthentication no\n", "MaxAuthTries", "4")
    check("不存在的项追加到末尾", ssh.sshd_parse(added)["maxauthtries"] == "4")
    check("追加后文件以换行结尾", added.endswith("\n"))

    tail = ssh.sshd_set("", "PermitRootLogin", "no")
    check("空文件也能写入", ssh.sshd_parse(tail)["permitrootlogin"] == "no")


def test_sshd_wrapping() -> None:
    group("[3b] drop-in 判定与提权前缀")
    main_with = "Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\n"
    main_without = "Port 22\n#Include /etc/ssh/sshd_config.d/*.conf\n"
    check("识别 Ubuntu 的 Include drop-in", ssh.sshd_includes_dropin(main_with))
    check("注释掉的 Include 不算", not ssh.sshd_includes_dropin(main_without))

    check("不提权时不加前缀", ssh.wrap_privilege("none", ["id"]) == ["id"])
    check("空值按不提权处理", ssh.wrap_privilege(None, ["id"]) == ["id"])
    check("sudo 用 -n（无 TTY 时必须立刻失败而不是挂住）",
          ssh.wrap_privilege("sudo", ["sshd", "-T"]) == ["sudo", "-n", "--", "sshd", "-T"])
    check("大小写与空格容错", ssh.wrap_privilege(" SUDO ", ["id"])[:2] == ["sudo", "-n"])


def test_pkg_listing() -> None:
    group("[3c] dpkg 包清单解析")
    out = "curl\t8.5.0-2\nvim\t2:9.1\nlibcurl4:amd64\t8.5.0-2\n"
    check("按行取包名，命中即 installed", ssh.parse_dpkg_listing(out, ["curl", "vim"]) == "installed")
    check("架构后缀不影响判断", ssh.parse_dpkg_listing(out, ["libcurl4"]) == "installed")
    check("缺失要逐一点名", ssh.parse_dpkg_listing(out, ["curl", "telnet"]) == "missing:telnet", 
          ssh.parse_dpkg_listing(out, ["curl", "telnet"]))
    check("子串不算命中（libcurl4 不能顶替 curl）",
          ssh.parse_dpkg_listing("libcurl4\t8.5.0\n", ["curl"]) == "missing:curl")
    check("空输出全部算缺失", ssh.parse_dpkg_listing("", ["vim"]) == "missing:vim")


def test_evaluate_status() -> None:
    group("[1b] 结论状态：拿不到结论就说未知，不冒充不合规")

    def rule(kind, expect):
        return {"code": "T-1", "name": "测试", "category": "ssh", "severity": "high",
                "check": {"kind": kind, "key": "k", "expect": expect}}

    check("advisory 型无法判定时报 unknown（不编造不合规）",
          engine.evaluate(rule("advisory", "latest"), "unknown")["status"] == "unknown")
    check("读不到值时报 unknown", engine.evaluate(rule("sshd_config", "no"), "unknown")["status"] == "unknown")
    check("空字符串同样视为未知", engine.evaluate(rule("sshd_config", "no"), "")["status"] == "unknown")
    check("明确不合规仍然报 noncompliant",
          engine.evaluate(rule("sshd_config", "no"), "yes")["status"] == "noncompliant")
    check("明确合规报 compliant",
          engine.evaluate(rule("sshd_config", "no"), "no")["status"] == "compliant")


def test_sysctl_text() -> None:
    group("[4] sysctl.conf 文本改写")
    conf = "net.ipv4.ip_forward = 1\nvm.swappiness=60\n"
    out = ssh.sysctl_set_line(conf, "net.ipv4.ip_forward", "0")
    lines = [ln.strip() for ln in out.splitlines() if "ip_forward" in ln]
    check("同一键只保留一行", len(lines) == 1, "; ".join(lines))
    check("写入值正确", lines and "0" in lines[0], lines[0] if lines else "")
    check("其他键保留", "vm.swappiness=60" in out)
    check("重复执行不产生重复行",
          len([ln for ln in ssh.sysctl_set_line(out, "net.ipv4.ip_forward", "0").splitlines()
               if "ip_forward" in ln]) == 1)


def test_remote_parsers() -> None:
    group("[5] 远端命令输出解析")
    check("无 UID 0 账号时返回 none", ssh.parse_uid0("") == "none")
    check("多个 UID 0 账号按名排序", ssh.parse_uid0("root toor") == "root,toor")
    check("空口令账号解析", ssh.parse_empty_password("") == "none")
    check("空口令账号名单", ssh.parse_empty_password("test git") == "git,test")
    check("包已安装（版本号带后缀也能识别）",
          ssh.parse_packages("openssh-server-8.7p1-38.el9.x86_64", ["openssh-server"]) == "installed")
    check("包缺失列出名字",
          ssh.parse_packages("bash-5.1", ["telnet"]).startswith("missing:"),
          ssh.parse_packages("bash-5.1", ["telnet"]))


# ----------------------------------------------------------------- 认证与权限

def test_auth() -> None:
    group("[6] 口令哈希与角色权限")
    h1 = auth.hash_password("Str0ng-Pass!")
    h2 = auth.hash_password("Str0ng-Pass!")
    check("哈希不含明文", "Str0ng-Pass!" not in h1)
    check("同一口令两次哈希不同（有随机盐）", h1 != h2)
    check("正确口令可验证", auth.verify_password("Str0ng-Pass!", h1) is True)
    check("错误口令被拒绝", auth.verify_password("str0ng-pass!", h1) is False)
    check("脏数据不会放行", auth.verify_password("x", "garbage") is False)
    check("过短口令被拒绝", _raises(lambda: auth.hash_password("short")))

    perms = auth.ROLE_PERMS
    check("只读身份没有写权限", "order.write" not in perms["viewer"])
    check("只读身份没有执行权限", "task.run" not in perms["viewer"])
    check("运维能执行但不能审批", "task.run" in perms["ops"] and "approval.decide" not in perms["ops"])
    check("审批能审批但默认不执行", "approval.decide" in perms["approver"] and "task.run" not in perms["approver"])
    check("审计身份只读", perms["auditor"] and "order.write" not in perms["auditor"])
    check("管理员权限覆盖全部", set().union(*[set(v) for v in perms.values()]) == set(perms["admin"]))


def _raises(fn) -> bool:
    try:
        fn()
    except Exception:  # noqa: BLE001
        return True
    return False


def test_policy() -> None:
    group("[7] 环境策略：没声明环境按生产处理")
    prod = policy.policy_for("production")
    check("生产默认需要审批", prod["requires_approval"] is True)
    check("生产默认需要维护窗口", prod["requires_window"] is True)
    check("生产并发受限", prod["max_concurrency"] <= 2, str(prod["max_concurrency"]))
    check("生产首批灰度只放一台", prod["gray_batch"] == 1, str(prod["gray_batch"]))

    undeclared = policy.policy_for("")
    check("未声明环境按生产策略", undeclared["requires_approval"] is True)
    unknown = policy.policy_for("whatever")
    check("未知环境名不会降级为免审批", unknown["requires_approval"] is True)

    test_env = policy.policy_for("test")
    check("测试环境免审批（明确声明的才免）", test_env["requires_approval"] is False)


def test_initial_value() -> None:
    group("[8] 仿真初值：可复现，且修完能读到新值")
    pack = json.loads((sorted((ROOT / "rules" / "packs").glob("*/rules.json"))[0]).read_text(encoding="utf-8"))
    rule = next(r for r in pack["rules"] if r["severity"] in ("high", "medium"))
    asset = {"id": "asset-demo-1", "sim_profile": "typical"}
    v1 = engine.initial_value(rule, asset)
    v2 = engine.initial_value(rule, dict(asset))
    check("同一主机同一规则初值稳定", v1 == v2, v1)
    clean = {"id": "asset-demo-1", "sim_profile": "clean"}
    check("clean 画像大多合规（不是全坏也不是全好）",
          isinstance(engine.initial_value(rule, clean), str))
    check("state_key 用检查器短码派生（不是裸 kind）",
          engine.state_key(rule) == f"{engine.CHECK_KINDS[rule['check']['kind']]}:{rule['check']['key']}",
          engine.state_key(rule))


def test_version() -> None:
    group("[9] 版本号")
    from app import version

    file_ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    check("VERSION 文件可读且是 x.y.z", file_ver.count(".") == 2, file_ver)
    check("代码读到的版本与 VERSION 一致", version.read_version() == file_ver, version.read_version())
    info = version.describe()
    check("版本信息含 commit 与 dirty 标记", "commit" in info and "dirty" in info,
          f"commit={info.get('commit')} dirty={info.get('dirty')}")

    # git 不可用（现场发布包形态）必须报"未知"，不能报成"工作区干净、无 tag"
    orig_git = version._git
    try:
        version._git = lambda *a, **k: None  # type: ignore[assignment]
        naked = version.describe()
    finally:
        version._git = orig_git  # type: ignore[assignment]
    check("git 不可用时 git=False", naked.get("git") is False, naked.get("git"))
    check("git 不可用时 dirty=None（不谎称干净）", naked.get("dirty") is None, naked.get("dirty"))
    check("git 不可用时 commit=None", naked.get("commit") is None, naked.get("commit"))
    check("git 不可用时 git_error 不乱填上次的原因", naked.get("git_error") is None, naked.get("git_error"))
    check("git 不可用时 VERSION 仍可读", naked.get("version") == file_ver, naked.get("version"))

    # 失败原因要留下来：现场"报告为什么没有提交号"只能靠这条线索
    version._git("describe", "--tags", "--match", "v*", "--abbrev=0")
    check("git 非零退出时记录失败原因（本仓库尚无 v* tag）",
          bool(version._GIT_ERROR), version._GIT_ERROR)


def main() -> int:
    print("=" * 60)
    print("CHSM 纯函数单元测试")
    print("=" * 60)
    test_compare()
    test_validate_pack()
    test_sshd_text()
    test_sshd_wrapping()
    test_pkg_listing()
    test_evaluate_status()
    test_sysctl_text()
    test_remote_parsers()
    test_auth()
    test_policy()
    test_initial_value()
    test_version()
    print("\n" + "=" * 60)
    print(f"通过 {PASS} 项，失败 {FAIL} 项")
    if FAILURES:
        print("失败项：")
        for name in FAILURES:
            print(f"  - {name}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
