"""生成 CHSM-HSB 主机安全基线规则包 rp-2026.12.4 与配套蓝图。

CHSM-HSB（CHSM Host Security Baseline，CHSM 主机安全基线）是本平台自研的主机
安全基线标准：由平台定义控制域、等级（L1 基础合规 / L2 生产加固）与通用阈值，
统一抽象为本平台可执行的检查器/动作，不写任何 Shell 字符串。

对外映射三类公开行业标准（均为人工对照的近似映射，不构成测评/认证结论）：
- GB/T 22239-2019 网络安全等级保护基本要求 三级 安全计算环境（条款级）
- CIS Linux Benchmark（章节级，不锁定版本）
- ISO/IEC 27001:2022 Annex A 控制项（控制项参考映射）

运行：python scripts/build_baseline_pack.py
产物：rules/packs/rp-2026.12.4/rules.json
      rules/blueprints/bp-std-linux.json、bp-hardened-linux.json、bp-check-linux.json

说明（如实声明）：
- 具体阈值（口令有效期、复杂度、SSH 超时等）取业界通用推荐值，客户合同若约定
  不同数值，请在蓝图 overrides 或规则包副本中调整，不要直接改历史规则包；
- 平台 / 云控制台侧项目（安全组、云盘加密、快照、密钥对、云监控 Agent）不在主机内
  检查范围，见 docs/10-baseline-standards.md 的人工核对清单。
"""

from __future__ import annotations

import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACK_VERSION = "rp-2026.12.4"
RELEASED_AT = "2026-12-21"
PACK_DIR = ROOT / "rules" / "packs" / PACK_VERSION
BP_DIR = ROOT / "rules" / "blueprints"

ALL = ["rhel", "debian", "openeuler", "kylin", "suse"]
RHEL = ["rhel", "openeuler", "kylin"]  # 注：openEuler / 麒麟默认不一定启用 SELinux，FW-003 只放 rhel+kylin
FIREWALLD = RHEL + ["suse"]  # RHEL 系与 openSUSE 默认用 firewalld；Debian 系走 FW-002
SELINUX_FAMILY = ["rhel", "kylin"]

# 自研主标准 CHSM-HSB v1.0：L1 基础合规级（新机交付，28 条）/ L2 生产加固级（生产主机，全量 70 条）
STANDARDS = [
    {"id": "chsm-hsb", "name": "CHSM 主机安全基线 CHSM-HSB v1.0（CHSM Host Security Baseline）",
     "short": "CHSM-HSB", "version": "1.0",
     "levels": [
         {"id": "L1", "name": "基础合规级", "short": "L1 基础合规"},
         {"id": "L2", "name": "生产加固级", "short": "L2 生产加固"},
     ]},
    {"id": "djbh-2-l3", "name": "网络安全等级保护基本要求 三级（GB/T 22239-2019）安全计算环境",
     "short": "等保2.0三级"},
    {"id": "cis-linux", "name": "CIS Linux Benchmark（RHEL / Ubuntu 发行版基准）",
     "short": "CIS Linux"},
    {"id": "iso27001-2022", "name": "ISO/IEC 27001:2022 信息安全管理体系 Annex A 控制项（参考映射）",
     "short": "ISO 27001"},
]

# CHSM-HSB L1（基础合规级）规则集合
STD_CODES = [
    "SYS-001", "SYS-002",
    "ACCT-001", "ACCT-002", "ACCT-003", "ACCT-009", "ACCT-011",
    "ACCT-014", "ACCT-015", "ACCT-016",
    "SSH-001", "SSH-002", "SSH-003", "SSH-004", "SSH-006", "SSH-007",
    "SYSCTL-001", "SYSCTL-009", "SYSCTL-010",
    "SVC-001", "SVC-002", "SVC-003",
    "FW-001", "FW-002",
    "LOG-001", "PKG-001", "KERN-001",
    "PORT-001", "PORT-002", "PORT-003",
    "CLOUD-001", "CLOUD-002",
]

# ISO/IEC 27001:2022 Annex A 控制项参考映射（按控制域归类，非认证结论）
ISO_MAP = {
    "SYS-001": ["A.8.17"], "SYS-002": ["A.8.17"],
    "ACCT-001": ["A.5.18", "A.8.2"], "ACCT-002": ["A.5.17", "A.8.5"],
    "ACCT-003": ["A.5.15"], "ACCT-004": ["A.5.15", "A.5.17"],
    "ACCT-005": ["A.5.15"], "ACCT-006": ["A.5.15", "A.5.17"],
    "ACCT-007": ["A.5.18", "A.8.2"], "ACCT-008": ["A.5.18"],
    "ACCT-009": ["A.5.17"], "ACCT-010": ["A.5.17"], "ACCT-011": ["A.5.17"],
    "ACCT-012": ["A.5.17"], "ACCT-013": ["A.5.17", "A.8.24"],
    "ACCT-014": ["A.5.17"], "ACCT-015": ["A.5.17"], "ACCT-016": ["A.8.15"],
    "ACCT-017": ["A.8.20"],
    "SSH-001": ["A.8.2", "A.8.5"], "SSH-002": ["A.8.5"], "SSH-003": ["A.8.5"],
    "SSH-004": ["A.8.5"], "SSH-005": ["A.8.5"], "SSH-006": ["A.8.5"],
    "SSH-007": ["A.8.9"], "SSH-008": ["A.8.20"], "SSH-009": ["A.8.5"],
    "SSH-010": ["A.8.5"], "SSH-011": ["A.8.15"], "SSH-012": ["A.8.20"],
    "SYSCTL-001": ["A.8.20"], "SYSCTL-002": ["A.8.20"], "SYSCTL-003": ["A.8.20"],
    "SYSCTL-004": ["A.8.20"], "SYSCTL-005": ["A.8.20"], "SYSCTL-006": ["A.8.20"],
    "SYSCTL-007": ["A.8.20"], "SYSCTL-008": ["A.8.20"], "SYSCTL-009": ["A.8.20"],
    "SYSCTL-010": ["A.8.9"], "SYSCTL-011": ["A.8.9"], "SYSCTL-012": ["A.8.9"],
    "SYSCTL-013": ["A.8.9"], "SYSCTL-014": ["A.8.9"],
    "SYSCTL-015": ["A.8.20"], "SYSCTL-016": ["A.8.20"], "SYSCTL-017": ["A.8.20"], "SYSCTL-018": ["A.8.20"],
    "SVC-001": ["A.8.9"], "SVC-002": ["A.8.9"], "SVC-003": ["A.8.9"],
    "SVC-004": ["A.8.9"], "SVC-005": ["A.8.9"],
    "FW-001": ["A.8.20"], "FW-002": ["A.8.20"], "FW-003": ["A.8.9"], "FW-004": ["A.8.9"],
    "LOG-001": ["A.8.15"], "LOG-002": ["A.8.15"], "LOG-003": ["A.8.15"],
    "LOG-004": ["A.8.15"], "LOG-005": ["A.8.15"], "LOG-006": ["A.8.15"],
    "MOD-001": ["A.8.9"], "PKG-001": ["A.8.9"], "KERN-001": ["A.8.8"],
    "PORT-001": ["A.8.20"], "PORT-002": ["A.8.20"], "PORT-003": ["A.8.20"],
    "CLOUD-001": ["A.8.20", "A.8.22"], "CLOUD-002": ["A.8.20", "A.8.22"],
}


def refs(djbh: str | None = None, cis: str | None = None) -> list[str]:
    """行业标准引用（自研 CHSM-HSB 与 ISO 27001 在 rule() 中统一补齐）。"""
    out: list[str] = []
    if djbh:
        out.append(f"djbh-2-l3#{djbh}")
    if cis:
        out.append(f"cis-linux#{cis}")
    return out


def rem(action, value, mode, rollback="auto", restart=False, note="", sep=None) -> dict:
    d = {"action": action, "value": value, "mode": mode, "requires_restart": restart,
         "rollback": rollback, "note": note}
    if sep:
        d["sep"] = sep
    return d


def manual(note: str, rollback: str = "manual", restart: bool = False) -> dict:
    return {"action": None, "mode": "manual", "requires_restart": restart, "rollback": rollback, "note": note}


def rule(code, name, cat, cat_label, severity, applies_to, rationale, check, remediate, sim, standards):
    hsb = ["chsm-hsb#L1", "chsm-hsb#L2"] if code in STD_CODES else ["chsm-hsb#L2"]
    iso = [f"iso27001-2022#{c}" for c in ISO_MAP[code]]
    return {
        "code": code, "name": name, "category": cat, "category_label": cat_label, "severity": severity,
        "applies_to": applies_to, "rationale": rationale, "check": check, "remediate": remediate,
        "sim": sim, "standards": [*hsb, *standards, *iso],
    }


RULES: list[dict] = []


# ============================================================ 系统信息

RULES += [
    rule("SYS-001", "时区与时间同步", "system", "系统信息", "low", ALL,
         "时间不一致会导致日志无法对齐、证书校验失败、审计追溯失真。",
         {"kind": "timezone", "key": "Timezone", "expect": "Asia/Shanghai",
          "display": "时区 {value}", "target_display": "时区 Asia/Shanghai"},
         rem("set_timezone", "Asia/Shanghai", "auto", note="只改系统时区，不改变业务进程的本地时间计算方式。"),
         {"good": "Asia/Shanghai", "bad": ["Etc/UTC", "UTC"], "weight": 45},
         refs(cis="1")),
    rule("SYS-002", "时间同步服务开机自启", "system", "系统信息", "low", ALL,
         "chronyd 未启用时，主机重启后时间会漂移，影响证书校验与日志对齐。",
         {"kind": "service_state", "key": "chronyd", "expect": "enabled",
          "display": "chronyd 开机自启：{value}", "target_display": "chronyd 已启用"},
         rem("enable_service", "enabled", "auto",
             note="平台先读取当前状态再决定动作；若目标机使用 systemd-timesyncd，请登记豁免或改规则。"),
         {"good": "enabled", "bad": ["disabled", "static"], "weight": 40},
         refs(cis="2")),
]

# ============================================================ 账户与口令

RULES += [
    rule("ACCT-001", "UID 0 账户唯一", "account", "账户与口令", "high", ALL,
         "除 root 外的 UID 0 账户等价于超级用户，通常是后门或误配。",
         {"kind": "account_check", "key": "uid0_unique", "expect": "root",
          "display": "UID 0 账户：{value}", "target_display": "仅 root"},
         None,
         {"good": "root", "bad": ["root,svc_legacy", "root,admin2"], "weight": 22},
         refs("8.1.4.1", "5")),
    rule("ACCT-002", "无空口令账户", "account", "账户与口令", "critical", ALL,
         "空口令账户可被直接登录，属于最高风险项。",
         {"kind": "account_check", "key": "empty_password", "expect": "none",
          "display": "空口令账户：{value}", "target_display": "无空口令账户"},
         None,
         {"good": "none", "bad": ["svc_legacy", "test01"], "weight": 18},
         refs("8.1.4.1", "5")),
    rule("ACCT-003", "/etc/passwd 权限", "account", "账户与口令", "medium", ALL,
         "/etc/passwd 权限过宽会让普通用户篡改账户信息。",
         {"kind": "file_permission", "key": "/etc/passwd", "expect": "644", "op": "eq",
          "display": "/etc/passwd 权限 {value}", "target_display": "/etc/passwd 权限 644"},
         rem("set_file_mode", "644", "confirm", note="改权限不影响已有会话；回滚按原权限恢复。"),
         {"good": "644", "bad": ["666", "664", "600"], "weight": 22},
         refs("8.1.4.2", "5")),
    rule("ACCT-004", "/etc/shadow 权限", "account", "账户与口令", "high", ALL,
         "/etc/shadow 保存口令哈希，权限不得向其他用户或组开放（标准为 640 root:shadow 或更严格）。",
         {"kind": "file_permission", "key": "/etc/shadow", "expect": "640", "op": "no_more",
          "display": "/etc/shadow 权限 {value}", "target_display": "/etc/shadow 权限不宽于 640"},
         rem("set_file_mode", "600", "confirm",
             note="仅属主可读；修正后请确认 /etc/shadow 属主为 root、属组为 root 或 shadow。"),
         {"good": "640", "bad": ["644", "666", "650"], "weight": 26},
         refs("8.1.4.2", "5")),
    rule("ACCT-005", "/etc/group 权限", "account", "账户与口令", "medium", ALL,
         "/etc/group 权限过宽可被篡改，用于把账号加入特权组。",
         {"kind": "file_permission", "key": "/etc/group", "expect": "644", "op": "eq",
          "display": "/etc/group 权限 {value}", "target_display": "/etc/group 权限 644"},
         rem("set_file_mode", "644", "confirm", note="回滚按原权限恢复。"),
         {"good": "644", "bad": ["666", "664"], "weight": 20},
         refs("8.1.4.2", "5")),
    rule("ACCT-006", "/etc/gshadow 权限", "account", "账户与口令", "medium", ALL,
         "/etc/gshadow 保存组口令与管理信息，权限不得宽于 640。",
         {"kind": "file_permission", "key": "/etc/gshadow", "expect": "640", "op": "no_more",
          "display": "/etc/gshadow 权限 {value}", "target_display": "/etc/gshadow 权限不宽于 640"},
         rem("set_file_mode", "600", "confirm", note="修正后属主为 root、属组为 root 或 shadow。"),
         {"good": "640", "bad": ["644", "666"], "weight": 20},
         refs("8.1.4.2", "5")),
    rule("ACCT-007", "GID 0 账户唯一", "account", "账户与口令", "medium", ALL,
         "除 root 外拥有 GID 0 的账户同样属于特权组，应清理。",
         {"kind": "account_check", "key": "gid0_unique", "expect": "root",
          "display": "GID 0 账户：{value}", "target_display": "仅 root"},
         None,
         {"good": "root", "bad": ["root,ops2", "root,app"], "weight": 18},
         refs("8.1.4.1", "5")),
    rule("ACCT-008", "系统账户禁止登录 shell", "account", "账户与口令", "medium", ALL,
         "系统内置账户（UID<1000）应使用 nologin/false，避免被用于交互登录或提权。",
         {"kind": "account_check", "key": "system_shell", "expect": "none",
          "display": "可登录的系统账户：{value}", "target_display": "系统账户均不可登录"},
         None,
         {"good": "none", "bad": ["games,ftp", "daemon"], "weight": 22},
         refs("8.1.4.1", "5")),
    rule("ACCT-009", "口令最长有效期", "account", "账户与口令", "medium", ALL,
         "口令长期不更换会放大泄露后的影响面；业界通用基线通常要求不超过 90 天。",
         {"kind": "config_value", "key": "/etc/login.defs", "param": "PASS_MAX_DAYS", "expect": "90", "op": "le",
          "display": "PASS_MAX_DAYS = {value}", "target_display": "PASS_MAX_DAYS ≤ 90"},
         rem("set_config", "90", "confirm", sep="space",
             note="修改 /etc/login.defs 只影响新建用户与后续 chage 行为；存量账号请执行 chage -M 90 逐一收紧。"),
         {"good": "90", "bad": ["99999", "0", "180"], "weight": 42},
         refs("8.1.4.1", "5")),
    rule("ACCT-010", "口令最短修改间隔", "account", "账户与口令", "low", ALL,
         "允许立即反复改口令会绕过口令历史策略。",
         {"kind": "config_value", "key": "/etc/login.defs", "param": "PASS_MIN_DAYS", "expect": "1", "op": "ge",
          "display": "PASS_MIN_DAYS = {value}", "target_display": "PASS_MIN_DAYS ≥ 1"},
         rem("set_config", "1", "confirm", sep="space",
             note="与口令历史配合使用；存量账号需执行 chage -m 1。"),
         {"good": "1", "bad": ["0", "-1"], "weight": 26},
         refs(cis="5")),
    rule("ACCT-011", "口令最短长度", "account", "账户与口令", "medium", ALL,
         "过短口令易被暴力破解；等保三级与行业通用基线一般要求至少 8 位。",
         {"kind": "config_value", "key": "/etc/security/pwquality.conf", "param": "minlen", "expect": "8", "op": "ge",
          "display": "pwquality minlen = {value}", "target_display": "pwquality minlen ≥ 8"},
         rem("set_config", "8", "confirm", sep="equals",
             note="需要目标机安装 libpwquality / libpam-pwquality 且 PAM 已引用 pam_pwquality.so；"
                  "若文件不存在会新建。修改后仅对新设口令生效。"),
         {"good": "8", "bad": ["5", "6", "missing"], "weight": 38},
         refs("8.1.4.1", "5")),
    rule("ACCT-012", "口令复杂度要求", "account", "账户与口令", "medium", ALL,
         "单一字符类型的口令熵不足，通用基线通常要求大写/小写/数字/符号四类中至少三类，等保三级要求更严。",
         {"kind": "config_value", "key": "/etc/security/pwquality.conf", "param": "minclass", "expect": "4", "op": "ge",
          "display": "pwquality minclass = {value}", "target_display": "pwquality minclass ≥ 4（或按合同调整为 3）"},
         rem("set_config", "4", "confirm", sep="equals",
             note="需要 libpwquality / libpam-pwquality 生效；minclass=4 表示四类字符均需包含，"
                  "如客户合同允许三类可在蓝图 overrides 调整 expect。"),
         {"good": "4", "bad": ["2", "3", "0"], "weight": 32},
         refs("8.1.4.1", "5")),
    rule("ACCT-013", "root 口令哈希算法", "account", "账户与口令", "medium", ALL,
         "MD5/SHA-256 已不推荐用于口令存储，应使用 SHA-512（$6$）或 yescrypt（$y$）。",
         {"kind": "account_check", "key": "root_hash_algo", "expect": "sha512,yescrypt", "op": "in",
          "display": "root 口令哈希算法：{value}", "target_display": "sha512 或 yescrypt"},
         None,
         {"good": "sha512", "bad": ["md5", "sha256", "locked"], "weight": 18},
         refs("8.1.4.1", "5")),
    rule("ACCT-014", "PAM 口令复杂度策略", "account", "账户与口令", "medium", RHEL,
         "只在 pwquality.conf 配参数还不够：PAM 未引用 pam_pwquality.so 或参数被覆盖时策略不生效。"
         "按规范要求 PAM 层强制：最多重试 3 次、最短 8 位、与旧口令至少 3 位不同、"
         "同时包含大写/小写/数字/特殊字符，且对 root 生效（对应麒麟 V10 等 RHEL 系 /etc/pam.d/system-auth）。",
         {"kind": "pam_policy", "key": "/etc/pam.d/system-auth", "param": "password:pam_pwquality.so",
          "expect": "retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root",
          "display": "PAM 口令策略参数：{value}",
          "target_display": "pam_pwquality.so retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root"},
         rem("set_pam_policy",
             "password requisite pam_pwquality.so retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root",
             "confirm",
             note="修改 /etc/pam.d/system-auth 中 pam_pwquality.so 行的参数（原文件先备份，未安装该 PAM 模块时拒绝写入）；"
                  "仅对之后新设置的口令生效，不影响已有口令与登录。"),
         {"good": "retry=3 minlen=8 difok=3 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1 enforce_for_root",
          "bad": ["retry=3 minlen=6 difok=0 ucredit=0 lcredit=0 dcredit=0 ocredit=0", "unset"],
          "weight": 48},
         refs("8.1.4.1", "5")),
    rule("ACCT-015", "PAM 登录失败锁定", "account", "账户与口令", "medium", RHEL,
         "口令连续失败不受限会被在线爆破；按规范要求连续失败 5 次锁定 180 秒并记录失败审计。"
         "新版 RHEL 系（CTyunOS / RHEL 8+ / openEuler 新版本 / 麒麟新版本）默认使用 pam_faillock.so"
         "（preauth / authfail / authsucc 三行 + account 段引用），旧版（麒麟 V10 等）使用 pam_tally2.so。"
         "平台按目标机实际安装并启用的 PAM 模块检查与配置，不强行写入目标机未安装的模块。",
         {"kind": "pam_lockout", "key": "/etc/pam.d/system-auth",
          "expect": "audit deny=5 unlock_time=180",
          "display": "登录失败锁定参数：{value}",
          "target_display": "连续 5 次登录失败锁定 180 秒（按目标机实际启用的 pam_faillock.so 或 pam_tally2.so 配置）"},
         rem("set_pam_lockout",
             "audit deny=5 unlock_time=180",
             "confirm",
             note="按目标机实际安装并已配置的 PAM 模块设置登录失败锁定：新版系统用 pam_faillock.so（同步改写 preauth/authfail/authsucc "
                  "行参数并确保 account 段引用），旧版用 pam_tally2.so；存在 /etc/pam.d/password-auth 且启用了同一模块时一并更新（sshd 认证使用）。"
                  "修改前备份原文件；目标机未安装 pam_faillock.so 与 pam_tally2.so 时拒绝写入。仅影响之后新发起的登录认证。"),
         {"good": "audit deny=5 unlock_time=180", "bad": ["audit deny=3 unlock_time=60", "unset"], "weight": 45},
         refs("8.1.4.1", "5")),
    rule("ACCT-016", "命令历史记录审计增强", "account", "账户与口令", "low", ALL,
         "为交互命令历史增加时间戳、扩大容量并持久化追加，便于事后按时间追溯操作来源；"
         "按规范在 root 的 ~/.bashrc 中配置 HISTTIMEFORMAT、HISTFILESIZE=2000、HISTSIZE=1000 与 histappend。",
         {"kind": "file_lines", "key": "/root/.bashrc",
          "required": 'HISTTIMEFORMAT="%Y-%m-%d %H:%M:%S ",HISTFILESIZE=2000,HISTSIZE=1000,shopt -s histappend',
          "expect": "完整",
          "display": "历史记录配置：{value}",
          "target_display": "HISTTIMEFORMAT/HISTFILESIZE=2000/HISTSIZE=1000/histappend 均已配置"},
         rem("append_lines",
             'HISTTIMEFORMAT="%Y-%m-%d %H:%M:%S ",HISTFILESIZE=2000,HISTSIZE=1000,shopt -s histappend',
             "confirm",
             note="在 /root/.bashrc 末尾补齐缺失的配置行（已存在的行不会重复追加），新登录的交互 shell 生效；"
                  "如需覆盖全部用户，可把同样的行加入 /etc/bashrc 或 /etc/profile.d/ 下的脚本。"),
         {"good": "完整", "bad": ["缺失：HISTTIMEFORMAT", "缺失：HISTTIMEFORMAT；histappend"], "weight": 40},
         refs("8.1.4.3", "4")),
    rule("ACCT-017", "系统资源限制（nofile/nproc）", "system", "系统信息", "low", ALL,
         "按规范提高文件句柄与进程数上限：root nofile 65535，普通用户 nofile/nproc 10240，"
         "避免高并发服务因默认限制出现 'Too many open files' 或无法创建进程。",
         {"kind": "file_lines", "key": "/etc/security/limits.conf",
          "required": "root soft nofile 65535,root hard nofile 65535,* soft nofile 10240,* hard nofile 10240,* soft nproc 10240,* hard nproc 10240",
          "expect": "完整",
          "display": "系统资源限制：{value}",
          "target_display": "root nofile 65535；* nofile/nproc 10240（soft/hard）"},
         rem("append_lines",
             "root soft nofile 65535,root hard nofile 65535,* soft nofile 10240,* hard nofile 10240,* soft nproc 10240,* hard nproc 10240",
             "auto",
             note="在 /etc/security/limits.conf 末尾补齐缺失项（已有项不重复追加），对之后新登录会话生效，"
                  "不影响当前已建立会话与正在运行的服务。"),
         {"good": "完整", "bad": ["缺失：* soft nofile 10240；* hard nofile 10240"], "weight": 35},
         refs("8.1.4.4", "1")),
]

# ============================================================ SSH

RULES += [
    rule("SSH-001", "禁止 root 直接登录", "ssh", "SSH 配置", "high", ALL,
         "root 直接登录放大了口令爆破与密钥泄露的影响面。",
         {"kind": "sshd_config", "key": "PermitRootLogin", "expect": "no",
          "display": "PermitRootLogin {value}", "target_display": "PermitRootLogin no"},
         rem("set_sshd", "no", "confirm",
             note="变更前备份 sshd_config；写入后先 sshd -t / sshd -T 校验，通过才 reload。"
                  "请确认存在可用的普通运维账号与 sudo。"),
         {"good": "no", "bad": ["yes", "prohibit-password"], "weight": 58},
         refs("8.1.4.2", "5")),
    rule("SSH-002", "禁用口令认证（仅密钥）", "ssh", "SSH 配置", "high", ALL,
         "口令认证是暴力破解的主要入口。",
         {"kind": "sshd_config", "key": "PasswordAuthentication", "expect": "no",
          "display": "PasswordAuthentication {value}", "target_display": "PasswordAuthentication no"},
         rem("set_sshd", "no", "confirm",
             note="高危断连点：执行前必须确认至少一把可用公钥已就位，且存在带外控制台（VNC/串口）。"),
         {"good": "no", "bad": ["yes"], "weight": 62},
         refs("8.1.4.1", "5")),
    rule("SSH-003", "SSH 空闲会话超时", "ssh", "SSH 配置", "medium", ALL,
         "长期挂起的会话容易被旁人接管；ClientAliveInterval 建议不超过 300 秒。",
         {"kind": "sshd_config", "key": "ClientAliveInterval", "expect": "300", "op": "le",
          "display": "ClientAliveInterval {value}", "target_display": "ClientAliveInterval ≤ 300"},
         rem("set_sshd", "300", "auto", note="仅影响空闲会话回收，不改变认证方式。"),
         {"good": "300", "bad": ["0", "unset", "600"], "weight": 48},
         refs(cis="5")),
    rule("SSH-004", "SSH 最大认证尝试次数", "ssh", "SSH 配置", "medium", ALL,
         "限制尝试次数可显著降低在线爆破成功率；建议不超过 4 次。",
         {"kind": "sshd_config", "key": "MaxAuthTries", "expect": "4", "op": "le",
          "display": "MaxAuthTries {value}", "target_display": "MaxAuthTries ≤ 4"},
         rem("set_sshd", "4", "auto", note="对正常密钥登录无影响。"),
         {"good": "4", "bad": ["6", "unset", "10"], "weight": 45},
         refs("8.1.4.4", "5")),
    rule("SSH-005", "SSH 会话存活探测次数", "ssh", "SSH 配置", "low", ALL,
         "ClientAliveCountMax 过大时，失联客户端会长时间占用会话；建议不超过 3 次。",
         {"kind": "sshd_config", "key": "ClientAliveCountMax", "expect": "3", "op": "le",
          "display": "ClientAliveCountMax {value}", "target_display": "ClientAliveCountMax ≤ 3"},
         rem("set_sshd", "3", "auto", note="与 ClientAliveInterval 配合使用。"),
         {"good": "3", "bad": ["6", "unset", "10"], "weight": 38},
         refs(cis="5")),
    rule("SSH-006", "禁止空口令登录", "ssh", "SSH 配置", "high", ALL,
         "PermitEmptyPasswords yes 允许空口令账户直接登录。",
         {"kind": "sshd_config", "key": "PermitEmptyPasswords", "expect": "no",
          "display": "PermitEmptyPasswords {value}", "target_display": "PermitEmptyPasswords no"},
         rem("set_sshd", "no", "auto", note="主流发行版默认应为 no；若被改为 yes 需立即纠正。"),
         {"good": "no", "bad": ["yes"], "weight": 30},
         refs("8.1.4.1", "5")),
    rule("SSH-007", "禁用 SSH X11 转发", "ssh", "SSH 配置", "low", ALL,
         "X11 转发会扩大攻击面并可能泄露图形会话数据。",
         {"kind": "sshd_config", "key": "X11Forwarding", "expect": "no",
          "display": "X11Forwarding {value}", "target_display": "X11Forwarding no"},
         rem("set_sshd", "no", "auto", note="服务器通常不需要 X11 转发。"),
         {"good": "no", "bad": ["yes"], "weight": 30},
         refs(cis="5")),
    rule("SSH-008", "禁用 TCP 转发", "ssh", "SSH 配置", "medium", ALL,
         "允许任意 TCP 转发可被用来绕过网络访问控制、做内网穿透。",
         {"kind": "sshd_config", "key": "AllowTcpForwarding", "expect": "no",
          "display": "AllowTcpForwarding {value}", "target_display": "AllowTcpForwarding no"},
         rem("set_sshd", "no", "confirm",
             note="如运维依赖 SSH 隧道（如跳板、端口转发），请登记豁免或改为 local 限制。"),
         {"good": "no", "bad": ["yes", "all"], "weight": 34},
         refs("8.1.4.4", "5")),
    rule("SSH-009", "忽略 rhosts 信任", "ssh", "SSH 配置", "medium", ALL,
         "rhosts 基于主机名/IP 信任，可被伪造来源绕过认证。",
         {"kind": "sshd_config", "key": "IgnoreRhosts", "expect": "yes",
          "display": "IgnoreRhosts {value}", "target_display": "IgnoreRhosts yes"},
         rem("set_sshd", "yes", "auto", note="默认为 yes，显式写入避免被覆盖。"),
         {"good": "yes", "bad": ["no"], "weight": 24},
         refs(cis="5")),
    rule("SSH-010", "禁用主机基认证", "ssh", "SSH 配置", "medium", ALL,
         "HostbasedAuthentication 依赖主机密钥与 rhosts，配置不当易被冒用。",
         {"kind": "sshd_config", "key": "HostbasedAuthentication", "expect": "no",
          "display": "HostbasedAuthentication {value}", "target_display": "HostbasedAuthentication no"},
         rem("set_sshd", "no", "auto", note="与 IgnoreRhosts 配套。"),
         {"good": "no", "bad": ["yes"], "weight": 24},
         refs(cis="5")),
    rule("SSH-011", "SSH 日志级别", "ssh", "SSH 配置", "low", ALL,
         "LogLevel 过低会丢失登录失败、密钥指纹等审计所需信息。",
         {"kind": "sshd_config", "key": "LogLevel", "expect": "INFO,VERBOSE", "op": "in",
          "display": "LogLevel {value}", "target_display": "LogLevel 为 INFO 或 VERBOSE"},
         rem("set_sshd", "VERBOSE", "auto", note="VERBOSE 会记录密钥指纹，便于审计登录来源。"),
         {"good": "VERBOSE", "bad": ["QUIET", "ERROR", "FATAL"], "weight": 28},
         refs("8.1.4.3", "4")),
    rule("SSH-012", "SSH 监听端口非默认（规范 51958）", "ssh", "SSH 配置", "low", ALL,
         "按操作系统安全配置规范将 SSH 默认 22 端口改为非默认端口（规范示例 51958），降低自动化扫描与爆破命中率。"
         "平台不自动改端口：改端口同时涉及防火墙放行、SELinux 端口标签与平台自身的接入端口，"
         "远程自动执行一旦任一步失败就会失联，必须人工在带外控制台/维护窗口处理。",
         {"kind": "sshd_config", "key": "Port", "expect": "51958",
          "display": "SSH 监听端口 {value}", "target_display": "SSH 监听端口 51958（按规范）"},
         manual("平台不自动修改 SSH 端口。人工步骤：1) 防火墙放行 51958/tcp 并移除 22（firewalld："
                "firewall-cmd --permanent --add-port=51958/tcp && firewall-cmd --reload；iptables 规则同步调整）；"
                "2) SELinux 为 enforcing 时先 semanage port -a -t ssh_port_t -p tcp 51958；"
                "3) sshd_config 写入 Port 51958，sshd -t 校验后 reload；"
                "4) 验证 51958 可登录后，在平台「编辑主机」把 SSH 端口改为 51958。"),
         {"good": "51958", "bad": ["22", "2222"], "weight": 35},
         refs("8.1.4.2", "5")),
]

# ============================================================ 内核网络参数

SYSCTL_RULES = [
    ("SYSCTL-001", "关闭 IP 转发", "net.ipv4.ip_forward", "0", "eq", "auto",
     "非路由主机开启转发会被用于横向穿透；容器/路由/NAT 主机需登记豁免。", "8.1.4.4", "3"),
    ("SYSCTL-002", "忽略所有接口 ICMP 重定向", "net.ipv4.conf.all.accept_redirects", "0", "eq", "auto",
     "接受重定向可能被利用篡改路由表。", "8.1.4.4", "3"),
    ("SYSCTL-003", "忽略默认接口 ICMP 重定向", "net.ipv4.conf.default.accept_redirects", "0", "eq", "auto",
     "新网卡继承默认配置，同样不能接受重定向。", "8.1.4.4", "3"),
    ("SYSCTL-004", "禁止发送 ICMP 重定向", "net.ipv4.conf.all.send_redirects", "0", "eq", "auto",
     "主机不应充当路由器发送重定向。", "8.1.4.4", "3"),
    ("SYSCTL-005", "禁止接受源路由", "net.ipv4.conf.all.accept_source_route", "0", "eq", "auto",
         "源路由可被用于绕过路径上的访问控制。", "8.1.4.4", "3"),
    ("SYSCTL-006", "忽略 ICMP 广播请求", "net.ipv4.icmp_echo_ignore_broadcasts", "1", "eq", "auto",
     "避免主机被用作 Smurf 放大攻击的反射源。", "8.1.4.4", "3"),
    ("SYSCTL-007", "记录伪造源地址报文", "net.ipv4.conf.all.log_martians", "1", "eq", "auto",
     "记录源地址不可路由的报文，便于发现地址伪造与扫描。", "8.1.4.3", "3"),
    ("SYSCTL-008", "启用严格反向路径校验", "net.ipv4.conf.all.rp_filter", "1", "eq", "auto",
     "丢弃源地址与路由不一致的报文，缓解 IP 伪造。", "8.1.4.4", "3"),
    ("SYSCTL-009", "启用 SYN Cookie 防护", "net.ipv4.tcp_syncookies", "1", "eq", "auto",
     "在 SYN 队列耗尽时仍能维持服务，缓解 SYN Flood。", "8.1.4.4", "3"),
    ("SYSCTL-010", "启用地址空间布局随机化", "kernel.randomize_va_space", "2", "eq", "auto",
     "ASLR 增加内存破坏类漏洞的利用难度。", "8.1.4.4", "1"),
    ("SYSCTL-011", "禁用 suid 进程核心转储", "fs.suid_dumpable", "0", "eq", "auto",
         "特权进程 core dump 可能泄露敏感内存数据。", "8.1.4.4", "1"),
    ("SYSCTL-012", "限制 dmesg 访问", "kernel.dmesg_restrict", "1", "eq", "auto",
     "内核日志可能泄露地址与驱动信息，仅允许 root 读取。", "8.1.4.4", "1"),
    ("SYSCTL-013", "隐藏内核指针", "kernel.kptr_restrict", "1", "ge", "auto",
     "避免 /proc/kallsyms 向普通用户暴露内核地址。", "8.1.4.4", "1"),
    ("SYSCTL-014", "限制 ptrace 附加范围", "kernel.yama.ptrace_scope", "1", "ge", "auto",
         "防止低权限进程附加调试其它进程；部分内核未启用 yama 时读数未知，不判不合规。", "8.1.4.4", "1"),
    ("SYSCTL-015", "消息队列单条消息上限", "kernel.msgmax", "65536", "eq", "auto",
     "按操作系统安全配置规范设置 POSIX/System V 消息队列单条消息上限为 65536 字节。", "8.1.4.4", "3"),
    ("SYSCTL-016", "消息队列队列字节上限", "kernel.msgmnb", "65536", "eq", "auto",
     "按操作系统安全配置规范设置消息队列字节上限为 65536 字节。", "8.1.4.4", "3"),
    ("SYSCTL-017", "禁用 IPv6（全局）", "net.ipv6.conf.all.disable_ipv6", "1", "eq", "confirm",
     "按操作系统安全配置规范关闭 IPv6，减少协议栈攻击面；如业务依赖 IPv6（v6 监听、容器网络等）请登记豁免。"
     "运行时写入后立即生效，并持久化到 /etc/sysctl.d/99-chsm.conf。", "8.1.4.4", "3"),
    ("SYSCTL-018", "禁用 IPv6（默认接口）", "net.ipv6.conf.default.disable_ipv6", "1", "eq", "confirm",
     "新创建的网卡继承默认 IPv6 开关，与 SYSCTL-017 配套设置。", "8.1.4.4", "3"),
]
for code, name, key, expect, op, mode, why, djbh, cis in SYSCTL_RULES:
    sign = {"ge": "≥ ", "le": "≤ ", "eq": ""}.get(op, "")
    RULES.append(rule(
        code, name, "kernel", "内核参数", "medium" if code not in ("SYSCTL-013", "SYSCTL-014") else "low", ALL,
        why,
        {"kind": "sysctl", "key": key, "expect": expect, "op": op,
         "display": f"{key} = {{value}}", "target_display": f"{key} = {sign}{expect}"},
        rem("set_sysctl", expect, mode, note="运行时生效并写入 /etc/sysctl.d/99-chsm.conf；回滚同时恢复运行时值与持久化文件。"),
        {"good": expect, "bad": ["1" if expect == "0" else "0", "unset"], "weight": 36},
        refs(djbh, cis),
    ))

# ============================================================ 服务与防火墙

RULES += [
    rule("SVC-001", "停用明文远程服务 telnet", "service", "系统服务", "high", ALL,
         "telnet 明文传输凭据；不存在该服务视为满足。",
         {"kind": "service_state", "key": "telnet.socket", "expect": "disabled",
          "display": "telnet.socket：{value}", "target_display": "telnet.socket 已停用"},
         rem("disable_service", "disabled", "auto",
             note="停用前记录原 enable 状态，回滚可恢复；不会影响 sshd。目标机不存在该 unit 时视为无操作，不计入已变更。"),
         {"good": "disabled", "bad": ["enabled", "active"], "weight": 28},
         refs("8.1.4.4", "2")),
    rule("SVC-002", "停用明文远程服务 rsh", "service", "系统服务", "high", ALL,
         "rsh/rlogin 明文且基于主机信任，风险极高。",
         {"kind": "service_state", "key": "rsh.socket", "expect": "disabled",
          "display": "rsh.socket：{value}", "target_display": "rsh.socket 已停用"},
         rem("disable_service", "disabled", "auto", note="不存在该 unit 时视为无操作，不触发回滚。"),
         {"good": "disabled", "bad": ["enabled", "active"], "weight": 22},
         refs("8.1.4.4", "2")),
    rule("SVC-003", "停用 TFTP 服务", "service", "系统服务", "medium", ALL,
         "TFTP 无认证且明文，常被用于内网横向传输载荷。",
         {"kind": "service_state", "key": "tftp.socket", "expect": "disabled",
          "display": "tftp.socket：{value}", "target_display": "tftp.socket 已停用"},
         rem("disable_service", "disabled", "auto", note="不存在该 unit 时视为无操作。"),
         {"good": "disabled", "bad": ["enabled", "active"], "weight": 22},
         refs("8.1.4.4", "2")),
    rule("SVC-004", "停用 avahi 零配置服务", "service", "系统服务", "low", ALL,
         "avahi-daemon 广播主机信息并暴露 mDNS 端口，服务器通常不需要。",
         {"kind": "service_state", "key": "avahi-daemon", "expect": "disabled",
          "display": "avahi-daemon：{value}", "target_display": "avahi-daemon 已停用"},
         rem("disable_service", "disabled", "confirm", note="若主机依赖 mDNS 发现服务请登记豁免。"),
         {"good": "disabled", "bad": ["enabled", "active"], "weight": 24},
         refs(cis="2")),
    rule("SVC-005", "停用打印服务 cups", "service", "系统服务", "low", ALL,
         "服务器不应运行打印服务，减少不必要的监听端口与本地提权面。",
         {"kind": "service_state", "key": "cups", "expect": "disabled",
          "display": "cups：{value}", "target_display": "cups 已停用"},
         rem("disable_service", "disabled", "confirm", note="若主机兼作打印服务器请登记豁免。"),
         {"good": "disabled", "bad": ["enabled", "active"], "weight": 22},
         refs(cis="2")),
    rule("FW-001", "主机防火墙启用（firewalld）", "network", "网络安全", "medium", FIREWALLD,
         "firewalld 是 RHEL/openSUSE 系默认防火墙；Debian/Ubuntu 默认用 ufw，由 FW-002 覆盖。",
         {"kind": "firewall_state", "key": "firewalld", "expect": "active",
          "display": "firewalld：{value}", "target_display": "firewalld 运行中"},
         rem("enable_firewall", "active", "confirm",
             note="高危断连点：启用前必须确认管理网段与业务端口已在放行列表内，否则会切断 SSH。"),
         {"good": "active", "bad": ["inactive", "failed"], "weight": 45},
         refs("8.1.4.4", "3")),
    rule("FW-002", "主机防火墙启用（ufw/nftables）", "network", "网络安全", "medium", ["debian"],
         "未启用主机防火墙时，端口暴露完全依赖上游安全组；Debian/Ubuntu 可能使用 ufw 或 nftables，平台只报告不擅自切换。",
         {"kind": "firewall_state", "key": "ufw", "expect": "active",
          "display": "ufw：{value}", "target_display": "ufw 运行中"},
         manual("Debian/Ubuntu 可能使用 ufw 或 nftables；启用哪种由客户决定，避免与现网策略冲突。启用前确认管理网段已放行。"),
         {"good": "active", "bad": ["inactive", "not-installed"], "weight": 30},
         refs("8.1.4.4", "3")),
    rule("FW-003", "SELinux 强制模式", "network", "网络安全", "medium", SELINUX_FAMILY,
         "SELinux 处于 enforcing 才能提供强制访问控制；permissive/disabled 等于未生效。",
         {"kind": "config_value", "key": "/etc/selinux/config", "param": "SELINUX", "expect": "enforcing",
          "display": "SELINUX={value}", "target_display": "SELINUX=enforcing"},
         manual("修改 /etc/selinux/config 后需重启生效；先确认业务域策略不会阻断，建议在维护窗口切换并准备回退。",
                rollback="manual", restart=True),
         {"good": "enforcing", "bad": ["permissive", "disabled"], "weight": 24},
         refs("8.1.4.2", "1")),
    rule("FW-004", "AppArmor 启用", "network", "网络安全", "medium", ["debian", "suse"],
         "Ubuntu/Debian/openSUSE 默认使用 AppArmor 做强制访问控制，服务应处于启用状态。",
         {"kind": "service_state", "key": "apparmor", "expect": "enabled",
          "display": "apparmor：{value}", "target_display": "apparmor 已启用"},
         manual("若系统未安装 AppArmor 请先安装 apparmor 并加载 profile；修改后需重启或 reload。",
                rollback="manual", restart=True),
         {"good": "enabled", "bad": ["disabled", "inactive", "not-found"], "weight": 22},
         refs("8.1.4.2", "1")),
]

# ============================================================ 高危端口暴露（初始化基线）

RULES += [
    rule("PORT-001", "高危文件共享端口未监听（135/137/138/139/445）", "network", "网络安全", "high", ALL,
         "SMB/NetBIOS 文件共享是勒索病毒与蠕虫（如永恒之蓝类漏洞）最常利用的入口；"
         "初始化交付主机不应监听 445/139 等文件共享端口。L1 初始化交付可直接停用对应服务；"
         "L2 生产环境只告警不自动停用，需人工核对业务后再处理。",
         {"kind": "listening_port", "key": "135,137,138,139,445", "expect": "none", "scope": "any",
          "display": "监听的高危共享端口：{value}", "target_display": "未监听 135/137/138/139/445"},
         rem("disable_port_service", "135,137,138,139,445", "manual", rollback="auto",
             note="L1 初始化交付蓝图：自动停用监听这些端口的 systemd 服务并取消开机自启"
                  "（按监听进程关联 unit；SSH/系统基础服务拒绝停用；关联不到则交人工）。"
                  "L2 生产加固蓝图：只告警不自动停用，需人工核对业务后处理。"
                  "人工处理可停用 Samba/文件共享服务（smbd/nmbd 或 smb/nmb）并取消开机自启；"
                  "如确需共享，用防火墙/安全组限制来源网段并登记豁免。"),
         {"good": "none", "bad": ["445/tcp@0.0.0.0", "139/tcp@0.0.0.0,445/tcp@0.0.0.0"], "weight": 48},
         refs("8.1.4.4", "2")),
    rule("PORT-002", "明文远程服务端口未监听（21/23/69/512/513/514）", "network", "网络安全", "high", ALL,
         "telnet(23)、ftp(21)、tftp(69)、rsh/rlogin/rexec(512/513/514) 均明文传输凭据或命令，"
         "历史上是僵尸网络与暴力破解的主要目标；初始化主机不应运行这类服务。"
         "L1 初始化交付可直接停用对应服务；L2 生产环境只告警不自动停用，需人工核对业务后再处理。",
         {"kind": "listening_port", "key": "21,23,69,512,513,514", "expect": "none", "scope": "any",
          "display": "监听的明文/高危端口：{value}", "target_display": "未监听 21/23/69/512/513/514"},
         rem("disable_port_service", "21,23,69,512,513,514", "manual", rollback="auto",
             note="L1 初始化交付蓝图：自动停用监听这些端口的 systemd 服务（含 socket 激活的 telnet.socket 等）"
                  "并取消开机自启；L2 生产加固蓝图：只告警不自动停用，需人工核对业务后处理。"
                  "人工处理可停用 telnet.socket、rsh.socket、tftp.socket、vsftpd/proftpd/pure-ftpd 等服务，"
                  "统一改用 SSH/SFTP。"),
         {"good": "none", "bad": ["23/tcp@0.0.0.0", "21/tcp@0.0.0.0,23/tcp@0.0.0.0"], "weight": 42},
         refs("8.1.4.4", "2")),
    rule("PORT-003", "数据库/缓存/管理端口不对外监听（1433/3306/5432/6379/11211/9200/2375/27017/111/2049/5900）",
         "network", "网络安全", "medium", ALL,
         "数据库、缓存、搜索、容器 API 与远程桌面/网络文件系统端口若监听 0.0.0.0 或对外网卡，"
         "易被未授权访问、挖矿或勒索利用（如 Redis 未授权、Docker 2375 无认证 API）。"
         "仅监听 127.0.0.1/::1 视为合规，需要跨机访问时应由防火墙限制来源。"
         "L1 初始化交付可停用对应服务；L2 生产环境只告警不自动停用，需人工核对业务后再处理。",
         {"kind": "listening_port", "key": "111,1433,2049,2375,3306,5432,5900,6379,11211,9200,27017",
          "expect": "none", "scope": "external",
          "display": "对外监听的数据/管理端口：{value}",
          "target_display": "上述端口仅监听本机回环或未监听"},
         rem("disable_port_service", "111,1433,2049,2375,3306,5432,5900,6379,11211,9200,27017", "manual",
             rollback="auto",
             note="L1 初始化交付蓝图：自动停用对外监听这些端口的 systemd 服务并取消开机自启；"
                  "L2 生产加固蓝图：只告警不自动停用，需人工核对业务后处理。"
                  "人工处理可把对应服务改为只监听 127.0.0.1，或用防火墙/安全组仅放行必要来源 IP；"
                  "Docker 2375 未加密 API 禁止对外（改用 2376 TLS 或 unix socket）；"
                  "Redis/Memcached/Elasticsearch/MongoDB 同时启用认证并绑定内网地址。"),
         {"good": "none", "bad": ["3306/tcp@0.0.0.0", "6379/tcp@0.0.0.0,2375/tcp@0.0.0.0"], "weight": 36},
         refs("8.1.4.4", "3")),
]

# ============================================================ 云资源（天翼云 OpenAPI 只读）

RULES += [
    rule("CLOUD-001", "云主机所在 VPC 子网可扩展（至少 2 个子网，或单子网为 VPC 真子集）", "cloud", "云资源安全", "medium", ALL,
         "VPC 只划一个与 VPC 网段全等的子网（例如 10.0.0.0/24 的 VPC 里只有一个 10.0.0.0/24 子网）时，"
         "整个 VPC 地址空间已被占满，后续扩容子网、挂载防火墙或接入负载均衡都会受限，增加网络改造复杂度。"
         "若 VPC 内已有 2 个及以上子网，或仅有 1 个子网但该子网是 VPC 网段的真子集（不是全等，VPC 内仍有空间可继续扩展子网），"
         "则符合要求。平台通过天翼云 OpenAPI 只读检查云主机所在 VPC 的子网规划，不修改任何云资源。",
         {"kind": "cloud_vpc_subnet", "key": "vpc_subnet_count", "expect": "compliant", "op": "eq",
          "display": "VPC 子网情况：{value}",
          "target_display": "VPC 内至少 2 个子网；或仅有 1 个子网且其为 VPC 网段的真子集（非全等，可继续扩展子网）"},
         {"action": None, "mode": "check", "requires_restart": False, "rollback": "none",
          "note": "只读检查：仅对已在「主机管理」关联天翼云云主机的主机生效，非云主机显示不适用；"
                  "关联后实时读取云侧 VPC/子网，列出 VPC 名称、网段与现有子网，子网为 VPC 真子集（非全等）或至少 2 个子网即判合规，"
                  "仅有 1 个与 VPC 网段全等的子网或无子网时判不合规。平台只读 AK/SK，不支持也不会修改云资源。"},
         {"good": "not-cloud|未关联天翼云主机", "bad": ["noncompliant|VPC 单子网与 VPC 网段全等"], "weight": 30},
         refs("8.1.4.4", "3")),
    rule("CLOUD-002", "云主机安全组入方向最小化（禁止 22/3389 等对公网开放与全端口放行）",
         "cloud", "云资源安全", "high", ALL,
         "安全组入方向应遵循最小授权：22(SSH)、3389(RDP) 以及数据库/缓存/管理端口不得对 0.0.0.0/0、::/0 "
         "放行；也不应存在所有端口/协议全部放行的规则。平台只读检查云主机关联安全组的入方向 accept 规则，"
         "发现不符合项逐条列出安全组名称、ID、协议、端口范围与来源地址，不修改安全组。",
         {"kind": "cloud_security_group", "key": "ingress_minimal", "expect": "compliant",
          "display": "安全组入方向规则：{value}",
          "target_display": "入方向最小化：禁止 22/3389 等高危端口对 0.0.0.0/0、::/0 放行，禁止全端口/全协议放行"},
         {"action": None, "mode": "check", "requires_restart": False, "rollback": "none",
          "note": "只读检查：仅对已关联天翼云云主机的主机生效，非云主机显示不适用；"
                  "实时读取云主机关联的全部安全组入方向 accept 规则，不合格项逐条列出（协议、端口范围、来源、原因）。"
                  "平台只读 AK/SK，不修改安全组规则。"},
         {"good": "not-cloud|未关联天翼云主机", "bad": ["noncompliant|安全组允许 22 对 0.0.0.0/0"], "weight": 50},
         refs("8.1.4.4", "3")),
]

# ============================================================ 日志与审计

RULES += [
    rule("LOG-001", "审计服务 auditd 运行中", "audit", "日志审计", "medium", ALL,
         "缺少审计服务时无法满足事后追溯要求。",
         {"kind": "service_state", "key": "auditd", "expect": "enabled",
          "display": "auditd：{value}", "target_display": "auditd 已启用"},
         rem("enable_service", "enabled", "confirm",
             note="启用审计服务会增加磁盘写入，容量规划需确认。"),
         {"good": "enabled", "bad": ["disabled", "inactive"], "weight": 35},
         refs("8.1.4.3", "4")),
    rule("LOG-002", "系统日志服务可用（rsyslog 或 journald 持久化）", "audit", "日志审计", "medium", ALL,
         "系统日志需可靠落盘以便事后追溯。RHEL/CentOS 等默认由 rsyslog 落盘；"
         "部分精简系统（如 Ubuntu 26.04）默认不装 rsyslog，由 systemd-journald 落盘到 /var/log/journal，"
         "只要 journald 在运行且日志为持久化存储（Storage=persistent，或 auto 且 /var/log/journal 存在）即等效满足。",
         {"kind": "log_service", "key": "rsyslog", "expect": "enabled,journald", "op": "in",
          "display": "系统日志服务：{value}", "target_display": "rsyslog 已启用，或 journald 持久化"},
         rem("enable_service", "enabled", "auto",
             note="rsyslog 已安装但未启用时自动启用；未安装且 journald 未持久化时标为人工处理："
                  "可安装并启用 rsyslog，或设置 journald Storage=persistent 并创建 /var/log/journal。"),
         {"good": "enabled", "bad": ["disabled", "not-found"], "weight": 30},
         refs("8.1.4.3", "4")),
    rule("LOG-003", "auditd 单文件容量上限", "audit", "日志审计", "low", ALL,
         "audit.log 容量过小会过早轮转覆盖，影响事件追溯；建议单文件不小于 8 MB。",
         {"kind": "config_value", "key": "/etc/audit/auditd.conf", "param": "max_log_file",
          "expect": "8", "op": "ge",
          "display": "max_log_file = {value}", "target_display": "max_log_file ≥ 8（MB）"},
         rem("set_config", "8", "confirm", sep="equals",
             note="修改 /etc/audit/auditd.conf 后需 systemctl restart auditd 生效；请同时确认 max_log_file_action 为 rotate。"),
         {"good": "8", "bad": ["5", "6", "missing"], "weight": 24},
         refs("8.1.4.3", "4")),
    rule("LOG-004", "journald 日志持久化", "audit", "日志审计", "low", ALL,
         "Storage=auto 在部分环境下会退化为内存日志，重启即丢失。",
         {"kind": "config_value", "key": "/etc/systemd/journald.conf", "param": "Storage",
          "expect": "persistent",
          "display": "Storage={value}", "target_display": "Storage=persistent"},
         manual("设置 Storage=persistent 后执行 mkdir -p /var/log/journal && systemctl restart systemd-journald；"
                "需预留磁盘空间。", rollback="manual"),
         {"good": "persistent", "bad": ["auto", "volatile", "missing"], "weight": 20},
         refs("8.1.4.3", "4")),
    rule("LOG-005", "/etc/crontab 权限", "audit", "日志审计", "medium", ALL,
         "计划任务配置可被非特权用户修改会导致持久化提权。",
         {"kind": "file_permission", "key": "/etc/crontab", "expect": "600", "op": "no_more",
          "display": "/etc/crontab 权限 {value}", "target_display": "/etc/crontab 权限不宽于 600"},
         rem("set_file_mode", "600", "confirm", note="只允许 root 读写。"),
         {"good": "600", "bad": ["644", "666"], "weight": 26},
         refs("8.1.4.2", "5")),
    rule("LOG-006", "/etc/cron.d 目录权限", "audit", "日志审计", "medium", ALL,
         "cron.d 目录可被普通用户写入等同于任意 root 计划任务。",
         {"kind": "file_permission", "key": "/etc/cron.d", "expect": "700", "op": "no_more",
          "display": "/etc/cron.d 权限 {value}", "target_display": "/etc/cron.d 权限不宽于 700"},
         rem("set_file_mode", "700", "confirm", note="只允许 root 访问。"),
         {"good": "700", "bad": ["755", "777", "missing"], "weight": 24},
         refs("8.1.4.2", "5")),
]

# ============================================================ 文件系统与模块

RULES += [
    rule("MOD-001", "禁用无用文件系统模块", "filesystem", "文件系统", "low", ALL,
         "cramfs/freevxfs/jffs2/hfs/hfsplus/udf 等模块在服务器上几乎不用，加载面越小越安全。",
         {"kind": "kernel_module", "key": "cramfs,freevxfs,jffs2,hfs,hfsplus,udf", "expect": "absent",
          "display": "已加载的无用模块：{value}", "target_display": "均未加载"},
         rem("disable_module", "disabled", "confirm", rollback="auto",
             note="写入 /etc/modprobe.d/chsm-disable.conf 禁止加载，并卸载当前已加载模块；"
                  "若模块仍被挂载点占用会中止并恢复配置。"),
         {"good": "none", "bad": ["loaded:cramfs", "loaded:udf,hfs", "loaded:jffs2"], "weight": 30},
         refs("8.1.4.4", "1")),
]

# ============================================================ 软件与补丁

RULES += [
    rule("PKG-001", "基础运维工具齐全", "package", "软件管理", "low", ALL,
         "缺少基础工具会导致后续巡检、排障与回滚验证无法执行。",
         {"kind": "package_state", "key": "curl,vim,chrony", "expect": "installed",
          "display": "基础工具：{value}", "target_display": "curl / vim / chrony 已安装"},
         rem("install_packages", None, "auto", rollback="none",
             note="只安装指定包，绝不执行全量 upgrade；卸载不做回滚（已装包通常无害）。"),
         {"good": "installed", "bad": ["missing:vim,chrony", "missing:chrony"], "weight": 36},
         refs(cis="1")),
    rule("KERN-001", "内核安全更新", "patch", "系统补丁", "high", ALL,
         "内核漏洞通常需要重启才能修复；平台不自动升级内核（需要引导回退预案与维护窗口）。",
         {"kind": "advisory", "key": "kernel", "expect": "up-to-date",
          "display": "内核安全更新：{value}", "target_display": "内核为最新安全版本"},
         {"action": None, "mode": "forbidden", "requires_restart": True, "rollback": "none",
          "note": "平台不提供内核升级的远程自动执行：需要重启、需要引导回退预案，必须独立维护窗口人工处理。"},
         {"good": "up-to-date", "bad": ["3 个待安装安全更新"], "weight": 62},
         refs("8.1.4.4", "1")),
]

# ============================================================ 校验并写出

codes = [r["code"] for r in RULES]
assert len(codes) == len(set(codes)), "规则编号重复"
assert all(c in codes for c in STD_CODES), "STD_CODES 含未知编号"
assert set(ISO_MAP) == set(codes), "ISO 27001 映射必须覆盖全部规则"
HARDENED_EXTRA = [c for c in codes if c not in STD_CODES]
for r in RULES:
    assert r["standards"][0].startswith("chsm-hsb#"), f"{r['code']} 缺少自研基线引用"
    assert sum(1 for x in r["standards"] if not x.startswith("chsm-hsb#")) >= 1, f"{r['code']} 缺少行业标准映射"

ALIGNED_FULL = ["chsm-hsb#L1", "chsm-hsb#L2", "djbh-2-l3", "cis-linux", "iso27001-2022"]
ALIGNED_L1 = ["chsm-hsb#L1", "djbh-2-l3", "cis-linux", "iso27001-2022"]


def write_json(path: pathlib.Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    pack = {
        "pack_version": PACK_VERSION,
        "schema_version": 1,
        "released_at": RELEASED_AT,
        "notes": "自研主机安全基线 CHSM-HSB v1.0（L1 基础合规 %d 条 / L2 生产加固 %d 条，含云主机 VPC 子网与安全组只读检查），"
                 "每条规则同时映射等保2.0三级、CIS Linux Benchmark 章节与 ISO/IEC 27001:2022 Annex A 控制项（近似映射）。"
                 % (len(STD_CODES), len(RULES)),
        "standards": STANDARDS,
        "rules": RULES,
    }
    write_json(PACK_DIR / "rules.json", pack)

    write_json(BP_DIR / "bp-std-linux.json", {
        "blueprint_id": "bp-std-linux",
        "name": "CHSM-HSB L1 · 基础合规（Linux）",
        "version": "4.5.0",
        "tier": "standard",
        "summary": "新机交付默认蓝图：对应 CHSM-HSB L1 基础合规级 %d 条规则，覆盖时间同步、账户与口令基础（含 PAM 复杂度/锁定）、"
                   "历史命令审计、SSH 基础加固、内核网络参数、服务最小化、高危端口暴露（445/23 等，L1 自动停用对应服务；L2 生产加固仅告警需人工核对）、防火墙、审计服务、"
                   "基础工具与内核补丁提示，以及已关联天翼云云主机的 VPC 子网与安全组只读检查。"
                   % len(STD_CODES),
        "applies_to": ALL,
        "rules_pack": PACK_VERSION,
        "aligned_standards": ALIGNED_L1,
        "check_only": False,
        "rule_codes": STD_CODES,
        "overrides": {
            "KERN-001": {"mode": "forbidden"},
            # L1 初始化交付：高危端口暴露项允许自动停用对应服务（按监听端口关联 systemd unit）
            "PORT-001": {"mode": "auto"},
            "PORT-002": {"mode": "auto"},
            "PORT-003": {"mode": "auto"},
        },
    })
    write_json(BP_DIR / "bp-hardened-linux.json", {
        "blueprint_id": "bp-hardened-linux",
        "name": "CHSM-HSB L2 · 生产加固（Linux）",
        "version": "4.5.0",
        "tier": "hardened",
        "summary": "生产环境推荐：在 L1 基础上补齐至 CHSM-HSB L2 生产加固级全量 %d 条规则，覆盖口令生命周期/复杂度/哈希算法、"
                   "SSH 全量加固与端口规范、全部内核/消息队列/IPv6 参数、资源限制、SELinux/AppArmor、日志容量与 cron 权限、"
                   "数据库/缓存/管理端口不对外监听（仅告警，需人工核对）、无用模块禁用、云主机 VPC 子网与安全组只读检查等（/etc/fstab 挂载类规则不检测、不处理）。" % len(RULES),
        "applies_to": ALL,
        "rules_pack": PACK_VERSION,
        "aligned_standards": ALIGNED_FULL,
        "extends": "bp-std-linux",
        "rule_codes": HARDENED_EXTRA,
        "overrides": {
            "SSH-002": {"mode": "confirm"},
            "FW-001": {"mode": "confirm"},
            "KERN-001": {"mode": "forbidden"},
            # L2 生产环境：高危端口暴露项只告警、不自动停用，需要人工核对业务
            "PORT-001": {"mode": "manual"},
            "PORT-002": {"mode": "manual"},
            "PORT-003": {"mode": "manual"},
        },
    })
    write_json(BP_DIR / "bp-check-linux.json", {
        "blueprint_id": "bp-check-linux",
        "name": "只读核查 · 全量基线检查（Linux）",
        "version": "4.5.0",
        "tier": "check",
        "summary": "只采集、只判定，不写入任何配置。覆盖 CHSM-HSB L2 全量规则（含人工项与禁止自动项），"
                   "适用于兼容性未验证的主机、生产变更前评估与出报告。",
        "applies_to": ALL + ["other"],
        "rules_pack": PACK_VERSION,
        "aligned_standards": ALIGNED_FULL,
        "extends": "bp-hardened-linux",
        "check_only": True,
        "rule_codes": [],
    })

    print(f"已生成规则包 {PACK_VERSION}：{len(RULES)} 条规则，{len(STANDARDS)} 项标准")
    print(f"  CHSM-HSB L1 {len(STD_CODES)} 条；L2 追加 {len(HARDENED_EXTRA)} 条；中性蓝图 3 套")


if __name__ == "__main__":
    main()
