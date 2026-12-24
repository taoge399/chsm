"""定稿回归：静态契约、跨文件一致性与文档数字核对。

不启动服务、不改动仓库（规则包复现放在临时目录执行）。
运行：
  python tests/regression.py          # 静态契约检查（秒级）
  python tests/regression.py --full   # 追加跑 test_units / api_flow，并核对文档里写的断言数

它补的是"代码回归测试"里最容易漏的一层：文件之间的契约（路由不重复、规则包与引擎白名单
一致、蓝图引用有效、前端 onclick 都有函数、迁移链连续、文档数字不漂移）。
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

PASS = 0
FAIL = 0


def check(name: str, cond: bool, extra: object = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}" + (f" :: {str(extra)[:300]}" if extra else ""))


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# ---------------------------------------------------------------- 1. 源码卫生

print("== 源码卫生 ==")
py_files = []
for base in ("backend", "scripts", "tools", "tests"):
    for p in (ROOT / base).rglob("*.py"):
        if "__pycache__" not in p.parts:
            py_files.append(p)
compile_errs = []
for p in py_files:
    try:
        compile(p.read_text(encoding="utf-8"), str(p), "exec")
    except SyntaxError as exc:
        compile_errs.append(f"{p.relative_to(ROOT)}:{exc.lineno} {exc.msg}")
check(f"全部 {len(py_files)} 个 Python 源文件可编译", not compile_errs, compile_errs[:3])

todo_hits = []
for base in ("backend", "frontend/assets", "scripts"):
    for p in (ROOT / base).rglob("*"):
        if p.is_file() and p.suffix in (".py", ".js", ".css", ".html"):
            for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if re.search(r"\b(TODO|FIXME|XXX|HACK)\b", line):
                    todo_hits.append(f"{p.relative_to(ROOT)}:{i}")
check("源码无 TODO/FIXME/XXX/HACK 占位", not todo_hits, todo_hits[:5])

stub_hits = []
for p in py_files:
    if p.name == "base.py" and p.parent.name == "executors":
        continue
    if ("NotImplemented" + "Error") in p.read_text(encoding="utf-8"):
        stub_hits.append(str(p.relative_to(ROOT)))
check("除执行器抽象接口外无未实现桩", not stub_hits, stub_hits[:5])

js_path = ROOT / "frontend" / "assets" / "app.js"
js_src = js_path.read_text(encoding="utf-8")
node = shutil.which("node")
if node:
    proc = subprocess.run([node, "--check", str(js_path)], capture_output=True, text=True, timeout=30)
    check("前端 app.js 语法检查（node --check）", proc.returncode == 0, proc.stderr[-200:])
else:
    # 无 node 时的保守替代：去掉字符串/注释后花括号与圆括号配平
    stripped = re.sub(r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", "", js_src, flags=re.S)
    check("前端 app.js 括号配平（无 node 时的替代检查）",
          stripped.count("{") == stripped.count("}") and stripped.count("(") == stripped.count(")"))

secret_patterns = [r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\bsk-[A-Za-z0-9]{20,}"]
secret_hits = []
for base in ("backend", "frontend", "scripts", "deployment", "rules"):
    for p in (ROOT / base).rglob("*"):
        if p.is_file() and p.suffix in (".py", ".js", ".css", ".html", ".json", ".sh", ".yml", ".yaml", ".conf", ".md", ".example"):
            text = p.read_text(encoding="utf-8", errors="replace")
            for pat in secret_patterns:
                if re.search(pat, text):
                    secret_hits.append(f"{p.relative_to(ROOT)}:{pat}")
check("仓库文本中无硬编码密钥特征", not secret_hits, secret_hits[:5])

tracked = []
if (ROOT / ".git").exists() and shutil.which("git"):
    g = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, timeout=30)
    tracked = g.stdout.splitlines() if g.returncode == 0 else []
if tracked:
    bad_tracked = [f for f in tracked
                   if (f.startswith(".env") or re.search(r"(^|/)(\.env($|\.)|id_rsa|.*\.pem$|.*\.key$)", f))
                   and not f.endswith(".example")]
    check("版本库未跟踪 .env / 私钥 / 证书文件", not bad_tracked, bad_tracked[:5])
    pyc_tracked = [f for f in tracked if f.endswith((".pyc", ".db", ".sqlite"))]
    check("版本库未跟踪编译产物与数据库文件", not pyc_tracked, pyc_tracked[:5])

# ---------------------------------------------------------------- 2. 路由契约

print("== 路由注册契约 ==")
from app.api import routes as _routes  # noqa: E402,F401  导入即注册 ROUTES
from app.core import http as http_mod  # noqa: E402

ROUTES = http_mod.ROUTES
keys = [(m, p.pattern) for m, p, _ in ROUTES]
dup_keys = sorted({k for k in keys if keys.count(k) > 1})
check(f"路由注册无重复（{len(ROUTES)} 条，method+pattern 唯一）", not dup_keys, dup_keys)
fn_names = [fn.__name__ for _, _, fn in ROUTES]
dup_names = sorted({n for n in fn_names if fn_names.count(n) > 1})
check("路由处理函数无重名定义", not dup_names, dup_names)
check("全部路由位于 /api/v1/ 前缀下", all(p.pattern.startswith("^/api/v1/") for _, p, _ in ROUTES),
      [p.pattern for _, p, _ in ROUTES if not p.pattern.startswith("^/api/v1/")][:3])
check("路由方法仅 GET/POST/DELETE", {m for m, _, _ in ROUTES} <= {"GET", "POST", "DELETE"},
      {m for m, _, _ in ROUTES})
check("公共路由白名单仅登录与版本接口",
      http_mod.PUBLIC == {("POST", "/api/v1/auth/login"), ("GET", "/api/v1/health/version")}, http_mod.PUBLIC)
check("公共白名单内的路由都已注册",
      all(any(m == pm and p.match(path) for m, p, _ in ROUTES) for pm, path in http_mod.PUBLIC))
check("全部路由 handler 可调用", all(callable(fn) for _, _, fn in ROUTES))
check("未注册路径不匹配任何路由", http_mod.match("GET", "/api/v1/definitely-not-a-route")[0] is None)
app_routes = {(m, p.pattern) for m, p, _ in ROUTES if "/appscan/" in p.pattern}
check("应用漏洞扫描 5 条路由已注册（meta / scan / sync / scans / scans/{id}）",
      app_routes == {("GET", r"^/api/v1/appscan/meta$"), ("POST", r"^/api/v1/appscan/scan$"),
                     ("POST", r"^/api/v1/appscan/sync$"),
                     ("GET", r"^/api/v1/appscan/scans$"), ("GET", r"^/api/v1/appscan/scans/(?P<scan_id>[^/]+)$")},
      sorted(app_routes))

# ---------------------------------------------------------------- 3. 规则包 / 引擎 / 蓝图契约

print("== 规则包与引擎契约 ==")
from app.rules import engine  # noqa: E402

packs = engine.load_pack_files()
bad_packs = {p.get("pack_version"): engine.validate_pack(p) for p in packs if engine.validate_pack(p)}
check("全部规则包通过引擎 schema 校验", bool(packs) and not bad_packs, list(bad_packs.items())[:2])
latest = sorted(packs, key=lambda p: p["pack_version"])[-1]
pack_version = latest["pack_version"]
rules = latest["rules"]
codes = [r["code"] for r in rules]
check(f"最新规则包 {pack_version} 含 70 条规则", len(rules) == 70, len(rules))
check("规则编码唯一", len(codes) == len(set(codes)))
state_keys = [engine.state_key(r) for r in rules]
dup_keys2 = sorted({k for k in state_keys if state_keys.count(k) > 1})
check("每条规则的状态键唯一（防止状态互相覆盖）", not dup_keys2, dup_keys2[:5])
kinds = sorted({r["check"]["kind"] for r in rules})
unused_kinds = sorted(set(engine.CHECK_KINDS) - set(kinds))
check(f"规则使用 {len(kinds)} 种检查器（含 2 种云侧只读）", len(kinds) == 18, kinds)
check("未使用的检查器仅为历史兼容 mount_option", unused_kinds == ["mount_option"], unused_kinds)
check("检查器白名单共 19 种", len(engine.CHECK_KINDS) == 19, len(engine.CHECK_KINDS))

action_errs = []
for r in rules:
    rem = r.get("remediate") or {}
    act = rem.get("action")
    if act is not None:
        allowed = engine.REMEDIATE_ACTIONS.get(act)
        if not allowed or r["check"]["kind"] not in allowed:
            action_errs.append(f"{r['code']}:{act}")
    if rem.get("mode") is not None and rem["mode"] not in engine.MODES:
        action_errs.append(f"{r['code']}:mode={rem['mode']}")
    if r.get("severity") not in engine.SEVERITIES:
        action_errs.append(f"{r['code']}:sev={r.get('severity')}")
check("修复动作与检查器匹配、模式与等级取值合法", not action_errs, action_errs[:5])
check("每条规则都映射标准且首项为 CHSM-HSB",
      all(r.get("standards") and r["standards"][0].startswith("chsm-hsb#") for r in rules))
check("每条规则适用系统族均非空", all(r.get("applies_to") for r in rules))

ssh_src = read("backend/app/executors/ssh.py")
host_kinds = [k for k in kinds if not k.startswith("cloud_") and k not in ("advisory", "mount_option")]
missing_impl = [k for k in host_kinds if f'"{k}"' not in ssh_src]
check("主机侧检查器在 SSH 执行器中均有分支", not missing_impl, missing_impl)

print("== 蓝图契约 ==")
from app.services import blueprints as bp_svc  # noqa: E402

b_files = sorted((ROOT / "rules" / "blueprints").glob("*.json"))
check("蓝图共 3 套", len(b_files) == 3, [f.name for f in b_files])
bps = {b["blueprint_id"]: b for b in bp_svc.load_all()}
check("3 套蓝图均可展开（继承链无环、无缺失）", set(bps) == {"bp-std-linux", "bp-hardened-linux", "bp-check-linux"},
      sorted(bps))
bp_ver = {b.get("version") for b in bps.values()}
check("蓝图版本统一", len(bp_ver) == 1, bp_ver)
check("蓝图绑定最新规则包", all(b.get("rules_pack") == pack_version for b in bps.values()),
      {k: b.get("rules_pack") for k, b in bps.items()})
all_codes = set(codes)
check("展开后引用的规则编号全部存在",
      all(set(b.get("rule_codes") or []) <= all_codes for b in bps.values()),
      {k: sorted(set(b.get("rule_codes") or []) - all_codes)[:3] for k, b in bps.items() if set(b.get("rule_codes") or []) - all_codes})
check("L1 蓝图 32 条", len(bps["bp-std-linux"]["rule_codes"]) == 32, len(bps["bp-std-linux"]["rule_codes"]))
check("L2 蓝图覆盖全量 70 条", set(bps["bp-hardened-linux"]["rule_codes"]) == all_codes,
      len(bps["bp-hardened-linux"]["rule_codes"]))
check("只读核查蓝图为 check_only 且覆盖全量", bps["bp-check-linux"].get("check_only") is True
      and set(bps["bp-check-linux"]["rule_codes"]) == all_codes)
ov_bad = [f"{k}:{c}" for k, b in bps.items() for c in (b.get("overrides") or {}) if c not in all_codes]
check("蓝图 overrides 只覆盖存在的规则", not ov_bad, ov_bad[:5])

print("== 应用漏洞规则包契约 ==")
from app.services import appvuln as _appvuln  # noqa: E402

app_pack_raw = json.loads(read("rules/appvuln/app-vuln.json"))
app_rules = app_pack_raw.get("rules") or []
app_ids = [r.get("id") for r in app_rules]
app_risky = app_pack_raw.get("risky_ports") or []
app_unauth = app_pack_raw.get("unauth_rules") or []
app_rule_errs = []
for r in app_rules:
    if not r.get("id") or not r.get("product") or r.get("severity") not in ("critical", "high", "medium", "low"):
        app_rule_errs.append(f"{r.get('id')}:fields")
    if not str(r.get("ref", "")).startswith("https://nvd.nist.gov/vuln/detail/CVE-"):
        app_rule_errs.append(f"{r.get('id')}:ref")
    if _appvuln.parse_product_version(r.get("lt") or r.get("gte")) is None:
        app_rule_errs.append(f"{r.get('id')}:range")
    if r.get("gte") and _appvuln.parse_product_version(r["gte"]) is None:
        app_rule_errs.append(f"{r.get('id')}:gte")
check("应用漏洞规则包字段完整、编号唯一、版本边界可解析",
      len(app_rules) == 6 and len(set(app_ids)) == len(app_ids) and not app_rule_errs, app_rule_errs)
check("应用漏洞高危端口与未授权规则编号唯一",
      len(app_risky) == 29 and len({int(p["port"]) for p in app_risky}) == len(app_risky)
      and len(app_unauth) == 4 and len({u["id"] for u in app_unauth}) == len(app_unauth)
      and {u["service"] for u in app_unauth} == {"redis", "memcached", "docker", "elasticsearch"})
check("规则包加载器可读取且产品清单一致",
      _appvuln.pack_info()["rule_count"] == 6
      and set(_appvuln.pack_info()["products"]) == {"openssh", "apache", "nginx"})
lib_products = app_pack_raw.get("library_products") or []
_cpe_re = re.compile(r"^[a-z0-9_.-]+:[a-z0-9_.-]+$")
_lib_bad = [p.get("product") for p in lib_products
            if not p.get("product") or not p.get("label") or not isinstance(p.get("cpes"), list)
            or not p["cpes"] or any(not _cpe_re.match(str(c)) for c in p["cpes"])]
check("应用漏洞库产品映射合法（product 唯一、CPE 为 vendor:product，覆盖常见对外服务）",
      len(lib_products) >= 20 and len({p["product"] for p in lib_products}) == len(lib_products)
      and not _lib_bad and {"openssh", "nginx", "apache", "tomcat", "redis", "mysql", "php"} <= {p["product"] for p in lib_products},
      _lib_bad[:5])
from app.services import appvulnsync as _appsync  # noqa: E402
check("应用漏洞同步模块可导入且对外暴露 sync/state/start_async",
      all(callable(getattr(_appsync, n, None)) for n in ("sync", "state", "start_async", "parse_nvd_records"))
      and _appsync.FORMAT == "chsm-appvulndb")

# ---------------------------------------------------------------- 4. 构建脚本可复现

print("== 规则包构建脚本可复现 ==")
with tempfile.TemporaryDirectory(prefix="chsm-rebuild-") as td_str:
    td = pathlib.Path(td_str)
    (td / "scripts").mkdir()
    shutil.copytree(ROOT / "rules", td / "rules")
    shutil.copy2(ROOT / "scripts" / "build_baseline_pack.py", td / "scripts" / "build_baseline_pack.py")
    proc = subprocess.run([sys.executable, str(td / "scripts" / "build_baseline_pack.py")],
                          cwd=str(td), capture_output=True, text=True, timeout=120)
    check("构建脚本可在临时目录独立运行", proc.returncode == 0, (proc.stdout + proc.stderr)[-200:])
    targets = [f"rules/packs/{pack_version}/rules.json"] + [f"rules/blueprints/{f.name}" for f in b_files]
    diffs = [rel for rel in targets
             if not (td / rel).is_file() or (td / rel).read_bytes() != (ROOT / rel).read_bytes()]
    check("rules.json 与 3 套蓝图可由脚本逐字节复现（无手改漂移）", not diffs, diffs)

# ---------------------------------------------------------------- 5. 前端契约

print("== 前端静态契约 ==")
html = read("frontend/index.html")
asset_refs = re.findall(r'(?:href|src)="(/assets/[\w.-]+)(\?v=[\w.-]+)?"', html)
check("index.html 引用的前端资源都存在",
      all((ROOT / "frontend" / p.lstrip("/")).is_file() for p, _ in asset_refs), asset_refs)
vers = re.findall(r'/assets/[\w.-]+\?v=([\w.-]+)', html)
check("CSS 与 JS 的资源版本号一致", len(vers) == 2 and len(set(vers)) == 1, vers)
check("前端不引用外部 CDN 资源", not re.search(r'(?:src|href)="https?://', html))
html_ids = re.findall(r'\bid="([^"]+)"', html)
check("index.html 内 id 唯一", len(html_ids) == len(set(html_ids)), html_ids)

onclick_calls: set[str] = set()
for m in re.finditer(r'onclick="([^"]+)"', html + "\n" + js_src):
    onclick_calls |= set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", m.group(1)))
defined = set(re.findall(r"function\s+([A-Za-z_$][\w$]*)\s*\(", js_src))
defined |= set(re.findall(r"window\.([A-Za-z_$][\w$]*)\s*=", js_src))
defined |= set(re.findall(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)", js_src))
missing_fn = sorted(c for c in onclick_calls if c not in defined and c not in ("if", "event", "this"))
check(f"onclick 调用的 {len(onclick_calls)} 个函数均有定义", not missing_fn, missing_fn[:5])
check("style.css 非空且定义基础主题变量", (ROOT / "frontend/assets/style.css").stat().st_size > 2000
      and "--" in read("frontend/assets/style.css"))

# ---------------------------------------------------------------- 6. 数据库迁移

print("== 数据库迁移链 ==")
from app.core import db  # noqa: E402

versions = [v for v, _ in db.MIGRATIONS]
latest_v = max(versions)
check("迁移版本号从 1 连续递增且无重复", versions == list(range(1, latest_v + 1)), versions)
check("v12 迁移为 assets 增加 status_detail 列",
      any("status_detail" in stmt for v, stmts in db.MIGRATIONS if v == 12 for stmt in stmts))
check("v13 迁移创建应用漏洞扫描记录表 app_scans",
      any("CREATE TABLE IF NOT EXISTS app_scans" in stmt for v, stmts in db.MIGRATIONS if v == 13 for stmt in stmts))

probe_code = (
    "import json, sys\n"
    f"sys.path.insert(0, {str(ROOT / 'backend')!r})\n"
    "from app.core import db\n"
    "r1 = db.init_db(); r2 = db.init_db()\n"
    "cols = [c['name'] for c in db.query('PRAGMA table_info(assets)')]\n"
    "tables = sorted(t['name'] for t in db.query(\"SELECT name FROM sqlite_master WHERE type='table'\"))\n"
    "print(json.dumps({'r1': r1, 'r2': r2, 'cols': cols, 'tables': tables, 'ver': db.schema_version()}))\n"
)
with tempfile.TemporaryDirectory(prefix="chsm-migrate-") as var_dir:
    env = __import__("os").environ.copy()
    env["CHSM_VAR_DIR"] = var_dir
    pr = subprocess.run([sys.executable, "-c", probe_code], env=env, capture_output=True, text=True, timeout=120)
    mig = {}
    if pr.returncode == 0:
        try:
            mig = json.loads(pr.stdout.strip().splitlines()[-1])
        except Exception:
            mig = {}
    check("空库可一次迁移到最新版本", bool(mig) and mig["r1"]["applied"] == versions
          and mig["ver"] == latest_v, (pr.returncode, pr.stdout[-200:], pr.stderr[-200:]))
    check("重复初始化幂等（第二次不重复执行迁移）", bool(mig) and mig["r2"]["applied"] == [], mig.get("r2"))
    check("迁移后 assets 表含 status_detail 列", bool(mig) and "status_detail" in mig.get("cols", []))
    need_tables = {"users", "sessions", "assets", "orders", "tasks", "task_steps", "audit_logs",
                   "scripts", "script_runs", "rule_packs", "rule_pack_rules", "vuln_scans", "app_scans"}
    check("迁移后核心业务表齐备", need_tables <= set(mig.get("tables", [])),
          sorted(need_tables - set(mig.get("tables", []))))

# ---------------------------------------------------------------- 7. 文档一致性

print("== 文档与代码一致性 ==")
ver = read("VERSION").strip()
check("VERSION 为三段语义化版本", bool(re.fullmatch(r"\d+\.\d+\.\d+", ver)), ver)
readme = read("README.md")
check("README 记录的规则包版本与最新包一致", pack_version in readme, pack_version)
check("README 记录的规则条数与规则包一致", f"（{len(rules)} 条规则" in readme or f"{len(rules)} 条标准基线规则" in readme)
docs10 = read("docs/10-baseline-standards.md")
cats = sorted({r["category"] for r in rules})
check("基线标准文档的规则总数与规则包一致", f"{len(rules)} 条规则" in docs10, len(rules))
check("基线标准文档的检查类别数与规则包一致", f"{len(cats)} 个检查类别" in docs10, len(cats))
check("基线标准文档的检查器种数与规则包一致", f"{len(kinds)} 种检查器" in docs10, len(kinds))
constraints = read("CONSTRAINTS.md")
check("约束文档登记了回归脚本入口", "python tests/regression.py" in constraints)

# ---------------------------------------------------------------- 8. --full 动态核对

FULL = "--full" in sys.argv


def run_suite(rel: str, result_re: str) -> tuple[int, int, str]:
    pr = subprocess.run([sys.executable, str(ROOT / rel)], cwd=str(ROOT), capture_output=True,
                        text=True, timeout=600)
    out = pr.stdout + pr.stderr
    m = re.search(result_re, out)
    if not m:
        return -1, -1, out[-400:]
    return int(m.group(1)), int(m.group(2)), ""


if FULL:
    print("== 动态回归与文档数字核对（--full） ==")
    u_ok, u_bad, u_tail = run_suite("tests/test_units.py", r"单测结果：(\d+) 通过，(\d+) 失败")
    check("test_units.py 全部通过", u_ok > 0 and u_bad == 0, u_tail)
    a_ok, a_bad, a_tail = run_suite("tests/api_flow.py", r"端到端结果：(\d+) 通过，(\d+) 失败")
    check("api_flow.py 全部通过", a_ok > 0 and a_bad == 0, a_tail)
    if u_ok > 0 and a_ok > 0:
        check(f"CONSTRAINTS.md 的单测断言数（{u_ok}）与实测一致", f"（{u_ok} 项纯函数断言）" in constraints,
              f"expected 单测 {u_ok}")
        check(f"CONSTRAINTS.md 的端到端断言数（{a_ok}）与实测一致", f"（{a_ok} 项端到端断言" in constraints,
              f"expected 端到端 {a_ok}")
        check(f"CONSTRAINTS.md 的可运行断言总数（{u_ok + a_ok}）与实测一致", f"{u_ok + a_ok} 项" in constraints,
              f"expected total {u_ok + a_ok}")
        check("docs/10 的单测/端到端断言数与实测一致",
              f"`tests/test_units.py`（{u_ok} 项）" in docs10 and f"`tests/api_flow.py`（{a_ok} 项）" in docs10,
              (u_ok, a_ok))
    dr = subprocess.run([sys.executable, str(ROOT / "scripts" / "chsmctl.py"), "doctor"],
                        cwd=str(ROOT), capture_output=True, text=True, timeout=120)
    doc_items = sum(1 for line in dr.stdout.splitlines() if line.strip().startswith(("✓", "!")))
    check("CONSTRAINTS.md 的现场自检项数与 doctor 输出一致",
          doc_items > 0 and f"（{doc_items} 项现场自检）" in constraints, f"doctor items={doc_items}")

print(f"\n回归结果：{PASS} 通过，{FAIL} 失败")
sys.exit(1 if FAIL else 0)
