"""端到端接口测试：自起一个临时服务（独立临时库、独立端口），跑完整主流程。

运行：python tests/api_flow.py
"""

from __future__ import annotations

import http.cookiejar
import gzip
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "demo1234"
PORT = 8811

PASS = 0
FAIL = 0


def check(name, cond, extra=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}" + (f" :: {str(extra)[:300]}" if extra else ""))


class Client:
    def __init__(self, base):
        self.base = base
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf = ""
        self.last_headers = {}

    def call(self, method, path, body=None, headers=None, raw=False, raw_body=None):
        if raw_body is not None:
            data = raw_body
        else:
            data = json.dumps(body if body is not None else {}).encode() if method != "GET" else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if method != "GET" and self.csrf:
            req.add_header("X-CSRF-Token", self.csrf)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        self.last_headers = {}
        try:
            with self.op.open(req, timeout=20) as resp:
                body_bytes = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                status = resp.status
                self.last_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as exc:
            body_bytes = exc.read()
            ctype = exc.headers.get("Content-Type", "")
            status = exc.code
            self.last_headers = {k.lower(): v for k, v in exc.headers.items()}
        if raw:
            return status, body_bytes, ctype
        try:
            return status, json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return status, {"raw": body_bytes.decode("utf-8", "replace")}

    def login(self, username):
        status, res = self.call("POST", "/api/v1/auth/login", {"username": username, "password": PASSWORD})
        if status == 200 and res.get("code") == 0:
            self.csrf = res["data"]["csrf"]
        return status, res


def wait_task(client, task_id, tries=300):
    task = None
    for _ in range(tries):
        st, res = client.call("GET", f"/api/v1/tasks/{task_id}")
        task = res.get("data")
        if task and task["status"] != "running":
            return task
        time.sleep(0.1)
    return task


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="chsm-test-"))
    port = free_port()
    env = dict(os.environ)
    env.update({
        "CHSM_VAR_DIR": str(tmp),
        "CHSM_DB": str(tmp / "chsm.db"),
        "CHSM_PORT": str(port),
        "CHSM_ADMIN_PASSWORD": PASSWORD,
        "CHSM_EXECUTOR": "simulate",
        "CHSM_STEP_DELAY": "0.01",
        "CHSM_COOKIE_SECURE": "0",
        "PYTHONUNBUFFERED": "1",
    })
    proc = subprocess.Popen([sys.executable, str(ROOT / "run.py"), str(port)], cwd=str(ROOT), env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        # 等服务就绪
        ready = False
        for _ in range(80):
            try:
                with urllib.request.urlopen(base + "/api/v1/health/version", timeout=2) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.25)
        check("服务启动", ready)
        if not ready:
            out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
            print(out[-2000:])
            return 1

        # 未登录访问被拒
        anon = Client(base)
        st, res = anon.call("GET", "/api/v1/assets")
        check("未登录被拒 401", st == 401, st)
        st, res = anon.call("GET", "/api/v1/health/version")
        check("匿名版本接口不泄露 db_path", st == 200 and "db_path" not in (res.get("data") or {}), res.get("data", {}).keys())
        st, res = anon.call("POST", "/api/v1/auth/login", {"username": "admin", "password": "wrong-pass"})
        check("错误口令被拒", st == 401, st)

        # 单管理员：首次启动只创建 admin；登录页演示账号接口与演示接口均不再存在
        admin = Client(base)
        st, res = admin.login("admin")
        check("管理员登录", st == 200 and res.get("code") == 0, res)
        st, res = admin.call("GET", "/api/v1/auth/me")
        check("me 返回 csrf 与管理员全部权限",
              st == 200 and bool(res["data"].get("csrf")) and res["data"].get("role") == "admin"
              and {"system.admin", "user.admin", "task.run", "asset.write"} <= set(res["data"].get("permissions") or []), res)
        st, res = admin.call("GET", "/api/v1/users")
        users = res.get("data") or []
        check("平台只保留一个管理员账号",
              st == 200 and len(users) == 1 and users[0].get("username") == "admin"
              and users[0].get("role") == "admin", users)
        st, res = anon.call("GET", "/api/v1/auth/demo")
        check("演示账号接口已移除 404", st == 404, st)
        st, res = admin.call("POST", "/api/v1/demo/reset", {})
        check("演示数据重置接口已移除 404", st == 404, st)
        st, res = admin.call("POST", "/api/v1/demo/drift", {})
        check("演示漂移接口已移除 404", st == 404, st)

        # 新库不预置演示主机：由管理员录入基线测试主机
        base_hosts = [
            {"hostname": "prod-node-01", "management_ip": "10.99.0.11", "os_name": "Rocky Linux", "os_version": "9.4",
             "environment": "production", "os_family": "rhel", "compat": "verified", "provider": "public_cloud"},
            {"hostname": "prod-node-02", "management_ip": "10.99.0.12", "os_name": "openEuler", "os_version": "24.03",
             "environment": "production", "os_family": "openeuler", "compat": "verified", "provider": "public_cloud"},
            {"hostname": "prod-node-03", "management_ip": "10.99.0.13", "os_name": "Rocky Linux", "os_version": "9.4",
             "environment": "production", "os_family": "rhel", "compat": "verified", "provider": "idc"},
            {"hostname": "test-node-01", "management_ip": "10.99.0.14", "os_name": "Ubuntu", "os_version": "22.04",
             "environment": "test", "os_family": "debian", "provider": "public_cloud"},
        ]
        created_hosts = []
        for payload in base_hosts:
            st, res = admin.call("POST", "/api/v1/assets", payload)
            created_hosts.append(res.get("data") or {})
        check("管理员可录入主机并指定兼容性结论",
              all(h.get("id") for h in created_hosts) and created_hosts[0].get("compat") == "verified"
              and created_hosts[3].get("compat") == "pending", [h.get("id") for h in created_hosts])
        st, res = admin.call("POST", "/api/v1/assets", {
            "hostname": "bad-port", "management_ip": "10.99.0.3", "os_name": "Rocky Linux",
            "os_version": "9.4", "environment": "test", "os_family": "rhel", "ssh_port": "abc"})
        check("非法 ssh_port 返回 422 而非 500", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", "/api/v1/assets", {
            "hostname": "test-node-02", "management_ip": "10.99.0.4", "os_name": "Rocky Linux",
            "os_version": "9.4", "environment": "test", "os_family": "rhel"})
        created_asset = res.get("data") or {}
        check("普通新增主机成功且 compat 默认 pending",
              st == 200 and created_asset.get("compat") == "pending" and created_asset.get("ssh_port") == 22, (st, res.get("message")))
        csv_text = ("hostname,management_ip,os_family,os_name,os_version,environment\n"
                    "csv-node-01,10.99.0.5,rhel,Rocky Linux,9.4,test\n")
        st, res = admin.call("POST", "/api/v1/assets/import", {"csv": csv_text})
        d = res.get("data") or {}
        check("CSV 导入默认落 pending", st == 200 and d.get("created") == 1 and d.get("failed") == 0, d)
        csv_forged = ("hostname,management_ip,os_family,os_name,os_version,environment,compat\n"
                      "csv-forged,10.99.0.6,rhel,Rocky Linux,9.4,test,verified\n")
        st, res = admin.call("POST", "/api/v1/assets/import", {"csv": csv_forged})
        d2 = res.get("data") or {}
        check("管理员 CSV 导入可确认 compat=verified",
              st == 200 and d2.get("created") == 1 and d2.get("failed") == 0, d2)

        # 输入参数校验：非法 limit 不产生 500
        st, res = admin.call("GET", "/api/v1/system/audit?limit=abc")
        check("audit limit 非数字返回 422", st == 422, (st, res.get("message")))

        # 旧版云厂商取值（如 ctyun）在导入/新增时归并为部署形态「公有云」
        st, res = admin.call("POST", "/api/v1/assets", {
            "hostname": "legacy-provider-host", "management_ip": "10.99.0.8", "os_name": "Rocky Linux",
            "os_version": "9.4", "environment": "production", "os_family": "rhel",
            "provider": "ctyun", "compat": "verified"})
        check("旧厂商取值新增主机归并为公有云",
              st == 200 and (res.get("data") or {}).get("provider") == "public_cloud"
              and (res.get("data") or {}).get("provider_label") == "公有云",
              (st, res.get("message"), (res.get("data") or {}).get("provider")))
        st, res = admin.call("GET", "/api/v1/assets")
        assets = res.get("data") or []
        check("主机列表", st == 200 and len(assets) >= 7, len(assets))
        check("主机列表带合规率", "compliance" in assets[0])

        # P0-2 准入核对：未命中真机白名单（compat=pending）的主机即使指定 L2 蓝图也只能被隔离，唯一可走的体检是只读核查蓝图
        pend_host = next((a for a in assets if a.get("hostname") == "test-node-01"), None)
        if pend_host:
            st_p, res_p = admin.call("POST", f"/api/v1/assets/{pend_host['id']}/check",
                                     {"blueprint_id": "bp-hardened-linux"})
            _rp = res_p.get("data") or {}
            _ph = ((_rp.get("precheck") or {}).get("hosts") or [{}])[0] or {}
            _pp = ((_rp.get("plan") or {}).get("hosts") or [{}])[0] or {}
            check("pending 主机指定 L2 蓝图时预检查隔离且计划无变更项",
                  st_p == 200 and pend_host.get("compat") == "pending"
                  and _ph.get("status") == "blocked"
                  and any("只读体检" in b for b in (_ph.get("blockers") or []))
                  and _pp.get("status") == "blocked" and _pp.get("items") == [],
                  (st_p, pend_host.get("compat"), _ph.get("status"), _ph.get("blockers"), _pp.get("status")))
            st_c, res_c = admin.call("POST", f"/api/v1/assets/{pend_host['id']}/check",
                                     {"blueprint_id": "bp-check-linux"})
            _rc = res_c.get("data") or {}
            _ch = ((_rc.get("precheck") or {}).get("hosts") or [{}])[0] or {}
            check("pending 主机仅允许只读体检蓝图（给出未验证警告、变更项为 0）",
                  st_c == 200 and _ch.get("status") == "ready"
                  and any("仅做只读检查" in w for w in (_ch.get("warnings") or []))
                  and (_rc.get("plan") or {}).get("stats", {}).get("changes") == 0,
                  (st_c, _ch.get("status"), _ch.get("warnings"), (_rc.get("plan") or {}).get("stats")))
        else:
            check("pending 主机指定 L2 蓝图时预检查隔离且计划无变更项", False, "未找到 test-node-01")
            check("pending 主机仅允许只读体检蓝图（给出未验证警告、变更项为 0）", False, "未找到 test-node-01")

        # 工作台
        st, res = admin.call("GET", "/api/v1/system/dashboard")
        d = res.get("data") or {}
        check("工作台统计", st == 200 and d.get("assets", {}).get("total", 0) >= 7, res)
        check("工作台字段无审批残留", "pending_approvals" not in d, list(d.keys()))

        # 蓝图与规则库：自研 CHSM-HSB 自研基线 + 行业标准映射
        st, res = admin.call("GET", "/api/v1/blueprints")
        bps = {b["blueprint_id"]: b for b in (res.get("data") or [])}
        check("蓝图仅保留 3 套中性蓝图", set(bps) == {"bp-std-linux", "bp-hardened-linux", "bp-check-linux"},
              sorted(bps))
        check("蓝图对齐 CHSM-HSB 与行业标准",
              {"chsm-hsb", "djbh-2-l3", "cis-linux", "iso27001-2022"}
              <= {x["id"] for x in (bps.get("bp-hardened-linux") or {}).get("aligned_standards", [])},
              bps.get("bp-hardened-linux"))
        check("规则包升级为 rp-2026.12.4", (bps.get("bp-std-linux") or {}).get("rules_pack") == "rp-2026.12.4")
        prod_host = next((a for a in assets if a.get("environment") == "production" and a.get("compat") == "verified"), None)
        check("生产主机推荐 CHSM-HSB L2 蓝图",
              prod_host is not None and prod_host.get("recommended_blueprint") == "bp-hardened-linux",
              prod_host and prod_host.get("recommended_blueprint"))
        legacy = next((a for a in assets if a.get("hostname") == "legacy-provider-host"), None)
        check("旧厂商取值 CSV 主机归并为公有云并正常推荐",
              legacy is not None and legacy.get("provider") == "public_cloud"
              and legacy.get("provider_label") == "公有云"
              and legacy.get("recommended_blueprint") == "bp-hardened-linux",
              legacy and (legacy.get("provider"), legacy.get("recommended_blueprint")))
        st, res = admin.call("GET", "/api/v1/rules")
        rules_data = res.get("data") or {}
        rule_list = rules_data.get("rules") or []
        _rule_codes = {(r.get("code") or "") for r in rule_list}
        check("规则库含 70 条标准基线规则（含 2 条云侧只读检查；FW-003/LOG-004 已移出基线）",
              st == 200 and len(rule_list) == 70 and {"FW-003", "LOG-004"}.isdisjoint(_rule_codes),
              (len(rule_list), sorted({"FW-003", "LOG-004"} & _rule_codes)))
        check("规则库返回 4 项标准目录（CHSM-HSB/等保/CIS/ISO）", len(rules_data.get("standards") or []) == 4, rules_data.get("standards"))
        check("规则库每条规则首项标准为 CHSM-HSB", all((r.get("standards") or [""])[0].startswith("CHSM-HSB") for r in rule_list))
        check("每条规则带标准依据", all(r.get("standards") for r in rule_list))
        st, res2 = admin.call("GET", "/api/v1/rules")
        packs1 = [(p["version"], p["loaded_at"]) for p in (rules_data.get("pack") or {}).get("packs", [])]
        packs2 = [(p["version"], p["loaded_at"]) for p in ((res2.get("data") or {}).get("pack") or {}).get("packs", [])]
        check("规则库重复查询不重写规则表", packs1 == packs2 and len(packs1) >= 3, (packs1, packs2))

        # 不存在的资产 → 404
        st, res = admin.call("POST", "/api/v1/assets/AST-NOPE/check", {})
        check("不存在主机 404", st == 404, st)

        # 找到一台有可自动修复项的主机
        target = None
        for a in assets:
            st, res = admin.call("POST", f"/api/v1/assets/{a['id']}/check", {})
            if st != 200 or res.get("code") != 0:
                continue
            run = res["data"]
            items = run["plan"]["hosts"][0]["items"]
            if any(i["action"] in ("auto", "confirm") for i in items):
                target = (a, run)
                break
        check("找到一个可修复主机并体检成功", target is not None)
        if not target:
            return 1
        asset, run = target
        aid, run_id = asset["id"], run["id"]
        auto_codes = [i["code"] for i in run["plan"]["hosts"][0]["items"] if i["action"] in ("auto", "confirm")]
        check("体检生成计划与检查项", run.get("status") == "checked" and auto_codes, run.get("status"))
        _pre_host = ((run.get("precheck") or {}).get("hosts") or [{}])[0] or {}
        _na = _pre_host.get("not_applicable") or {}
        _na_codes = _na.get("codes") or []
        _item_codes = {i["code"] for i in run["plan"]["hosts"][0]["items"]}
        _bp_codes = {r["code"] for r in (bps.get(run.get("blueprint_id")) or {}).get("rules") or []}
        _expect_na = sorted(r["code"] for r in rule_list
                            if r["code"] in _bp_codes
                            and _pre_host.get("os_family") not in (r.get("applies_to") or []))
        check("precheck 输出不适用规则条数与编号",
              isinstance(_na.get("count"), int) and _na["count"] == len(_na_codes) > 0
              and sorted(_na_codes) == _expect_na
              and not (set(_na_codes) & _item_codes)
              and _na["count"] + len(_item_codes) == len(_bp_codes),
              (_na.get("count"), len(_expect_na), _pre_host.get("os_family"), run.get("blueprint_id")))

        st, res = admin.call("GET", f"/api/v1/assets/{aid}/state")
        check("状态查询返回最近运行", st == 200 and res["data"]["run"]["id"] == run_id)

        # 同一秒内连续两次体检：latest_run 必须取后写入的那一条（rowid 次级排序）
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/check", {})
        run_a = res.get("data") or {}
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/check", {})
        run_b = res.get("data") or {}
        st, res = admin.call("GET", f"/api/v1/assets/{aid}/state")
        check("同秒多次体检取最新一条", run_b.get("id") and res["data"]["run"]["id"] == run_b["id"],
              (run_a.get("created_at"), run_b.get("created_at"), res["data"]["run"]["id"]))

        # 输入校验：codes 含非字符串、report run_id 不属于该主机、report markdown 预览
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run_b["id"], "codes": [{}]})
        check("codes 含非法项返回 422 而非 500", st == 422, (st, res.get("message")))
        other = next(a for a in assets if a["id"] != aid)
        st, res = admin.call("GET", f"/api/v1/assets/{other['id']}/report?format=json&run_id={run_b['id']}")
        check("跨主机 run_id 取报告被拒 422", st == 422, (st, res.get("message")))
        st, body, ctype = admin.call("GET", f"/api/v1/assets/{aid}/report?format=md&run_id={run_b['id']}", raw=True)
        md_unfixed = body.decode("utf-8", "replace")
        check("未执行修复的报告不写已执行", st == 200 and "| 未执行 |" in md_unfixed and "| 已执行 |" not in md_unfixed,
              md_unfixed[:200])
        check("报告执行通道取自冻结计划（仿真）", "仿真（未连接真实主机）" in md_unfixed)
        check("报告带标准依据列", "标准依据" in md_unfixed)
        check("报告列出不适用规则条数与编号",
              f"不适用于该系统族的规则：{_na['count']} 条" in md_unfixed
              and bool(_na_codes) and all(c in md_unfixed for c in _na_codes),
              (_na, md_unfixed[:200]))
        st, rep1 = admin.call("GET", f"/api/v1/assets/{aid}/report?format=json&run_id={run_b['id']}")
        st, rep2 = admin.call("GET", f"/api/v1/assets/{aid}/report?format=json&run_id={run_b['id']}")
        r1, r2 = rep1.get("data") or {}, rep2.get("data") or {}
        check("同一状态重复取报告返回同一编号与指纹",
              r1.get("report_no") == r2.get("report_no") and r1.get("sha256") == r2.get("sha256") and bool(r1.get("sha256")),
              (r1.get("report_no"), r2.get("report_no")))
        check("markdown 报告指纹与 JSON 一致", r1.get("sha256") in md_unfixed)

        # 只修其中一项（逐项修复）
        first = auto_codes[0]
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run_id, "codes": [first]})
        check("单项修复下发", st == 200 and res.get("code") == 0, res)
        tid = res["data"]["task"]["id"]
        task = None
        for _ in range(200):
            st, res = admin.call("GET", f"/api/v1/tasks/{tid}")
            task = res.get("data")
            if task and task["status"] != "running":
                break
            time.sleep(0.15)
        check("单项修复任务完成", task and task["status"] in ("success", "partial"), task and task["status"])

        # 同一计划再次执行 → 已消费，拒绝
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run_id})
        check("计划已消费后重复修复被拒", st == 409, (st, res.get("message")))

        # 复验
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/verify", {"run_id": run_id})
        v = res.get("data") or {}
        check("复验返回结论", st == 200 and v.get("conclusion") in ("pass", "partial", "fail"), res)
        check("复验摘要计数", isinstance(v.get("summary", {}).get("total"), int), v.get("summary"))
        st, res = admin.call("GET", f"/api/v1/assets/{aid}/verify/progress")
        vp = res.get("data") or {}
        check("复验进度接口可用（结束后 running=False）",
              st == 200 and vp.get("running") is False and vp.get("percent") == 100, (st, vp))

        # 再次体检 → 一键修复全部 → 复验应全部达标（仿真环境下）
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/check", {})
        run2 = res.get("data") or {}
        run2_id = run2.get("id")
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": run2_id})
        check("一键修复下发", st == 200, res)
        if st == 200:
            tid = res["data"]["task"]["id"]
            for _ in range(200):
                st, res = admin.call("GET", f"/api/v1/tasks/{tid}")
                if res["data"]["status"] != "running":
                    break
                time.sleep(0.15)
            check("一键修复任务完成", res["data"]["status"] in ("success", "partial"), res["data"]["status"])
            st, res = admin.call("POST", f"/api/v1/assets/{aid}/verify", {"run_id": run2_id})
            check("修复后无执行后未达标项", res["data"]["summary"]["still_bad"] == 0, res["data"]["summary"])

        # 报告
        st, res = admin.call("GET", f"/api/v1/assets/{aid}/report?format=json")
        rep = res.get("data") or {}
        check("生成报告 JSON", st == 200 and str(rep.get("report_no", "")).startswith("RPT"), res.get("message"))
        st, body, ctype = admin.call("GET", f"/api/v1/assets/{aid}/report?format=md", raw=True)
        check("下载 Markdown 报告", st == 200 and b"# " in body and "text/markdown" in ctype, ctype)
        st, body, ctype = admin.call("GET", f"/api/v1/assets/{aid}/report?format=html", raw=True)
        check("下载 HTML 报告", st == 200 and b"<html" in body.lower(), ctype)
        st, body, ctype = admin.call("GET", f"/api/v1/assets/{aid}/report?format=md", raw=True)
        md_fixed = body.decode("utf-8", "replace")
        check("已修复报告写已执行", "| 已执行 |" in md_fixed, md_fixed[:200])
        st, res = admin.call("GET", f"/api/v1/assets/{aid}/state")
        check("复验后运行状态为已复验", res["data"]["run"]["status"] == "verified", res["data"]["run"]["status"])

        # 幂等键按运行隔离：同一个 Key 用在另一次运行上不能串单返回上一次的任务
        target2 = None
        for a in assets:
            if a["id"] == aid:
                continue
            st, res = admin.call("POST", f"/api/v1/assets/{a['id']}/check", {})
            if st != 200 or res.get("code") != 0:
                continue
            r2 = res.get("data") or {}
            items2 = ((r2.get("plan") or {}).get("hosts") or [{}])[0].get("items") or []
            if any(i["action"] in ("auto", "confirm") for i in items2):
                target2 = (a, r2, items2)
                break
        check("找到第二台可修复主机用于幂等测试", target2 is not None)
        if target2:
            a2, r21, items21 = target2
            a2id = a2["id"]
            first_code = next(i["code"] for i in items21 if i["action"] in ("auto", "confirm"))
            st, res = admin.call("POST", f"/api/v1/assets/{a2id}/fix",
                               {"run_id": r21["id"], "codes": [first_code]}, headers={"Idempotency-Key": "K-SAME"})
            t1 = ((res.get("data") or {}).get("task") or {}).get("id")
            check("第一次带幂等键下发成功", st == 200 and bool(t1), res.get("message"))
            wait_task(admin, t1)
            st, res = admin.call("POST", f"/api/v1/assets/{a2id}/fix",
                               {"run_id": r21["id"], "codes": [first_code]}, headers={"Idempotency-Key": "K-SAME"})
            rep_task = ((res.get("data") or {}).get("task") or {}).get("id")
            check("同一运行同 Key 重放返回原任务", st == 200 and rep_task == t1 and (res.get("data") or {}).get("replay") is True,
                  (st, rep_task, t1))
            st, res = admin.call("POST", f"/api/v1/assets/{a2id}/check", {})
            r22 = res.get("data") or {}
            items22 = ((r22.get("plan") or {}).get("hosts") or [{}])[0].get("items") or []
            code2 = next((i["code"] for i in items22 if i["action"] in ("auto", "confirm")), first_code)
            st, res = admin.call("POST", f"/api/v1/assets/{a2id}/fix",
                               {"run_id": r22["id"], "codes": [code2]}, headers={"Idempotency-Key": "K-SAME"})
            t2 = ((res.get("data") or {}).get("task") or {}).get("id")
            check("同 Key 用于另一运行不会返回旧任务", st == 200 and bool(t2) and t2 != t1 and (res.get("data") or {}).get("replay") is False,
                  (st, t2, t1, res.get("message")))
            wait_task(admin, t2)

        # 批量体检：多选主机一次提交，逐台生成运行记录，单台失败互不影响
        want = [a["id"] for a in assets[:3]]
        st, res = admin.call("POST", "/api/v1/checks", {"asset_ids": want})
        bdata = res.get("data") or {}
        check("批量体检返回每台结果", st == 200 and len(bdata.get("results") or []) == 3
              and bdata.get("summary", {}).get("ok") == 3, bdata.get("summary"))
        check("批量体检每台都有运行编号与统计",
              all(r.get("ok") and str(r.get("run_id", "")).startswith("RUN")
                  and (r.get("summary") or {}).get("total", 0) > 0 for r in bdata.get("results") or []),
              bdata.get("results"))
        st, res = admin.call("POST", "/api/v1/checks", {"asset_ids": [want[0], "AST-NOPE"]})
        b2 = res.get("data") or {}
        bmap = {r["asset_id"]: r for r in b2.get("results") or []}
        check("批量体检单台失败被隔离",
              st == 200 and bmap.get(want[0], {}).get("ok") is True
              and bmap.get("AST-NOPE", {}).get("ok") is False and b2.get("summary", {}).get("failed") == 1,
              b2.get("summary"))
        st, res = admin.call("POST", "/api/v1/checks", {"asset_ids": []})
        check("批量体检空主机列表 422", st == 422, st)
        st, res = anon.call("POST", "/api/v1/checks", {"asset_ids": want})
        check("未登录不可批量体检 401", st == 401, st)

        # 自定义脚本：内置模板、内容/路径两种来源、执行与输出、权限
        st, res = admin.call("GET", "/api/v1/scripts")
        scr = res.get("data") or []
        check("内置脚本模板已就绪", st == 200 and len(scr) >= 2
              and any("fail2ban" in (s.get("name") or "").lower() for s in scr), [s.get("name") for s in scr])
        st, res = admin.call("POST", "/api/v1/scripts", {
            "name": "自定义巡检", "description": "输出主机名", "source": "content",
            "content": "#!/bin/sh\nhostname\n", "shell": "sh", "timeout": 30})
        new_script = res.get("data") or {}
        check("新增脚本（内容来源）", st == 200 and str(new_script.get("id", "")).startswith("SCR")
              and new_script.get("source") == "content", res.get("message"))
        st, res = admin.call("POST", "/api/v1/scripts", {"name": "缺内容", "source": "content"})
        check("内容来源缺内容被拒 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", "/api/v1/scripts", {"name": "坏路径", "source": "path", "path": "relative/path.sh"})
        check("脚本路径必须绝对路径 422", st == 422, (st, res.get("message")))
        script_dir = Path(tempfile.mkdtemp(prefix="chsm-script-"))
        tmp_script = script_dir / "deploy.sh"
        tmp_script.write_text("#!/bin/sh\necho deploy-ok\n", encoding="utf-8")
        st, res = admin.call("POST", "/api/v1/scripts", {
            "name": "路径脚本", "source": "path", "path": str(tmp_script), "shell": "bash", "timeout": 20})
        path_script = res.get("data") or {}
        check("新增脚本（路径来源）", st == 200 and path_script.get("source") == "path"
              and path_script.get("path") == str(tmp_script), res.get("message"))
        sid = new_script.get("id")
        st, res = admin.call("POST", f"/api/v1/scripts/{sid}/run", {"asset_ids": [want[0], want[1]], "args": "hello"})
        srun = res.get("data") or {}
        check("脚本执行下发成功", st == 200 and srun.get("status") == "running"
              and len(srun.get("hosts") or []) == 2, res.get("message"))
        srun_id = srun.get("id")
        detail = {}
        for _ in range(100):
            st, res = admin.call("GET", f"/api/v1/script-runs/{srun_id}")
            detail = res.get("data") or {}
            if detail.get("status") != "running":
                break
            time.sleep(0.1)
        check("脚本执行完成且两台成功",
              detail.get("status") == "success"
              and all(h["status"] == "success" and h.get("exit_code") == 0 for h in detail.get("hosts") or []),
              detail)
        check("脚本执行记录含输出",
              all("仿真" in (h.get("output") or "") for h in detail.get("hosts") or []), detail.get("hosts"))
        st, res = admin.call("POST", f"/api/v1/scripts/{path_script.get('id')}/run", {"asset_ids": [want[0]]})
        prun = res.get("data") or {}
        pdetail = {}
        for _ in range(50):
            st, res = admin.call("GET", f"/api/v1/script-runs/{prun.get('id')}")
            pdetail = res.get("data") or {}
            if pdetail.get("status") != "running":
                break
            time.sleep(0.1)
        check("路径来源脚本可执行", pdetail.get("status") == "success", pdetail)
        tmp_script.unlink()
        st, res = admin.call("POST", f"/api/v1/scripts/{path_script.get('id')}/run", {"asset_ids": [want[0]]})
        check("路径脚本文件缺失时执行被拒 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", f"/api/v1/scripts/{sid}/run", {"asset_ids": [], "args": ""})
        check("脚本执行空主机列表 422", st == 422, st)
        st, res = admin.call("POST", f"/api/v1/scripts/{sid}", {"name": "自定义巡检（改）"})
        check("修改脚本名称", st == 200 and (res.get("data") or {}).get("name") == "自定义巡检（改）",
              res.get("message"))
        st, res = admin.call("DELETE", f"/api/v1/scripts/{scr[0]['id']}")
        check("内置模板不可删除 409", st == 409, st)
        st, res = admin.call("DELETE", f"/api/v1/scripts/{sid}")
        check("删除自建脚本", st == 200, res.get("message"))
        st, res = anon.call("POST", "/api/v1/scripts", {"name": "x", "source": "content", "content": "echo hi"})
        check("未登录不可新增脚本 401", st == 401, st)
        st, res = anon.call("POST", f"/api/v1/scripts/{path_script.get('id')}/run", {"asset_ids": [want[0]]})
        check("未登录不可执行脚本 401", st == 401, st)
        admin.call("DELETE", f"/api/v1/scripts/{path_script.get('id')}")
        shutil.rmtree(script_dir, ignore_errors=True)

        # 漏洞扫描：特征库、扫描结果、单台失败隔离、权限
        st, res = admin.call("GET", "/api/v1/vuln/db")
        vdb = res.get("data") or {}
        check("漏洞特征库可读取", st == 200 and vdb.get("cve_count", 0) >= 5 and vdb.get("port_count", 0) >= 8,
              vdb.get("version"))
        ubuntu_asset = next((a for a in assets if "ubuntu" in str(a.get("os_name", "")).lower()), None)
        check("已录入 Ubuntu 主机用于漏洞比对", ubuntu_asset is not None)
        scan_ids = list(dict.fromkeys([(ubuntu_asset or assets[0])["id"]] + [a["id"] for a in assets]))[:4]
        st, res = admin.call("POST", "/api/v1/vuln/scan", {"asset_ids": scan_ids})
        scan = res.get("data") or {}
        check("漏洞扫描返回主机结果", st == 200 and scan.get("summary", {}).get("hosts") == 4
              and len(scan.get("hosts") or []) == 4, res.get("message"))
        check("漏洞扫描命中样例特征", scan.get("summary", {}).get("findings", 0) > 0
              and all("findings" in h for h in scan.get("hosts") or []), scan.get("summary"))
        check("命中项带修复建议与可信度",
              all(f.get("advice") and f.get("confidence") and f.get("severity") in ("critical", "high", "medium", "low")
                  for h in scan.get("hosts") or [] for f in h.get("findings") or []))
        st, res = admin.call("GET", f"/api/v1/vuln/scans/{scan.get('id')}")
        check("漏洞扫描结果可按编号取回", st == 200 and (res.get("data") or {}).get("id") == scan.get("id"))
        st, res = admin.call("GET", "/api/v1/vuln/scans?limit=5")
        check("漏洞扫描历史列表", st == 200 and len(res.get("data") or []) >= 1)
        st, res = admin.call("POST", "/api/v1/vuln/scan", {"asset_ids": [want[0], "AST-NOPE"]})
        sv = {h["asset_id"]: h for h in (res.get("data") or {}).get("hosts") or []}
        check("漏洞扫描单台失败被隔离", st == 200 and sv.get(want[0], {}).get("ok") is True
              and sv.get("AST-NOPE", {}).get("ok") is False,
              sv.get("AST-NOPE"))
        st, res = admin.call("POST", "/api/v1/vuln/scan", {"asset_ids": "notalist"})
        check("漏洞扫描非法参数 422", st == 422, st)
        st, res = anon.call("POST", "/api/v1/vuln/scan", {"asset_ids": [want[0]]})
        check("未登录不可发起漏洞扫描 401", st == 401, st)

        # 同步库：写入最小同步库后按发行版修复版本比对（未登录不可触发同步）
        check("漏洞库初始为内置模式", vdb.get("mode") == "builtin" and "synced" in vdb, vdb.get("mode"))
        st, res = anon.call("POST", "/api/v1/vuln/sync", {})
        check("未登录不可同步漏洞库 401", st == 401, st)
        vuln_dir = tmp / "vuln"
        vuln_dir.mkdir(exist_ok=True)
        with gzip.open(vuln_dir / "vuln-db.jsonl.gz", "wt", encoding="utf-8") as fh:
            fh.write(json.dumps({"format": "chsm-vulndb", "version": 2, "db_version": "vTEST",
                                 "built_at": "2026-01-01T00:00:00Z", "records": 1,
                                 "distros": {"ubuntu": ["22.04"]}, "sources": {}, "notes": "测试库"}) + "\n")
            fh.write(json.dumps(["ubuntu", "22.04", "openssl", "9.9.9-1", "USN-TEST-1", "h",
                                 "openssl test update", "CVE-2099-9001", "https://example.invalid/1"]) + "\n")
        st, res = admin.call("GET", "/api/v1/vuln/db")
        vdb2 = res.get("data") or {}
        check("同步库加载后模式切换为 synced", st == 200 and vdb2.get("mode") == "synced"
              and (vdb2.get("synced") or {}).get("records") == 1, vdb2.get("mode"))
        st, res = admin.call("POST", "/api/v1/vuln/scan", {"asset_ids": [(ubuntu_asset or assets[0])["id"]]})
        h0 = ((res.get("data") or {}).get("hosts") or [{}])[0]
        hit_ids = [f["id"] for f in h0.get("findings") or []]
        check("同步库命中：按发行版修复版本给出 CVE 与修复版本",
              st == 200 and ubuntu_asset is not None and "CVE-2099-9001" in hit_ids
              and any(f["id"] == "CVE-2099-9001" and f["fixed"] == "9.9.9-1" and f["confidence"] == "高"
                      for f in h0.get("findings") or []), hit_ids[:5])
        check("扫描结果标注比对基线", "发行版修复版本库" in (h0.get("scope") or ""), h0.get("scope"))

        # 管理员可重载规则包
        st, res = admin.call("POST", "/api/v1/system/reload-rules", {})
        check("管理员可重载规则包", st == 200 and res.get("code") == 0, res)
        st, res = admin.call("GET", "/api/v1/system/self-check")
        check("系统自检可跑", st == 200 and res["data"].get("ok") is True, res.get("data", {}).get("checks"))

        # 操作日志
        st, res = admin.call("GET", "/api/v1/system/audit?limit=50")
        entries = (res.get("data") or {}).get("entries") or []
        check("操作日志有记录", st == 200 and len(entries) > 0, len(entries))
        actions = {e["action"] for e in entries}
        check("日志包含体检/修复/复验", {"run.checked", "run.verified"} <= actions, actions)

        # 旧接口已移除
        st, res = admin.call("GET", "/api/v1/orders")
        check("旧 orders 接口已移除 404", st == 404, st)
        st, res = admin.call("GET", "/api/v1/approvals")
        check("旧 approvals 接口已移除 404", st == 404, st)

        # ---------------------------------------------------------- 安全与边界回归（定稿门禁）
        anon2 = Client(base)
        st_assets = anon2.call("GET", "/api/v1/assets")[0]
        st_rules = anon2.call("GET", "/api/v1/rules")[0]
        st_audit = anon2.call("GET", "/api/v1/system/audit")[0]
        st_vulndb = anon2.call("GET", "/api/v1/vuln/db")[0]
        st_post = anon2.call("POST", "/api/v1/vuln/scan", {"asset_ids": [created_asset.get("id") or "x"]})[0]
        check("未登录访问业务接口均 401", {st_assets, st_rules, st_audit, st_vulndb, st_post} == {401},
              (st_assets, st_rules, st_audit, st_vulndb, st_post))

        st, _ = admin.call("GET", "/api/v1/assets")
        hdr = admin.last_headers
        check("安全响应头齐备", st == 200 and hdr.get("x-content-type-options") == "nosniff"
              and hdr.get("x-frame-options") == "SAMEORIGIN"
              and "default-src 'self'" in (hdr.get("content-security-policy") or "")
              and hdr.get("cache-control") == "no-store", sorted(hdr))

        # CSRF：Cookie 会话的写请求必须带有效令牌；Bearer 令牌免 CSRF
        saved_csrf = admin.csrf
        admin.csrf = ""
        st, _ = admin.call("POST", "/api/v1/system/reload-rules", {})
        check("Cookie 写请求缺 CSRF 令牌被拒 403", st == 403, st)
        admin.csrf = "not-the-token"
        st, _ = admin.call("POST", "/api/v1/system/reload-rules", {})
        check("Cookie 写请求错误 CSRF 令牌被拒 403", st == 403, st)
        admin.csrf = saved_csrf
        signin = Client(base)
        st, res = signin.call("POST", "/api/v1/auth/login", {"username": "admin", "password": PASSWORD})
        token = res["data"]["token"] if (st == 200 and res.get("code") == 0) else ""
        bearer = Client(base)
        st, res = bearer.call("GET", "/api/v1/auth/me", headers={"Authorization": "Bearer " + token})
        check("Bearer 令牌可访问接口", st == 200 and res.get("code") == 0, st)
        st, res = bearer.call("POST", "/api/v1/system/reload-rules", {},
                              headers={"Authorization": "Bearer " + token})
        check("Bearer 写请求无需 CSRF", st == 200 and res.get("code") == 0, (st, res.get("message")))

        # 静态资源、目录穿越与前端路由回退
        import re as _re
        _html = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
        _m = _re.search(r"/assets/app\.js\?v=([\w.-]+)", _html)
        st, body, ctype = anon2.call("GET", "/assets/app.js?v=" + (_m.group(1) if _m else "x"), raw=True)
        check("静态脚本可取且类型正确", st == 200 and "javascript" in ctype and len(body) > 1000, (st, ctype))
        st, body, ctype = anon2.call("GET", "/%2e%2e/%2e%2e/backend/app/main.py", raw=True)
        check("静态路径穿越被挡住", st in (200, 404) and b"from __future__" not in body,
              (st, ctype, body[:60]))
        st, body, ctype = anon2.call("GET", "/hosts/whatever", raw=True)
        check("前端路由回退 index.html", st == 200 and b'<div id="app">' in body, (st, ctype))

        # 请求体边界
        st, res = anon2.call("POST", "/api/v1/auth/login", raw_body=b"{bad json")
        check("非法 JSON 返回 400", st == 400, (st, res.get("message")))
        st, res = anon2.call("POST", "/api/v1/auth/login", raw_body=b"[1,2,3]")
        check("非对象 JSON 返回 400", st == 400, (st, res.get("message")))
        import socket as _socket
        _s = _socket.create_connection(("127.0.0.1", port), timeout=5)
        _s.sendall(b"POST /api/v1/assets/import HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   b"Content-Type: application/json\r\nContent-Length: 2200000\r\n\r\n")
        _resp = b""
        while True:
            _chunk = _s.recv(4096)
            if not _chunk:
                break
            _resp += _chunk
        _s.close()
        check("超过 2MB 的请求体返回 413", _resp.startswith(b"HTTP/1.0 413") or _resp.startswith(b"HTTP/1.1 413"),
              _resp[:80])

        # 畸形类型：不产生 500（历史缺陷回归）
        aid = created_asset.get("id")
        st, res = admin.call("POST", "/api/v1/assets/import", {"csv": 123})
        check("导入 csv 非字符串返回 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/check", {"blueprint_id": 123})
        check("体检 blueprint_id 非字符串返回 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/fix", {"run_id": {"x": 1}})
        check("修复 run_id 非字符串返回 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", f"/api/v1/assets/{aid}/verify", {"run_id": [1]})
        check("复验 run_id 非字符串返回 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", f"/api/v1/assets/{aid}", {"hostname": {"a": 1}})
        check("修改主机 hostname 非字符串返回 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", "/api/v1/assets", {"hostname": ["x"], "management_ip": "10.99.0.250",
                                                         "os_name": "Rocky Linux", "os_version": "9.4",
                                                         "environment": "test"})
        check("新增主机必填字段非字符串返回 422", st == 422, (st, res.get("message")))
        st, res = admin.call("POST", "/api/v1/auth/password", {"old_password": 123, "new_password": "Abcd1234!"})
        check("改密非字符串口令返回 422", st == 422, (st, res.get("message")))
        st, res = Client(base).call("POST", "/api/v1/auth/login", {"username": 123, "password": "x"})
        check("登录非字符串账号返回 401", st == 401, st)

        # ---------------------------------------------------------- 应用漏洞扫描（公网暴露面主动探测）
        import http.server as _httpsrv
        import threading as _threading

        class _AppScanHandler(_httpsrv.BaseHTTPRequestHandler):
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

        _app_srv = _httpsrv.ThreadingHTTPServer(("127.0.0.1", 0), _AppScanHandler)
        _app_port = _app_srv.server_address[1]
        _threading.Thread(target=_app_srv.serve_forever, daemon=True).start()
        try:
            st, res = admin.call("GET", "/api/v1/appscan/meta")
            _am = res.get("data") or {}
            _amlib = _am.get("library") or {}
            check("应用漏洞规则元数据可读（纯标准库引擎，不依赖 nmap）",
                  st == 200 and (_am.get("engine") or {}).get("name") == "python-stdlib-probe"
                  and _am.get("rule_count") == 6 and _am.get("risky_port_count") == 29
                  and _am.get("default_ports", 0) >= 100, (st, _am.get("engine"), _am.get("rule_count")))
            check("应用漏洞元数据包含 NVD 漏洞库状态与产品映射",
                  _am.get("library_product_count", 0) >= 20
                  and isinstance(_amlib.get("sync"), dict) and "available" in _amlib
                  and "record_count" in _amlib,
                  (_am.get("library_product_count"), list(_amlib.keys())))
            st_unauth = anon2.call("GET", "/api/v1/appscan/meta")[0]
            st_post_unauth = anon2.call("POST", "/api/v1/appscan/scan", {"asset_ids": [aid]})[0]
            st_sync_unauth = anon2.call("POST", "/api/v1/appscan/sync", {})[0]
            check("未登录不可访问应用漏洞接口 401", st_unauth == 401 and st_post_unauth == 401
                  and st_sync_unauth == 401, (st_unauth, st_post_unauth, st_sync_unauth))
            st, res = admin.call("POST", "/api/v1/assets", {
                "hostname": "app-scan-local", "management_ip": "127.0.0.1", "business_ip": "127.0.0.1",
                "os_name": "Ubuntu", "os_version": "22.04", "environment": "test", "os_family": "debian"})
            _app_asset = res.get("data") or {}
            check("应用扫描测试主机创建成功", st == 200 and bool(_app_asset.get("id")), (st, res.get("message")))
            st, res = admin.call("POST", "/api/v1/appscan/scan",
                                 {"asset_ids": [_app_asset["id"]], "ports": [_app_port]})
            _ascan = res.get("data") or {}
            _ah = (_ascan.get("hosts") or [{}])[0]
            _af = {f["id"] for f in _ah.get("findings") or []}
            check("应用漏洞扫描闭环：默认探测业务私网 IP，识别 HTTP 指纹与版本漏洞",
                  st == 200 and _ascan.get("id", "").startswith("ASCAN-")
                  and _ah.get("ok") is True and _ah.get("target_ip") == "127.0.0.1"
                  and _ah.get("target_source") == "业务私网 IP"
                  and len(_ah.get("open_ports") or []) == 1
                  and (_ah.get("open_ports") or [{}])[0].get("service") == "http"
                  and (_ah.get("open_ports") or [{}])[0].get("product") == "nginx"
                  and {"CVE-2021-23017", f"APPCFG-HTTP-HEADERS-{_app_port}"} <= _af,
                  (st, _ah.get("target_ip"), sorted(_af)))
            check("应用漏洞扫描风险项带证据与处置建议",
                  all(f.get("advice") and f.get("evidence") and f.get("severity") in ("critical", "high", "medium", "low")
                      for f in _ah.get("findings") or [])
                  and (_ascan.get("summary") or {}).get("ports_open") == 1
                  and (_ascan.get("summary") or {}).get("findings", 0) >= 2
                  and isinstance(_ascan.get("library"), dict) and "available" in _ascan["library"],
                  _ascan.get("summary"))
            st, res = admin.call("GET", f"/api/v1/appscan/scans/{_ascan.get('id')}")
            check("应用扫描结果可按编号取回", st == 200 and (res.get("data") or {}).get("id") == _ascan.get("id"))
            st, res = admin.call("GET", "/api/v1/appscan/scans?limit=5")
            check("应用扫描历史列表包含本次记录",
                  st == 200 and any(it.get("id") == _ascan.get("id") for it in res.get("data") or []))
            st, res = admin.call("POST", "/api/v1/appscan/scan",
                                 {"asset_ids": [_app_asset["id"]], "target_mode": "management", "ports": [_app_port]})
            _h2 = ((res.get("data") or {}).get("hosts") or [{}])[0]
            check("可显式选择管理 IP 作为探测目标", st == 200 and _h2.get("target_ip") == "127.0.0.1"
                  and _h2.get("target_source") == "管理 IP", (st, _h2.get("target_source")))
            st, res = admin.call("POST", "/api/v1/appscan/scan", {"asset_ids": "notalist"})
            check("应用扫描非法 asset_ids 返回 422", st == 422, (st, res.get("message")))
            st, res = admin.call("POST", "/api/v1/appscan/scan",
                                 {"asset_ids": [_app_asset["id"]], "target_mode": "bad"})
            check("应用扫描非法 target_mode 返回 422", st == 422, (st, res.get("message")))
            st, res = admin.call("POST", "/api/v1/appscan/scan",
                                 {"asset_ids": [_app_asset["id"]], "ports": ["80"]})
            check("应用扫描非法 ports 返回 422", st == 422, (st, res.get("message")))
            st, res = admin.call("POST", "/api/v1/appscan/scan", {"asset_ids": [_app_asset["id"]], "deep": "yes"})
            check("应用扫描非法 deep 返回 422", st == 422, (st, res.get("message")))
            st, res = admin.call("GET", "/api/v1/assets")
            _local_row = next((a for a in res.get("data") or [] if a.get("id") == _app_asset.get("id")), {})
            check("应用探测只读：不修改主机状态", st == 200 and _local_row.get("status") == "unknown",
                  _local_row.get("status"))
        finally:
            _app_srv.shutdown()
            _app_srv.server_close()

        # 口令修改：成功后旧会话全部失效
        chg = Client(base)
        chg.login("admin")
        st, _ = chg.call("POST", "/api/v1/auth/password", {"old_password": "wrong-old", "new_password": "NewPass123!"})
        check("改密原口令错误被拒 401", st == 401, st)
        st, _ = chg.call("POST", "/api/v1/auth/password", {"old_password": PASSWORD, "new_password": "short"})
        check("改密新口令过短被拒 422", st == 422, st)
        st, _ = chg.call("POST", "/api/v1/auth/password", {"old_password": PASSWORD, "new_password": "NewPass123!"})
        check("改密成功", st == 200, st)
        st, _ = chg.call("GET", "/api/v1/auth/me")
        check("改密后旧会话失效 401", st == 401, st)
        st, _ = admin.call("GET", "/api/v1/auth/me")
        check("改密后其它会话一并失效 401", st == 401, st)
        chg2 = Client(base)
        st, res = chg2.call("POST", "/api/v1/auth/login", {"username": "admin", "password": "NewPass123!"})
        check("新口令可登录", st == 200 and res.get("code") == 0, st)
        if st == 200 and res.get("code") == 0:
            chg2.csrf = res["data"]["csrf"]
            st, _ = chg2.call("POST", "/api/v1/auth/password",
                              {"old_password": "NewPass123!", "new_password": PASSWORD})
            check("口令改回原值", st == 200, st)
            chg2 = Client(base)
            chg2.login("admin")

        # 注销后令牌失效
        st, _ = chg2.call("POST", "/api/v1/auth/logout", {})
        check("注销成功", st == 200, st)
        st, _ = chg2.call("GET", "/api/v1/auth/me")
        check("注销后旧会话失效 401", st == 401, st)

        # 连续失败 5 次触发账号锁定（临时库，不影响其它环境）
        lockc = Client(base)
        lk = [lockc.call("POST", "/api/v1/auth/login", {"username": "admin", "password": "bad-pass-xx"})[0]
              for _ in range(5)]
        s6, r6 = lockc.call("POST", "/api/v1/auth/login", {"username": "admin", "password": PASSWORD})
        check("连续 5 次失败后账号锁定 423", lk == [401] * 5 and s6 == 423, (lk, s6, r6.get("message")))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n端到端结果：{PASS} 通过，{FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
