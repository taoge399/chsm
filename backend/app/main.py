"""服务入口：初始化 → 自检收敛 → 启动。

启动顺序是有讲究的：
1) 建目录、跑迁移（失败就退出，不带病启动）；
2) 建唯一的管理员账号（初始口令取 CHSM_ADMIN_PASSWORD，未设置时用内置默认初始口令）；
3) 校验并落库规则包（坏包整包拒绝，宁可起不来也不带病跑）；
4) 补齐主机状态初值（仅仿真模式；真实主机状态由 SSH 采集）；
5) 收敛僵尸任务（进程崩溃留下的 running 不能被当成"仍在执行"）；
6) 清理过期会话。
"""

from __future__ import annotations

import sys
import threading

from . import version
from .api import routes as _routes  # noqa: F401  注册路由
from .core import auth, config, db, http
from .executors import simulate
from .rules import engine
from .services import assets as assets_svc
from .services import blueprints as bp_svc
from .services import execution as exec_svc
from .services import scripts as scripts_svc
from .services import system
from .services import vulnscan as vuln_svc


def bootstrap() -> dict:
    config.ensure_dirs()
    migrated = db.init_db()
    created = auth.bootstrap_users()
    packs = engine.sync_packs()
    bp_svc.invalidate()
    scripts_svc.ensure_builtin()
    pack = engine.active_pack()
    if config.EXECUTOR != "ssh":
        for row in db.query("SELECT * FROM assets WHERE deleted_at IS NULL"):
            simulate.ensure_states(row, engine.rules_for(pack["pack_version"], row))
    interrupted = exec_svc.resume_interrupted()
    purged = auth.purge_expired()
    return {
        "migrated": migrated,
        "users": created,
        "packs": [p["pack_version"] for p in packs],
        "interrupted_tasks": interrupted["interrupted"],
        "purged_sessions": purged,
    }


def main() -> None:
    boot = bootstrap()
    info = version.describe()
    print("=" * 66)
    print(f"CHSM 云主机初始化与安全管理平台  v{info['version']}  ({info['build']})")
    print("=" * 66)
    print(f"数据库：{config.DB_PATH}（schema v{db.schema_version()}，本次迁移 {boot['migrated']['applied'] or '无'}）")
    print(f"规则包：{', '.join(boot['packs']) or '无'}")
    print(f"执行通道：{'仿真（不连接任何真实主机）' if config.EXECUTOR != 'ssh' else 'SSH 真实执行'}")
    if boot["users"]["created"]:
        print(f"管理员账号：{auth.ADMIN_USERNAME}（已初始化初始口令，请登录后及时修改）")
    if boot["interrupted_tasks"]:
        print(f"注意：{boot['interrupted_tasks']} 个中断任务已标记 interrupted，需要人工确认")
    if not boot["packs"]:
        print("警告：没有可用规则包，体检与计划功能不可用（自检会报错）")
    print("-" * 66)
    check = system.self_check()
    if not check["ok"]:
        print(f"自检发现 {check['errors']} 个错误：")
        for item in check["checks"]:
            if item["ok"] is False:
                print(f"  ✗ {item['label']}：{item['detail']}")
    # 后台预热发行版漏洞库索引：页面打开/首次扫描不必现读 24MB 级 gzip 索引
    threading.Thread(target=vuln_svc.warm_synced_db, name="vuln-db-warm", daemon=True).start()
    http.serve(config.HOST, config.PORT)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
