"""运维命令行：现场排障与初始化用。

    python -m app.cli doctor              # 自检，输出人类可读报告
    python -m app.cli version             # 版本与规则包
    python -m app.cli init                # 建库、建账号、校验规则包、补齐状态
    python -m app.cli user list
    python -m app.cli user add <用户名> <角色> --password <口令> --display <显示名>
    python -m app.cli user unlock <用户名>
    python -m app.cli rules validate      # 只校验规则包，不写库
    python -m app.cli audit verify        # 校验审计哈希链
    python -m app.cli seed-demo           # 演示数据
"""

from __future__ import annotations

import argparse
import json
import sys

from . import version
from .core import audit as audit_mod
from .core import auth, config, db
from .rules import engine
from .services import assets as assets_svc
from .services import blueprints as bp_svc
from .services import system


def _ensure() -> None:
    config.ensure_dirs()
    db.init_db()


def cmd_doctor(_args) -> int:
    _ensure()
    data = system.self_check()
    print(f"自检时间：{data['checked_at']}")
    for item in data["checks"]:
        mark = "✓" if item["ok"] is True else ("!" if item["ok"] is None else "✗")
        print(f"  {mark} {item['label']}：{item['detail']}")
        if item["ok"] is not True and item["hint"]:
            print(f"      建议：{item['hint']}")
    print(f"\n结论：{'全部通过' if data['ok'] else f'{data['errors']} 个错误'}，{data['warnings']} 个提示")
    return 0 if data["ok"] else 1


def cmd_version(_args) -> int:
    info = version.describe()
    print(json.dumps({"platform": info, "schema": db.schema_version() if config.DB_PATH.exists() else None},
                     ensure_ascii=False, indent=2))
    return 0


def cmd_init(_args) -> int:
    from .main import bootstrap

    print(json.dumps(bootstrap(), ensure_ascii=False, indent=2))
    return 0


def cmd_user(args) -> int:
    _ensure()
    if args.action == "list":
        for user in auth.list_users():
            print(f"{user['username']:<12} {user['role']:<10} {user['display']}  {user['last_login_at'] or '从未登录'}")
        return 0
    if args.action == "add":
        if not args.username or not args.role:
            print("用法：user add <用户名> <角色> --password <口令>")
            return 2
        if args.role not in auth.ROLE_PERMS:
            print(f"角色必须是：{', '.join(auth.ROLE_PERMS)}")
            return 2
        password = args.password
        if not password:
            import getpass

            password = getpass.getpass("口令（至少 8 位）：")
        user = auth.create_user(args.username, args.display or args.username, args.role, password)
        audit_mod.audit("cli", "user.created", user["username"], detail={"role": args.role})
        print(f"已创建 {user['username']}（{user['role']}）")
        return 0
    if args.action == "unlock":
        if not args.username:
            print("用法：user unlock <用户名>")
            return 2
        row = db.query_one("SELECT id FROM users WHERE username=?", (args.username,))
        if not row:
            print("用户不存在")
            return 1
        db.update("users", "id", row["id"], {"failed_attempts": 0, "locked_until": None})
        audit_mod.audit("cli", "user.unlocked", args.username)
        print(f"已解锁 {args.username}")
        return 0
    print("未知子命令")
    return 2


def cmd_rules(args) -> int:
    if args.action == "validate":
        packs = engine.load_pack_files()
        if not packs:
            print("没有找到任何规则包（rules/packs/*/rules.json）")
            return 1
        bad = 0
        for pack in packs:
            errs = engine.validate_pack(pack)
            status = "通过" if not errs else f"{len(errs)} 个错误"
            print(f"{pack.get('pack_version', '?')}: {status}（{len(pack.get('rules') or [])} 条规则）")
            for err in errs:
                print(f"    - {err}")
            bad += len(errs)
        return 0 if bad == 0 else 1
    if args.action == "reload":
        _ensure()
        engine.sync_packs()
        bp_svc.invalidate()
        print(json.dumps(bp_svc.rule_pack_status(), ensure_ascii=False, indent=2))
        return 0
    return 2


def cmd_audit(args) -> int:
    _ensure()
    if args.action == "verify":
        result = audit_mod.verify()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    return 2


def cmd_seed(_args) -> int:
    _ensure()
    created = assets_svc.seed_assets("cli")
    print(f"新增 {created} 台演示主机")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chsm", description="CHSM 运维命令行")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("doctor", help="系统自检")
    sub.add_parser("version", help="版本信息")
    sub.add_parser("init", help="初始化数据库与内置数据")
    sub.add_parser("seed-demo", help="写入演示主机")

    user = sub.add_parser("user", help="用户管理")
    user.add_argument("action", choices=["list", "add", "unlock"])
    user.add_argument("username", nargs="?")
    user.add_argument("role", nargs="?")
    user.add_argument("--password")
    user.add_argument("--display")

    rules = sub.add_parser("rules", help="规则包")
    rules.add_argument("action", choices=["validate", "reload"])

    audit = sub.add_parser("audit", help="审计")
    audit.add_argument("action", choices=["verify"])
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "doctor": cmd_doctor,
        "version": cmd_version,
        "init": cmd_init,
        "seed-demo": cmd_seed,
        "user": cmd_user,
        "rules": cmd_rules,
        "audit": cmd_audit,
    }
    if not args.command:
        parser.print_help()
        return 0
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
