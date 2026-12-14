#!/usr/bin/env python
"""chsmctl — 现场运维命令行（备份/恢复/补丁/自检/诊断包）。

现场只有这份工具，所以每个子命令都必须做到：默认安全、失败说人话、留下证据。

用法：
    python scripts/chsmctl.py version
    python scripts/chsmctl.py doctor
    python scripts/chsmctl.py backup [--out DIR]
    python scripts/chsmctl.py restore <备份包.tar.gz> --yes [--force]
    python scripts/chsmctl.py patch list [--dir DIR]
    python scripts/chsmctl.py patch inspect <补丁目录或 .tar.gz> [--allow-unsigned]
    python scripts/chsmctl.py patch apply <补丁目录或 .tar.gz> [--operator NAME] [--allow-unsigned] [--dry-run] [--yes]
    python scripts/chsmctl.py patch rollback <patch_id> [--operator NAME] [--yes]
    python scripts/chsmctl.py audit verify
    python scripts/chsmctl.py diag [--out DIR]

退出码：0 成功；1 业务失败（有明确原因，可据此处理）；2 参数/环境不满足。
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import shutil
import socket
import sqlite3
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app import version as version_mod  # noqa: E402
from app.core import audit, config, db  # noqa: E402
from app.core.errors import ApiError  # noqa: E402
from app.services import patching, system  # noqa: E402

OK, BIZ_FAIL, ENV_FAIL = 0, 1, 2


def out(text: str = "") -> None:
    print(text)


def head(title: str) -> None:
    out("")
    out(title)
    out("-" * len(title))


def stamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def guard_service_stopped() -> None:
    """替换数据库前必须确认服务已停，否则会写坏正在使用的库。"""
    probe = socket.socket()
    probe.settimeout(0.4)
    try:
        probe.connect((config.HOST if config.HOST not in ("0.0.0.0", "") else "127.0.0.1", config.PORT))
        raise SystemExit(_env_fail(
            f"检测到服务仍在 {config.HOST}:{config.PORT} 监听。恢复数据库前必须先停止服务，"
            "否则会用旧快照覆盖正在写入的库。"))
    except (ConnectionRefusedError, socket.timeout, OSError):
        return
    finally:
        probe.close()


def _env_fail(message: str) -> int:
    out(f"✗ {message}")
    return ENV_FAIL


def _biz_fail(message: str, hint: str | None = None) -> int:
    out(f"✗ {message}")
    if hint:
        out(f"  建议：{hint}")
    return BIZ_FAIL


def confirm(prompt: str, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    return input(f"{prompt} [输入 yes 继续] ").strip().lower() == "yes"


# ------------------------------------------------------------------ version

def cmd_version(args) -> int:
    info = version_mod.describe()
    head("版本")
    out(f"  平台版本   {info['version']}")
    if not info.get("git"):
        out("  发布 tag   —（无法读取 git：无 .git 或未安装 git，按发布包形态处理）")
        out(f"  提交       未知（以 VERSION={info['version']} 与发布清单为准）")
    else:
        if info.get("tag"):
            out(f"  发布 tag   {info['tag']}（与 VERSION {'一致' if info.get('tag_matches') else '不一致'}）")
        else:
            out("  发布 tag   —（开发构建，非 tag 提交不可用于发布）")
        out(f"  提交       {info.get('commit')}{'（工作区有未提交改动）' if info.get('dirty') else ''}")
    try:
        db.init_db()
        out(f"  数据库     schema v{db.schema_version()} · {config.DB_PATH}")
        rows = db.query("SELECT patch_id, version, state, applied_at FROM applied_patches "
                        "WHERE state='applied' ORDER BY applied_at")
        out(f"  已装补丁   {len(rows)} 个" + ("" if rows else "（无）"))
        for row in rows:
            out(f"             {row['patch_id']} → {row['version']}  {row['applied_at']}")
    except Exception as exc:  # noqa: BLE001
        out(f"  数据库     读取失败：{exc}")
    return OK


# ------------------------------------------------------------------ doctor

def cmd_doctor(args) -> int:
    db.init_db()
    result = system.self_check()
    head(f"自检：{result['errors']} 项错误 / {result['warnings']} 项告警")
    for item in result["checks"]:
        mark = "✓" if item["ok"] is True else ("✗" if item["ok"] is False else "!")
        out(f"  {mark} {item['label']}  —  {item['detail']}")
        if item["ok"] is not True and item["hint"]:
            out(f"      建议：{item['hint']}")
    if result["errors"]:
        out("")
        out(f"存在 {result['errors']} 项硬错误，先处理再继续变更。")
        return BIZ_FAIL
    if result["warnings"]:
        out("")
        out(f"存在 {result['warnings']} 项告警，不阻塞变更，但建议在维护窗口内处理。")
    return OK


# ------------------------------------------------------------------ backup

def cmd_backup(args) -> int:
    db.init_db()
    target_dir = pathlib.Path(args.out) if args.out else config.BACKUP_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    ver = version_mod.read_version()
    name = f"chsm-backup-{ver}-{stamp()}"
    work = pathlib.Path(tempfile.mkdtemp(prefix="chsm-backup-"))
    try:
        snapshot = work / "chsm.db"
        src = sqlite3.connect(f"file:{config.DB_PATH}?mode=ro", uri=True)
        dst = sqlite3.connect(snapshot)
        with dst:
            src.backup(dst)  # 在线一致性快照，不中断服务
        dst.close()
        src.close()

        rules_dir = work / "rules"
        if config.RULES_DIR.exists():
            shutil.copytree(config.RULES_DIR, rules_dir)
        (work / "VERSION").write_text(ver + "\n", encoding="utf-8")
        manifest = {
            "kind": "chsm-backup",
            "created_at": db.utcnow(),
            "platform_version": ver,
            "platform": version_mod.describe(),
            "schema_version": db.schema_version(),
            "db_bytes": snapshot.stat().st_size,
            "db_sha256": patching._sha256_file(snapshot),
            "rules_pack": _rules_pack_summary(),
            "counts": _counts(),
        }
        (work / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        archive = target_dir / f"{name}.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            for item in work.iterdir():
                tf.add(item, arcname=item.name)
        head("备份完成")
        out(f"  文件       {archive}")
        out(f"  大小       {archive.stat().st_size / 1024:.1f} KB")
        out(f"  平台版本   {ver} · schema v{manifest['schema_version']}")
        out(f"  数据库摘要 {manifest['db_sha256'][:16]}…")
        out(f"  业务数据   {json.dumps(manifest['counts'], ensure_ascii=False)}")
        out("")
        out("  恢复方法：停止服务 → chsmctl restore <该文件> --yes → 启动服务")
        return OK
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _rules_pack_summary() -> dict:
    try:
        pack = db.query_one("SELECT version, checksum FROM rule_packs WHERE active=1")
        return {"active": pack["version"], "checksum": pack["checksum"]} if pack else {}
    except Exception:  # noqa: BLE001
        return {}


def _counts() -> dict:
    tables = ("assets", "orders", "tasks", "audit_logs", "applied_patches")
    result = {}
    for table in tables:
        try:
            result[table] = db.query_one(f"SELECT COUNT(*) AS c FROM {table}")["c"]
        except Exception:  # noqa: BLE001
            result[table] = None
    return result


# ------------------------------------------------------------------ restore

def cmd_restore(args) -> int:
    archive = pathlib.Path(args.archive)
    if not archive.exists():
        return _env_fail(f"备份包不存在：{archive}")
    guard_service_stopped()
    work = pathlib.Path(tempfile.mkdtemp(prefix="chsm-restore-"))
    try:
        with tarfile.open(archive) as tf:
            for member in tf.getmembers():
                name = member.name.replace("\\", "/")
                if name.startswith("/") or ".." in name.split("/") or member.issym() or member.islnk():
                    return _env_fail(f"备份包内含非法条目，已拒绝：{member.name}")
            tf.extractall(work, filter="data")
        manifest_file = work / "manifest.json"
        if not manifest_file.exists():
            return _env_fail("备份包缺少 manifest.json，不是平台生成的备份")
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        head("待恢复的备份")
        out(f"  创建时间   {manifest['created_at']}")
        out(f"  平台版本   {manifest['platform_version']} · schema v{manifest['schema_version']}")
        out(f"  业务数据   {json.dumps(manifest['counts'], ensure_ascii=False)}")
        out(f"  当前版本   {version_mod.read_version()} · schema v{db.schema_version() if _db_ok() else '?'}")
        if str(manifest["platform_version"]) != version_mod.read_version() and not args.force:
            return _biz_fail(
                f"备份来自 {manifest['platform_version']}，当前平台是 {version_mod.read_version()}",
                "跨版本恢复必须加 --force，并先阅读 docs/08 的降级说明")
        snapshot = work / "chsm.db"
        actual = patching._sha256_file(snapshot)
        if actual != manifest.get("db_sha256"):
            return _biz_fail("备份包内数据库校验和不符（介质损坏），已中止", "重新获取备份文件")
        if not confirm(f"将用该备份覆盖 {config.DB_PATH}，并先备份当前数据。确认？", args.yes):
            return _biz_fail("未确认，已取消", "确认无误后加 --yes 执行")

        safety = config.BACKUP_DIR / f"pre-restore-{stamp()}.db"
        config.BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        if config.DB_PATH.exists():
            shutil.copy2(config.DB_PATH, safety)
        for suffix in ("-wal", "-shm"):
            side = pathlib.Path(str(config.DB_PATH) + suffix)
            side.unlink(missing_ok=True)
        shutil.copy2(snapshot, config.DB_PATH)
        head("恢复完成")
        out(f"  数据库     {config.DB_PATH}")
        out(f"  恢复前备份 {safety}")
        if args.with_rules and (work / "rules").is_dir():
            backup_rules = config.BACKUP_DIR / f"rules-{stamp()}"
            if config.RULES_DIR.exists():
                shutil.copytree(config.RULES_DIR, backup_rules)
            shutil.copytree(work / "rules", config.RULES_DIR, dirs_exist_ok=True)
            out(f"  规则包     已随备份覆盖（原规则备份在 {backup_rules}）")
        out("")
        out("  下一步：启动服务 → chsmctl doctor 确认自检全绿")
        return OK
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _db_ok() -> bool:
    try:
        db.init_db()
        return True
    except Exception:  # noqa: BLE001
        return False


# ------------------------------------------------------------------ patch

def _resolve_patch(path_text: str) -> tuple[pathlib.Path, pathlib.Path | None]:
    """返回（补丁目录, 需清理的临时目录）。"""
    path = pathlib.Path(path_text)
    if not path.exists():
        raise SystemExit(_env_fail(f"补丁路径不存在：{path}"))
    if path.is_dir():
        return path, None
    root, _ = patching.extract_archive(path)
    return root, root


def cmd_patch(args) -> int:
    db.init_db()
    if args.patch_cmd == "list":
        items = patching.list_local(pathlib.Path(args.dir) if args.dir else None)
        head(f"本地补丁介质（{len(items)} 个）")
        if not items:
            out("  deployment/patches 下没有可用补丁包。")
            return OK
        for item in items:
            if item.get("error"):
                out(f"  ✗ {item['path']}：{item['error']}")
                continue
            state = item["state"] or "未安装"
            out(f"  {item['patch_id']}  {item['kind']:<7} {item['version']:<10} "
                f"[{state}]  可应用于 {', '.join(item['from_versions'])}")
        history = patching.history(10)
        head("最近的安装记录")
        if not history:
            out("  无")
        for row in history:
            out(f"  {row['applied_at'][:19]}  {row['patch_id']:<24} {row['result']:<8} {row['state']}")
        return OK

    if args.patch_cmd == "inspect":
        target, tmp = _resolve_patch(args.target)
        try:
            report = patching.inspect(target, args.allow_unsigned)
        except ApiError as exc:
            return _biz_fail(exc.message, exc.hint)
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
        p = report["patch"]
        head(f"补丁预检：{p['patch_id']}")
        out(f"  类型       {p['kind']} / {p['target_component']}")
        out(f"  目标版本   {p['version']}")
        out(f"  可应用     {', '.join(p['from_versions'])}")
        out(f"  当前版本   {report['platform_version']}")
        out(f"  签名       {report['signature'].get('detail')}")
        out(f"  文件       {len(report['files'])} 个")
        for f in report["files"]:
            out(f"             {f['will']:<8} {f['path']}  ({f['size']} B)")
        if report["problems"]:
            head("载荷问题")
            for item in report["problems"]:
                out(f"  ✗ {item}")
        if report["blocked"]:
            head("阻塞项")
            for item in report["blocked"]:
                out(f"  ✗ {item}")
        out("")
        out("  结论：" + ("可以安装" if report["installable"] else "不能安装，先处理上面的问题"))
        return OK if report["installable"] else BIZ_FAIL

    if args.patch_cmd == "apply":
        target, tmp = _resolve_patch(args.target)
        try:
            try:
                report = patching.inspect(target, args.allow_unsigned)
            except ApiError as exc:
                return _biz_fail(exc.message, exc.hint)
            if not report["installable"]:
                return _biz_fail("预检未通过：" + "；".join(report["blocked"] + report["problems"]))
            if args.dry_run:
                out("预检通过（--dry-run 未改动任何文件）")
                return OK
            if not confirm(f"将安装补丁 {report['patch']['patch_id']}，安装前会自动备份被覆盖的文件。确认？",
                           args.yes):
                return _biz_fail("未确认，已取消", "确认无误后加 --yes 执行")
            result = patching.apply(target, args.operator or _default_operator(), args.allow_unsigned)
        except ApiError as exc:
            return _biz_fail(exc.message, exc.hint)
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
        head("安装完成")
        out(f"  补丁       {result['patch']['patch_id']} → {result['patch']['version']}")
        out(f"  备份目录   {result['backup']}")
        out(f"  审计       已记录 patch.applied")
        out("")
        out("  下一步：重启服务（python run.py 或 docker compose restart）→ chsmctl doctor → 观察 10 分钟")
        out(f"  回滚：chsmctl patch rollback {result['patch']['patch_id']} --yes")
        return OK

    if args.patch_cmd == "rollback":
        if not confirm(f"将回滚补丁 {args.patch_id}，文件恢复到安装前内容。确认？", args.yes):
            return _biz_fail("未确认，已取消", "确认无误后加 --yes 执行")
        try:
            result = patching.rollback(args.patch_id, args.operator or _default_operator())
        except ApiError as exc:
            return _biz_fail(exc.message, exc.hint)
        head("回滚完成")
        out(f"  已恢复   {', '.join(result['restored']) or '无'}")
        out(f"  已删除   {', '.join(result['removed']) or '无'}")
        out("")
        out("  下一步：重启服务 → chsmctl doctor 确认版本与自检")
        return OK

    return _env_fail("未知 patch 子命令")


def _default_operator() -> str:
    return os.environ.get("CHSM_OPERATOR") or os.environ.get("USERNAME") or os.environ.get("USER") or "cli"


# ------------------------------------------------------------------ audit / diag

def cmd_audit(args) -> int:
    db.init_db()
    if args.audit_cmd != "verify":
        return _env_fail("目前只支持 audit verify")
    chain = audit.verify()
    head("审计链校验")
    out(f"  记录条数   {chain['entries']}")
    out(f"  链完整     {'是' if chain['ok'] else '否'}")
    if not chain["ok"]:
        out(f"  断点       #{chain.get('broken_at')}  {chain.get('reason', '')}")
        return BIZ_FAIL
    tail = audit.tail(5)
    for row in tail:
        out(f"  {row['ts'][:19]}  {row['actor']:<10} {row['action']}")
    return OK


def cmd_diag(args) -> int:
    db.init_db()
    target_dir = pathlib.Path(args.out) if args.out else config.BACKUP_DIR / "diag"
    target_dir.mkdir(parents=True, exist_ok=True)
    work = pathlib.Path(tempfile.mkdtemp(prefix="chsm-diag-"))
    try:
        check = system.self_check()
        payload = {
            "generated_at": db.utcnow(),
            "version": system.version_info(),
            "self_check": check,
            "audit": {"chain": audit.verify(), "tail": audit.tail(30)},
            "counts": _counts(),
            "assets": db.query("SELECT id, hostname, os_family, os_version, status, sim_profile "
                               "FROM assets WHERE deleted_at IS NULL"),
            "orders": db.query("SELECT id, name, status, environment, blueprint_id, created_at "
                               "FROM orders ORDER BY created_at DESC LIMIT 20"),
        }
        (work / "diag.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2),
                                        encoding="utf-8")
        log = config.VAR_DIR / "server.log"
        if log.exists():
            shutil.copy2(log, work / "server.log")
        archive = target_dir / f"chsm-diag-{stamp()}.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            for item in work.iterdir():
                tf.add(item, arcname=item.name)
        head("诊断包已生成")
        out(f"  文件     {archive}")
        out(f"  大小     {archive.stat().st_size / 1024:.1f} KB")
        out(f"  自检     {check['errors']} 错误 / {check['warnings']} 告警")
        out("  说明     不含账号口令、不含主机凭据；可安全发给厂商支持")
        return OK
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------ main

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="chsmctl", description="CHSM 平台运维命令行")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("version", help="打印版本、数据库与已装补丁").set_defaults(func=cmd_version)
    sub.add_parser("doctor", help="运行 10 项自检并给出处理建议").set_defaults(func=cmd_doctor)

    b = sub.add_parser("backup", help="生成一致性备份包")
    b.add_argument("--out", help="输出目录（默认 var/backups）")
    b.set_defaults(func=cmd_backup)

    r = sub.add_parser("restore", help="从备份包恢复（需先停服务）")
    r.add_argument("archive")
    r.add_argument("--yes", action="store_true")
    r.add_argument("--force", action="store_true", help="允许跨版本恢复")
    r.add_argument("--with-rules", action="store_true", help="同时恢复备份中的规则包")
    r.set_defaults(func=cmd_restore)

    p = sub.add_parser("patch", help="补丁查看/预检/安装/回滚")
    psub = p.add_subparsers(dest="patch_cmd", required=True)
    pl = psub.add_parser("list")
    pl.add_argument("--dir")
    for name in ("inspect", "apply"):
        sp = psub.add_parser(name)
        sp.add_argument("target")
        sp.add_argument("--allow-unsigned", action="store_true", help="接受未签名补丁（会留痕）")
        sp.add_argument("--operator")
        if name == "apply":
            sp.add_argument("--dry-run", action="store_true")
            sp.add_argument("--yes", action="store_true")
    pr = psub.add_parser("rollback")
    pr.add_argument("patch_id")
    pr.add_argument("--operator")
    pr.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_patch, patch_cmd="list", dir=None, target=None, operator=None,
                   allow_unsigned=False, dry_run=False, yes=False, patch_id=None)

    a = sub.add_parser("audit", help="审计链校验")
    asub = a.add_subparsers(dest="audit_cmd", required=True)
    asub.add_parser("verify")
    a.set_defaults(func=cmd_audit, audit_cmd="verify")

    d = sub.add_parser("diag", help="生成诊断包")
    d.add_argument("--out")
    d.set_defaults(func=cmd_diag)
    return parser


def main(argv: list[str] | None = None) -> int:
    config.ensure_dirs()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except SystemExit as exc:  # _env_fail 通过 SystemExit 抛出时统一成退出码
        return exc.code if isinstance(exc.code, int) else ENV_FAIL
    except ApiError as exc:
        return _biz_fail(exc.message, exc.hint)
    except KeyboardInterrupt:
        out("\n已中断")
        return ENV_FAIL


if __name__ == "__main__":
    sys.exit(main())
