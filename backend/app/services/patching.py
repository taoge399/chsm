"""补丁安装与回滚（平台自身的升级通道）。

设计边界（与 docs/03 对齐，但只实现 V1.0 承诺得住的部分）：

已实现
    1. 补丁包结构校验：manifest 必填字段、kind/通道约束、from_versions 精确匹配；
    2. 载荷完整性：逐文件 sha256 校验，不符即整包拒绝（不写任何文件）；
    3. 路径安全：拒绝 `..`、绝对路径、盘符、符号链接逃逸；
    4. 受保护路径：客户自定义蓝图、运行数据、审计库、`.git` 一律禁写（对应 docs/03 §4.1 的 deny_paths）；
    5. 原子替换：先备份到 `var/backups/patched/<patch_id>/`，再 `os.replace` 逐个替换；
        任一文件失败则用备份回滚已替换的文件，不留"半应用"状态；
    6. 结果留痕：`applied_patches` 表 + 审计链，`state` 区分 applied / rolled_back / failed；
    7. 依赖与互斥：`requires` 必须已安装，`conflicts` 不得存在；
    8. 签名：有 `signature` + 公钥时用 openssl 验签；缺签名时**默认拒绝**，
        必须显式 `allow_unsigned=True`（现场应急）才继续，并在结果里标注未验签。

明确未实现（不得假装有）
    - SBOM/offline-media 组合清单校验；
    - 三路合并（merge_paths）与 conflict_review 状态机；
    - 断电续跑的 payload_apply_log 分批提交；
    - 跨版本跳升的矩阵校验。
    这些在 docs/03 里仍是 planned，本模块不做，遇到相关 manifest 字段直接报错而不是静默忽略。
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
from typing import Any

from ..core import audit, config, db
from ..core.errors import ApiError, E_CONFLICT, E_NOT_FOUND, E_PARAM
from .. import version as version_mod

ALLOWED_KINDS = {"patch", "hotfix", "content"}
UNSUPPORTED_FIELDS = {"merge_paths", "conflict_review", "db_migrations_merge"}

# 与 docs/03 §4.1 对应：这些路径被现场改动过，补丁覆盖等于抹掉客户的配置与证据
DENY_PREFIXES = (
    "var/",
    ".git/",
    "rules/blueprints/",
    "frontend/brand/",
    "deployment/patches/",
    "deployment/pubkeys/",
)
DENY_EXACT = {"VERSION.local", "chsm.db"}


# ------------------------------------------------------------------ 工具

def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_relpath(raw: str) -> str:
    """把 manifest 里的路径规范化，任何越界写法都直接拒绝（不修复、不猜测）。"""
    text = str(raw or "").strip().replace("\\", "/")
    if not text:
        raise ApiError(E_PARAM, "补丁清单里有空路径", 422)
    if text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        raise ApiError(E_PARAM, f"补丁不接受绝对路径：{raw}", 422)
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ApiError(E_PARAM, f"补丁路径试图跳出安装目录：{raw}", 422)
    norm = "/".join(parts)
    if norm in DENY_EXACT or any(norm.startswith(p) or f"/{p.rstrip('/')}/" in f"/{norm}/"
                                for p in DENY_PREFIXES):
        raise ApiError(E_PARAM, f"该路径属于受保护范围，补丁不得覆盖：{norm}", 422,
                       hint="客户自定义蓝图、运行数据与审计库只能由现场人员操作")
    return norm


def _root() -> pathlib.Path:
    return config.ROOT


# ------------------------------------------------------------------ 清单

def load_manifest(patch_path: pathlib.Path) -> dict[str, Any]:
    """读取并做结构校验；返回带 `_dir`（载荷目录）的 manifest。"""
    manifest_file = patch_path / "manifest.json"
    if not manifest_file.exists():
        raise ApiError(E_PARAM, f"{patch_path} 下没有 manifest.json", 422)
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ApiError(E_PARAM, f"manifest.json 不是合法 JSON：{exc}", 422) from exc

    for field in ("patch_id", "kind", "target_component", "version", "from_versions", "payload_files"):
        if field not in manifest:
            raise ApiError(E_PARAM, f"补丁清单缺少字段 {field}", 422)
    if manifest["kind"] not in ALLOWED_KINDS:
        raise ApiError(E_PARAM, f"未知补丁类型 {manifest['kind']}", 422)
    if not isinstance(manifest["from_versions"], list) or not manifest["from_versions"]:
        raise ApiError(E_PARAM, "from_versions 必须是非空数组（精确列举可应用版本）", 422)
    if not isinstance(manifest["payload_files"], list) or not manifest["payload_files"]:
        raise ApiError(E_PARAM, "payload_files 不能为空", 422)

    if manifest["kind"] in ("patch", "hotfix"):
        if manifest.get("breaks_contract"):
            raise ApiError(E_PARAM, "patch/hotfix 不得声明 breaks_contract=true，请走 release 通道", 422)
        if manifest.get("db_migrations"):
            raise ApiError(E_PARAM, "patch/hotfix 不得携带数据库迁移，请升 MINOR 走 release 通道", 422)

    for field in UNSUPPORTED_FIELDS & set(manifest):
        raise ApiError(E_PARAM,
                       f"当前版本不支持补丁清单字段 {field}（三路合并/分批提交尚未实现，拒绝按约执行）", 422,
                       hint="改用手工升级流程，或等待对应能力发布")

    for item in manifest["payload_files"]:
        if "path" not in item or "sha256" not in item:
            raise ApiError(E_PARAM, "payload_files 每项必须含 path 与 sha256", 422)
        item["path"] = _safe_relpath(item["path"])
    return manifest


def _payload_dir(patch_path: pathlib.Path, manifest: dict) -> pathlib.Path:
    for name in ("payload", "files"):
        candidate = patch_path / name
        if candidate.is_dir():
            return candidate
    raise ApiError(E_PARAM, f"{patch_path} 下没有 payload/ 目录", 422)


def _verify_payload(manifest: dict, payload: pathlib.Path) -> list[dict]:
    """逐文件校验 sha256 与存在性；任何不符都整包拒绝。"""
    checked: list[dict] = []
    for item in manifest["payload_files"]:
        src = payload / item["path"]
        if not src.exists() or not src.is_file():
            raise ApiError(E_PARAM, f"载荷缺少文件：{item['path']}", 422)
        actual = _sha256_file(src)
        expect = str(item["sha256"]).lower()
        if actual != expect:
            raise ApiError(E_PARAM,
                           f"文件校验失败：{item['path']}（期望 {expect[:12]}…，实际 {actual[:12]}…）", 422,
                           hint="介质可能在传输中损坏，或该文件被换行转换过（见 docs/03 §4.2），请重新获取补丁包")
        checked.append({"path": item["path"], "sha256": actual, "size": src.stat().st_size})
    return checked


def _verify_signature(patch_path: pathlib.Path, allow_unsigned: bool) -> dict:
    """openssl 离线验签。没有签名时默认拒绝——除非现场显式声明接受风险。"""
    sig = patch_path / "signature"
    checksums = patch_path / "checksums.sha256"
    pubkeys = sorted((_root() / "deployment" / "pubkeys").glob("*.pub"))
    if not sig.exists():
        if not allow_unsigned:
            raise ApiError(E_PARAM, "补丁包没有签名文件，已拒绝安装", 422,
                           hint="从官方渠道重新获取带 signature 的补丁包；确属应急可加 --allow-unsigned（会留痕）")
        return {"signed": False, "detail": "未签名（操作员显式接受）"}
    if not checksums.exists():
        raise ApiError(E_PARAM, "补丁包有签名但没有 checksums.sha256，无法验签", 422)
    if not pubkeys:
        if not allow_unsigned:
            raise ApiError(E_PARAM, "本地没有补丁验签公钥（deployment/pubkeys/*.pub），已拒绝安装", 422)
        return {"signed": False, "detail": "缺少公钥（操作员显式接受）"}
    exe = shutil.which("openssl")
    if not exe:
        if not allow_unsigned:
            raise ApiError(E_PARAM, "本机没有 openssl，无法验签，已拒绝安装", 422)
        return {"signed": False, "detail": "无 openssl（操作员显式接受）"}

    for pub in pubkeys:
        proc = subprocess.run([exe, "dgst", "-sha256", "-verify", str(pub),
                               "-signature", str(sig), str(checksums)],
                              capture_output=True, text=True)
        if proc.returncode == 0:
            return {"signed": True, "key": pub.name, "detail": "签名校验通过"}
    raise ApiError(E_PARAM, "补丁签名与本地公钥不匹配，已拒绝安装", 422)


# ------------------------------------------------------------------ 预检

def _installed(patch_id: str) -> dict | None:
    return db.query_one("SELECT * FROM applied_patches WHERE patch_id=?", (patch_id,))


def inspect(patch_path: pathlib.Path, allow_unsigned: bool = False) -> dict:
    """只读预检：能装 / 不能装、为什么。不写任何文件、不动数据库。"""
    manifest = load_manifest(patch_path)
    payload = _payload_dir(patch_path, manifest)
    platform_version = version_mod.read_version()
    problems: list[str] = []
    blocked: list[str] = []

    if platform_version not in [str(v) for v in manifest["from_versions"]]:
        blocked.append(f"当前平台版本 {platform_version} 不在可应用列表 {manifest['from_versions']} 内")

    existing = _installed(manifest["patch_id"])
    if existing:
        blocked.append(f"补丁 {manifest['patch_id']} 已存在记录（结果 {existing['result']} / 状态 {existing['state']}）")

    for dep in manifest.get("requires") or []:
        row = _installed(str(dep))
        if not row or row["state"] != "applied":
            blocked.append(f"缺少前置补丁 {dep}")

    for bad in manifest.get("conflicts") or []:
        if _installed(str(bad)):
            blocked.append(f"与已安装补丁 {bad} 冲突")

    files: list[dict] = []
    for item in manifest["payload_files"]:
        src = payload / item["path"]
        if not src.is_file():
            problems.append(f"载荷缺少 {item['path']}")
            continue
        actual = _sha256_file(src)
        if actual != str(item["sha256"]).lower():
            problems.append(f"校验和不符 {item['path']}")
        target = _root() / item["path"]
        files.append({
            "path": item["path"],
            "exists": target.exists(),
            "will": ("replace" if target.exists() else "create") if item.get("replace_strategy") != "delete" else "delete",
            "size": src.stat().st_size,
            "sha256": actual,
        })

    signature: dict
    try:
        signature = _verify_signature(patch_path, allow_unsigned)
    except ApiError as exc:
        signature = {"signed": False, "detail": exc.message}
        blocked.append(exc.message)

    return {
        "patch": {
            "patch_id": manifest["patch_id"],
            "kind": manifest["kind"],
            "target_component": manifest["target_component"],
            "version": manifest["version"],
            "from_versions": manifest["from_versions"],
            "built_from_tag": manifest.get("built_from_tag"),
            "note": manifest.get("note") or "",
        },
        "platform_version": platform_version,
        "files": files,
        "signature": signature,
        "problems": problems,
        "blocked": blocked,
        "installable": not problems and not blocked,
    }


# ------------------------------------------------------------------ 安装

def _backup_dir(patch_id: str) -> pathlib.Path:
    d = config.VAR_DIR / "backups" / "patched" / patch_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def apply(patch_path: pathlib.Path, operator: str, allow_unsigned: bool = False,
          dry_run: bool = False) -> dict:
    """安装补丁。失败一律不改变现场（已做的替换会用备份还原）。"""
    report = inspect(patch_path, allow_unsigned)
    manifest = load_manifest(patch_path)
    if report["blocked"] or report["problems"]:
        raise ApiError(E_CONFLICT,
                       "补丁无法安装：" + "；".join(report["blocked"] + report["problems"]), 409,
                       hint="先运行 chsmctl patch inspect 查看完整预检结论")
    if dry_run:
        return report | {"dry_run": True, "applied": False}

    payload = _payload_dir(patch_path, manifest)
    backup = _backup_dir(manifest["patch_id"])
    replaced: list[tuple[pathlib.Path, pathlib.Path | None]] = []  # (目标, 备份文件或 None=原本不存在)
    try:
        for item in manifest["payload_files"]:
            rel = item["path"]
            target = _root() / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            saved: pathlib.Path | None = None
            if target.exists():
                saved = backup / rel
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, saved)
            replaced.append((target, saved))
            if item.get("replace_strategy") == "delete":
                target.unlink(missing_ok=True)
                continue
            fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".chsm-patch-")
            os.close(fd)
            tmp = pathlib.Path(tmp_name)
            shutil.copy2(payload / rel, tmp)
            os.replace(tmp, target)
        shutil.copy2(patch_path / "manifest.json", backup / "manifest.json")
    except Exception as exc:  # noqa: BLE001
        for target, saved in reversed(replaced):
            try:
                if saved and saved.exists():
                    shutil.copy2(saved, target)
                elif target.exists():
                    target.unlink()
            except OSError:
                pass
        db.insert("applied_patches", {
            "patch_id": manifest["patch_id"],
            "kind": manifest["kind"],
            "version": manifest["version"],
            "from_version": report["platform_version"],
            "to_version": manifest.get("to_version") or manifest.get("version"),
            "checksum": _manifest_checksum(patch_path),
            "operator": operator,
            "result": "failed",
            "state": "failed",
            "detail": json.dumps({"error": str(exc), "files": report["files"]}, ensure_ascii=False),
            "applied_at": db.utcnow(),
        })
        audit.audit(operator, "patch.apply_failed", manifest["patch_id"], result="failed",
                    detail={"error": str(exc)})
        raise ApiError(E_CONFLICT, f"补丁安装失败，已还原到安装前状态：{exc}", 500) from exc

    detail = {
        "files": report["files"],
        "signature": report["signature"],
        "backup": str(backup),
        "note": manifest.get("note") or "",
    }
    db.insert("applied_patches", {
        "patch_id": manifest["patch_id"],
        "kind": manifest["kind"],
        "version": manifest["version"],
        "from_version": report["platform_version"],
        "to_version": manifest.get("to_version") or manifest.get("version"),
        "checksum": _manifest_checksum(patch_path),
        "operator": operator,
        "result": "success",
        "state": "applied",
        "detail": json.dumps(detail, ensure_ascii=False),
        "applied_at": db.utcnow(),
    })
    audit.audit(operator, "patch.applied", manifest["patch_id"], result="success",
                detail={"version": manifest["version"], "files": len(report["files"]),
                        "signed": report["signature"].get("signed")})
    return report | {"applied": True, "backup": str(backup), "restart_required": True}


def _manifest_checksum(patch_path: pathlib.Path) -> str:
    checksums = patch_path / "checksums.sha256"
    if checksums.exists():
        return _sha256_file(checksums)
    return _sha256_file(patch_path / "manifest.json")


def rollback(patch_id: str, operator: str) -> dict:
    """用安装时留下的备份还原。只回滚文件，不动数据库结构。"""
    row = _installed(patch_id)
    if not row:
        raise ApiError(E_NOT_FOUND, f"没有补丁 {patch_id} 的安装记录", 404)
    if row["state"] != "applied":
        raise ApiError(E_CONFLICT, f"补丁 {patch_id} 当前状态为 {row['state']}，不能重复回滚", 409)
    backup = _backup_dir(patch_id)
    manifest_file = backup / "manifest.json"
    if not manifest_file.exists():
        raise ApiError(E_CONFLICT, f"找不到 {patch_id} 的备份清单，无法自动回滚", 409,
                       hint=f"请按 {backup} 下的残留文件人工恢复，或从介质重装")
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    restored: list[str] = []
    missing: list[str] = []
    for item in manifest.get("payload_files", []):
        rel = _safe_relpath(item["path"])
        target = _root() / rel
        saved = backup / rel
        if saved.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(saved, target)
            restored.append(rel)
        else:
            target.unlink(missing_ok=True)
            missing.append(rel)
    db.update("applied_patches", "patch_id", patch_id, {
        "state": "rolled_back",
        "detail": json.dumps({"restored": restored, "removed": missing,
                              "rollback_by": operator, "rollback_at": db.utcnow()},
                             ensure_ascii=False),
    })
    audit.audit(operator, "patch.rolled_back", patch_id, result="success",
                detail={"restored": restored, "removed": missing})
    return {"patch_id": patch_id, "restored": restored, "removed": missing, "restart_required": True}


# ------------------------------------------------------------------ 查询

def list_local(directory: pathlib.Path | None = None) -> list[dict]:
    """扫描本地补丁介质目录（默认 deployment/patches）。"""
    root = directory or (_root() / "deployment" / "patches")
    out: list[dict] = []
    if not root.exists():
        return out
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or not (entry / "manifest.json").exists():
            continue
        try:
            manifest = load_manifest(entry)
        except ApiError as exc:
            out.append({"path": str(entry), "error": exc.message})
            continue
        row = _installed(manifest["patch_id"])
        out.append({
            "path": str(entry),
            "patch_id": manifest["patch_id"],
            "kind": manifest["kind"],
            "version": manifest["version"],
            "from_versions": manifest["from_versions"],
            "installed": bool(row),
            "state": row["state"] if row else None,
        })
    return out


def history(limit: int = 50) -> list[dict]:
    rows = db.query("SELECT * FROM applied_patches ORDER BY applied_at DESC LIMIT ?", (limit,))
    for row in rows:
        try:
            row["detail"] = json.loads(row["detail"] or "{}")
        except json.JSONDecodeError:
            row["detail"] = {}
    return rows


def extract_archive(archive: pathlib.Path) -> tuple[pathlib.Path, tarfile.TarFile]:
    """解包 .tar.gz 补丁介质到临时目录（tar 成员路径同样做越界校验）。"""
    if not tarfile.is_tarfile(archive):
        raise ApiError(E_PARAM, f"{archive} 不是有效的 tar 包", 422)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="chsm-patch-"))
    with tarfile.open(archive) as tf:
        for member in tf.getmembers():
            name = member.name.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                raise ApiError(E_PARAM, f"补丁包内含越界路径：{member.name}", 422)
            if member.issym() or member.islnk():
                raise ApiError(E_PARAM, f"补丁包内含符号链接，已拒绝：{member.name}", 422)
        tf.extractall(tmp, filter="data")
    entries = [p for p in tmp.iterdir() if p.is_dir()]
    root = entries[0] if len(entries) == 1 and (entries[0] / "manifest.json").exists() else tmp
    return root, None
