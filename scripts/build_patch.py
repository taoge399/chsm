#!/usr/bin/env python
"""build_patch — 把一份载荷目录打成符合 docs/03 §4 契约的补丁目录。

用法：
    python scripts/build_patch.py \
        --payload ./staging/payload \
        --id P-2026.001 --kind patch --version 1.0.1 \
        --from 1.0.0 --component platform --note "修复报告导出中文折行" \
        --out deployment/patches/P-2026.001

产物：manifest.json、checksums.sha256、CHANGES.md、payload/（目录形式，可直接 tar.gz 分发）。

设计取舍（与 docs/03 对齐）：
- 校验和按「文件原始字节」计算，不做换行归一化 —— 介质一旦被 CRLF 转换就会在安装端校验失败，
  这是故意的：宁可安装时拒绝，也不要静默写进一个哈希不符的文件。
- 不签名的包默认不可安装；签名需要私钥，本脚本只负责摆好 `checksums.sha256`，
  签名动作由发布流水线用 `openssl dgst -sha256 -sign` 生成 `signature` 文件。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DENY_PREFIXES = ("var/", ".git/", "rules/blueprints/", "frontend/brand/", "deployment/patches/",
                 "deployment/pubkeys/")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def collect(payload: pathlib.Path, target_prefix: str) -> list[dict]:
    items: list[dict] = []
    for path in sorted(payload.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(payload).as_posix()
        full = f"{target_prefix.rstrip('/')}/{rel}" if target_prefix else rel
        if full in ("VERSION",) or any(full.startswith(p) for p in DENY_PREFIXES):
            raise SystemExit(f"载荷包含受保护路径，拒绝打包：{full}")
        if path.suffix == ".pyc" or "__pycache__" in full:
            raise SystemExit(f"载荷包含编译缓存，拒绝打包：{full}")
        items.append({
            "path": full,
            "sha256": sha256_file(path),
            "mode": "0644",
            "replace_strategy": "replace",
        })
    if not items:
        raise SystemExit("载荷目录为空")
    return items


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="构建补丁目录")
    ap.add_argument("--payload", required=True, help="载荷根目录（内部路径即安装后的相对路径）")
    ap.add_argument("--id", required=True, dest="patch_id")
    ap.add_argument("--kind", default="patch", choices=("patch", "hotfix", "content"))
    ap.add_argument("--version", required=True, help="补丁带来的目标版本")
    ap.add_argument("--from", required=True, dest="from_versions",
                    action="append", help="可应用的平台版本，可重复")
    ap.add_argument("--component", default="platform")
    ap.add_argument("--note", default="")
    ap.add_argument("--prefix", default="", help="安装到仓库根下的子目录，如 backend")
    ap.add_argument("--built-from-tag", default="")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    payload = pathlib.Path(args.payload)
    if not payload.is_dir():
        raise SystemExit(f"载荷目录不存在：{payload}")
    out = pathlib.Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    (out / "payload").mkdir(parents=True)
    for path in payload.rglob("*"):
        if path.is_file():
            dest = out / "payload" / path.relative_to(payload)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)

    files = collect(out / "payload", args.prefix)
    manifest = {
        "patch_id": args.patch_id,
        "attempt": 1,
        "kind": args.kind,
        "target_component": args.component,
        "version": args.version,
        "to_version": args.version,
        "from_versions": args.from_versions,
        "breaks_contract": False,
        "db_migrations": [],
        "payload_files": files,
        "requires": [],
        "conflicts": [],
        "rollback": {"strategy": "auto", "point_of_no_return": "none"},
        "customization_policy": {"deny_paths": list(DENY_PREFIXES)},
        "built_from_tag": args.built_from_tag or None,
        "note": args.note,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                       encoding="utf-8")
    lines = [f"{f['sha256']}  payload/{f['path']}" for f in files]
    (out / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

    changes = [
        f"# {args.patch_id} — {args.kind} {args.version}",
        "",
        f"- 目标组件：{args.component}",
        f"- 可应用版本：{', '.join(args.from_versions)}",
        f"- 说明：{args.note or '（未填写）'}",
        "",
        "## 变更文件",
        "",
    ] + [f"- `{f['path']}`  ({f['sha256'][:12]}…)" for f in files] + [
        "",
        "## 安装与回滚",
        "",
        "```",
        f"python scripts/chsmctl.py patch inspect {out.as_posix()}",
        f"python scripts/chsmctl.py patch apply {out.as_posix()} --yes",
        f"python scripts/chsmctl.py patch rollback {args.patch_id} --yes",
        "```",
    ]
    (out / "CHANGES.md").write_text("\n".join(changes) + "\n", encoding="utf-8")

    print(f"补丁已生成：{out}")
    print(f"  {len(files)} 个文件 · 可应用于 {', '.join(args.from_versions)}")
    print(f"  下一步：用发布私钥生成 signature → tar czf {args.patch_id}.tar.gz -C {out.parent} {out.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
