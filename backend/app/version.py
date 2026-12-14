"""版本信息。

单一真相源是仓库根目录的 `VERSION` 文件；发布时由 CI 校验它与签名 tag 一致。
运行时再读 git 描述做交叉校验：如果两者不一致，自检会报"版本漂移"，
避免出现"代码是 1.0.1、界面显示 1.0.0"这种现场排障噩梦。
"""

from __future__ import annotations

import subprocess

from .core import config

VERSION_FILE = config.ROOT / "VERSION"


def read_version() -> str:
    if VERSION_FILE.is_file():
        return VERSION_FILE.read_text(encoding="utf-8").strip()
    return "0.0.0-dev"


def _git(*args: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(config.ROOT), *args], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() if proc.returncode == 0 else None


def describe() -> dict:
    version = read_version()
    tag = _git("describe", "--tags", "--match", "v*", "--abbrev=0")
    dirty = _git("status", "--porcelain")
    commit = _git("rev-parse", "--short", "HEAD")
    return {
        "version": version,
        "tag": tag,
        "tag_matches": (tag == f"v{version}") if tag else None,
        "commit": commit,
        "dirty": bool(dirty),
        "build": "release" if tag == f"v{version}" else "dev",
    }
