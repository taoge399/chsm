"""版本信息。

单一真相源是仓库根目录的 `VERSION` 文件；发布时由 CI 校验它与签名 tag 一致。
运行时再读 git 描述做交叉校验：如果两者不一致，自检会报"版本漂移"，
避免出现"代码是 1.0.1、界面显示 1.0.0"这种现场排障噩梦。
"""

from __future__ import annotations

import subprocess

from .core import config

VERSION_FILE = config.ROOT / "VERSION"

# 最近一次 git 调用失败的原因（OSError / 超时 / 非零退出）。现场"报告为什么没有
# 提交号"时，这是唯一能拿到的线索，所以要留着而不是静默吞掉。
_GIT_ERROR: str | None = None


def read_version() -> str:
    if VERSION_FILE.is_file():
        return VERSION_FILE.read_text(encoding="utf-8").strip()
    return "0.0.0-dev"


def _git(*args: str) -> str | None:
    global _GIT_ERROR
    try:
        proc = subprocess.run(
            ["git", "-C", str(config.ROOT), *args], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _GIT_ERROR = f"{type(exc).__name__}: {exc}"
        return None
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip().splitlines()
        _GIT_ERROR = (err[0][:200] if err else f"exit {proc.returncode}")
        return None
    return proc.stdout.strip()


def describe() -> dict:
    """读 git 描述。git 不可用时必须报"未知"，不能报成"干净/无 tag"。

    现场用发布包部署（只有 VERSION、没有 .git）是合法形态，此时
    `commit=None / dirty=None / git=False`；把它误报成"工作区干净且无 tag"
    会让自检给出"去打 tag"这种现场根本执行不了的建议。
    """
    version = read_version()
    global _GIT_ERROR
    _GIT_ERROR = None  # 不把上一次调用的残留原因当成这次的原因
    commit = _git("rev-parse", "--short", "HEAD")
    git_ok = commit is not None
    git_error = None if git_ok else _GIT_ERROR
    tag = _git("describe", "--tags", "--match", "v*", "--abbrev=0")
    dirty = _git("status", "--porcelain")
    return {
        "version": version,
        "tag": tag,
        "tag_matches": (tag == f"v{version}") if tag else None,
        "commit": commit,
        "dirty": bool(dirty) if git_ok else None,
        "git": git_ok,
        "git_error": git_error,
        "build": "release" if tag == f"v{version}" else "dev",
    }
