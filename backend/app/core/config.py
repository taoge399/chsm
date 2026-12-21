"""全局配置。所有可变项集中此处，便于 Docker/环境变量覆盖。

原则：默认值必须是"安全的默认值"——监听 127.0.0.1、Cookie Secure 关闭需显式开启、
默认走 SSH 真实执行通道，内置管理员默认初始口令可被 CHSM_ADMIN_PASSWORD 覆盖。
"""

from __future__ import annotations

import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
VAR_DIR = pathlib.Path(os.environ.get("CHSM_VAR_DIR") or (ROOT / "var"))
FRONTEND_DIR = ROOT / "frontend"
RULES_DIR = ROOT / "rules"


def _flag(name: str, default: str = "0") -> bool:
    return (os.environ.get(name, default) or "").strip().lower() in ("1", "true", "yes", "on")


DB_PATH = pathlib.Path(os.environ.get("CHSM_DB") or (VAR_DIR / "chsm.db"))

HOST = os.environ.get("CHSM_HOST", "127.0.0.1")
PORT = int(os.environ.get("CHSM_PORT") or 8788)

# 执行器：ssh（默认，真实 SSH 下发）/ simulate（仿真，仅用于演练与回归测试）
EXECUTOR = (os.environ.get("CHSM_EXECUTOR") or "ssh").strip().lower()
SSH_BIN = os.environ.get("CHSM_SSH_BIN", "ssh")
SSH_CONNECT_TIMEOUT = int(os.environ.get("CHSM_SSH_CONNECT_TIMEOUT") or 10)
SSH_COMMAND_TIMEOUT = int(os.environ.get("CHSM_SSH_COMMAND_TIMEOUT") or 30)

SESSION_TTL_HOURS = int(os.environ.get("CHSM_SESSION_TTL_HOURS") or 8)
COOKIE_NAME = "chsm_session"
COOKIE_SECURE = _flag("CHSM_COOKIE_SECURE")
LOGIN_MAX_FAILURES = int(os.environ.get("CHSM_LOGIN_MAX_FAILURES") or 5)
LOGIN_LOCK_MINUTES = int(os.environ.get("CHSM_LOGIN_LOCK_MINUTES") or 15)
LOGIN_IP_MAX_FAILURES = int(os.environ.get("CHSM_LOGIN_IP_MAX_FAILURES") or 30)
LOGIN_IP_WINDOW_SECONDS = int(os.environ.get("CHSM_LOGIN_IP_WINDOW_SECONDS") or 300)

# 首次启动（users 表为空）时创建内置管理员 admin 的初始口令：
# 可用 CHSM_ADMIN_PASSWORD 覆盖，未指定时使用 DEFAULT_ADMIN_PASSWORD。
DEFAULT_ADMIN_PASSWORD = "Chsm@2026"
ADMIN_PASSWORD = (os.environ.get("CHSM_ADMIN_PASSWORD") or "").strip() or DEFAULT_ADMIN_PASSWORD

# 任务执行：单机步骤间隔（仿真模式用于让进度可见；真实模式为 0）
STEP_DELAY = float(os.environ.get("CHSM_STEP_DELAY") or (0.25 if EXECUTOR == "simulate" else 0))
TASK_HEARTBEAT_SECONDS = 10
TASK_STALE_SECONDS = int(os.environ.get("CHSM_TASK_STALE_SECONDS") or 120)

# 备份目录（执行前快照）
BACKUP_DIR = VAR_DIR / "backups"
REPORT_DIR = VAR_DIR / "reports"


def ensure_dirs() -> None:
    for d in (VAR_DIR, BACKUP_DIR, REPORT_DIR):
        d.mkdir(parents=True, exist_ok=True)
