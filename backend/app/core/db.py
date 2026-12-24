"""SQLite 持久化层（v1.0 单机形态）。

取舍说明（ADR 0003）：
- v1.0 要在客户现场离线部署，不引入 PostgreSQL 依赖；SQLite（WAL）足以支撑
  首期 500 台资产规模。所有 SQL 均通过本模块，未来换库只需替换这一层。
- 结构化的部分（运行记录/任务/资产）用真表 + 索引；计划、任务步骤、规则快照
  这类"文档型"负载用 JSON 列，避免为每个字段造表导致迁移地狱。
- 审计表用触发器禁止 UPDATE/DELETE，篡改只能绕过数据库直接改文件，
  这已超出"应用层管理员"的能力边界。
  内部精简版不再维护哈希链；历史迁移里遗留的 approvals 表/审批列保留不动。"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import datetime as dt
from typing import Any, Iterable

from . import config

_local = threading.local()
_init_lock = threading.Lock()
_initialized = False


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


MIGRATIONS: list[tuple[int, list[str]]] = [
    (
        1,
        [
            """
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                display TEXT NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                last_login_at TEXT,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id),
                csrf TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                ip TEXT,
                user_agent TEXT
            )
            """,
            "CREATE INDEX idx_sessions_user ON sessions(user_id)",
            """
            CREATE TABLE assets (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                management_ip TEXT NOT NULL,
                business_ip TEXT,
                provider TEXT NOT NULL,
                environment TEXT NOT NULL,
                os_family TEXT NOT NULL,
                os_name TEXT NOT NULL,
                os_version TEXT NOT NULL,
                arch TEXT NOT NULL DEFAULT 'x86_64',
                access_type TEXT NOT NULL DEFAULT 'ssh',
                credential_ref TEXT,
                ssh_port INTEGER NOT NULL DEFAULT 22,
                status TEXT NOT NULL DEFAULT 'unknown',
                compat TEXT NOT NULL DEFAULT 'pending',
                lifecycle TEXT NOT NULL DEFAULT 'supported',
                business TEXT,
                owner TEXT,
                sim_profile TEXT NOT NULL DEFAULT 'typical',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            )
            """,
            "CREATE INDEX idx_assets_env ON assets(environment)",
            "CREATE INDEX idx_assets_provider ON assets(provider)",
            "CREATE INDEX idx_assets_os ON assets(os_family, os_version)",
            """
            CREATE TABLE host_states (
                asset_id TEXT NOT NULL REFERENCES assets(id),
                state_key TEXT NOT NULL,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (asset_id, state_key)
            )
            """,
            """
            CREATE TABLE rule_packs (
                version TEXT PRIMARY KEY,
                checksum TEXT NOT NULL,
                loaded_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            )
            """,
            """
            CREATE TABLE rule_pack_rules (
                pack_version TEXT NOT NULL,
                code TEXT NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (pack_version, code)
            )
            """,
            """
            CREATE TABLE orders (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                environment TEXT NOT NULL,
                blueprint_id TEXT NOT NULL,
                blueprint_version TEXT NOT NULL,
                rules_pack_version TEXT NOT NULL,
                check_only INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_by_display TEXT NOT NULL,
                approved_by TEXT,
                window_confirmed INTEGER NOT NULL DEFAULT 0,
                plan_id TEXT,
                task_id TEXT,
                approval_id TEXT,
                verify_conclusion TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            )
            """,
            "CREATE INDEX idx_orders_status ON orders(status)",
            "CREATE INDEX idx_orders_created ON orders(created_at DESC)",
            "CREATE TABLE order_assets (order_id TEXT NOT NULL, asset_id TEXT NOT NULL, PRIMARY KEY (order_id, asset_id))",
            """
            CREATE TABLE prechecks (
                id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX idx_prechecks_order ON prechecks(order_id, created_at DESC)",
            """
            CREATE TABLE plans (
                id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                digest TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                requires_approval INTEGER NOT NULL DEFAULT 0,
                requires_window INTEGER NOT NULL DEFAULT 0,
                restart_count INTEGER NOT NULL DEFAULT 0,
                stats TEXT NOT NULL,
                payload TEXT NOT NULL,
                consumed_at TEXT,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX idx_plans_order ON plans(order_id)",
            """
            CREATE TABLE approvals (
                id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                plan_id TEXT NOT NULL,
                plan_digest TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                status TEXT NOT NULL,
                approver_id TEXT,
                decided_at TEXT,
                decision TEXT,
                comment TEXT,
                window_confirmed INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT
            )
            """,
            "CREATE INDEX idx_approvals_status ON approvals(status, requested_at DESC)",
            """
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY,
                order_id TEXT NOT NULL,
                plan_id TEXT NOT NULL,
                plan_digest TEXT NOT NULL,
                environment TEXT NOT NULL,
                status TEXT NOT NULL,
                progress INTEGER NOT NULL DEFAULT 0,
                current_step TEXT,
                concurrency_limit INTEGER NOT NULL DEFAULT 2,
                stop_requested INTEGER NOT NULL DEFAULT 0,
                idempotency_key TEXT UNIQUE,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                heartbeat_at TEXT,
                summary TEXT,
                error TEXT
            )
            """,
            "CREATE INDEX idx_tasks_status ON tasks(status)",
            "CREATE INDEX idx_tasks_order ON tasks(order_id)",
            """
            CREATE TABLE task_hosts (
                id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL REFERENCES tasks(id),
                asset_id TEXT NOT NULL,
                hostname TEXT NOT NULL,
                environment TEXT NOT NULL,
                status TEXT NOT NULL,
                error TEXT,
                rolled_back INTEGER NOT NULL DEFAULT 0,
                started_at TEXT,
                finished_at TEXT,
                seq INTEGER NOT NULL
            )
            """,
            "CREATE INDEX idx_task_hosts_task ON task_hosts(task_id, seq)",
            """
            CREATE TABLE task_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_host_id TEXT NOT NULL REFERENCES task_hosts(id),
                seq INTEGER NOT NULL,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT,
                created_at TEXT
            )
            """,
            "CREATE INDEX idx_task_steps_host ON task_steps(task_host_id, seq)",
            """
            CREATE TABLE baseline_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id TEXT NOT NULL,
                rule_code TEXT NOT NULL,
                pack_version TEXT NOT NULL,
                scan_ref TEXT NOT NULL,
                status TEXT NOT NULL,
                current_value TEXT,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX idx_baseline_results ON baseline_results(asset_id, rule_code, created_at)",
            """
            CREATE TABLE applied_patches (
                patch_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                version TEXT NOT NULL,
                from_version TEXT,
                to_version TEXT,
                checksum TEXT,
                operator TEXT,
                result TEXT NOT NULL,
                state TEXT NOT NULL,
                detail TEXT,
                applied_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE idempotency (
                key TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                request_hash TEXT,
                response TEXT,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE audit_logs (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                result TEXT NOT NULL,
                detail TEXT,
                request_id TEXT,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL
            )
            """,
            "CREATE INDEX idx_audit_ts ON audit_logs(ts DESC)",
            """
            CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_logs
            BEGIN SELECT RAISE(ABORT, '审计日志只允许追加，禁止修改'); END
            """,
            """
            CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_logs
            BEGIN SELECT RAISE(ABORT, '审计日志只允许追加，禁止删除'); END
            """,
            "CREATE TABLE counters (scope TEXT PRIMARY KEY, value INTEGER NOT NULL)",
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        ],
    ),
    (
        2,
        [
            "ALTER TABLE assets ADD COLUMN tags TEXT",
            "ALTER TABLE assets ADD COLUMN note TEXT",
            "CREATE INDEX idx_task_hosts_asset ON task_hosts(asset_id)",
        ],
    ),
    (
        3,
        [
            "ALTER TABLE tasks ADD COLUMN params TEXT",
            """
            CREATE TABLE asset_compliance (
                asset_id TEXT PRIMARY KEY,
                pack_version TEXT NOT NULL,
                total INTEGER NOT NULL,
                compliant INTEGER NOT NULL,
                noncompliant INTEGER NOT NULL,
                unknown INTEGER NOT NULL DEFAULT 0,
                scan_ref TEXT,
                updated_at TEXT NOT NULL
            )
            """,
            "CREATE TABLE user_prefs (username TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at TEXT NOT NULL)",
            "ALTER TABLE orders ADD COLUMN verify TEXT",
        ],
    ),
    (
        4,
        [
            # 提权通道：真实主机上普通账号读不到 /etc/shadow、写不了 sshd_config，
            # 而平台不保存主机口令（BatchMode 只走公钥），因此只能靠 sudo -n。
            # 取值 none | sudo，由资产声明，执行器据此给每条远端命令加前缀。
            "ALTER TABLE assets ADD COLUMN privilege TEXT NOT NULL DEFAULT 'none'",
        ],
    ),
    (
        5,
        [
            # 自定义脚本库：source=content 时脚本内容存库；source=path 时只记平台
            # 所在服务器上的绝对路径，每次执行时读取文件内容（改文件即生效）。
            """
            CREATE TABLE scripts (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                category TEXT NOT NULL DEFAULT 'deploy',
                source TEXT NOT NULL DEFAULT 'content',
                path TEXT,
                content TEXT,
                shell TEXT NOT NULL DEFAULT 'bash',
                default_args TEXT,
                timeout INTEGER NOT NULL DEFAULT 300,
                builtin INTEGER NOT NULL DEFAULT 0,
                created_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            )
            """,
            """
            CREATE TABLE script_runs (
                id TEXT PRIMARY KEY,
                script_id TEXT,
                script_name TEXT NOT NULL,
                args TEXT,
                status TEXT NOT NULL,
                stop_requested INTEGER NOT NULL DEFAULT 0,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                finished_at TEXT,
                summary TEXT
            )
            """,
            "CREATE INDEX idx_script_runs_created ON script_runs(created_at DESC)",
            """
            CREATE TABLE script_run_hosts (
                id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL REFERENCES script_runs(id),
                asset_id TEXT NOT NULL,
                hostname TEXT NOT NULL,
                status TEXT NOT NULL,
                exit_code INTEGER,
                duration_ms INTEGER,
                output TEXT,
                error TEXT,
                started_at TEXT,
                finished_at TEXT,
                seq INTEGER NOT NULL DEFAULT 0
            )
            """,
            "CREATE INDEX idx_script_run_hosts_run ON script_run_hosts(run_id, seq)",
            """
            CREATE TABLE vuln_scans (
                id TEXT PRIMARY KEY,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload TEXT NOT NULL
            )
            """,
            "CREATE INDEX idx_vuln_scans_created ON vuln_scans(created_at DESC)",
        ],
    ),
    (
        6,
        [
            # 去厂商化：assets.provider 列名保留，语义改为「部署形态」
            # （public_cloud 公有云 / private_cloud 私有云 / idc IDC 机房 / virtualization 虚拟化平台 / other 其他）。
            # 旧版云厂商与虚拟化产品取值就地归并；历史 CSV 导入路径也会在服务层做同样的别名映射。
            "UPDATE assets SET provider='public_cloud' WHERE provider IN ('aliyun','huawei','ctyun','tencent','aws')",
            "UPDATE assets SET provider='virtualization' WHERE provider IN ('vmware','kvm')",
            "UPDATE assets SET provider='other' WHERE provider NOT IN ('public_cloud','private_cloud','idc','virtualization','other')",
            # 厂商专用蓝图已移除，历史订单统一归并到 CHSM-HSB L2 生产加固蓝图（规则包快照仍保留在原版本）。
            "UPDATE orders SET blueprint_id='bp-hardened-linux' "
            "WHERE blueprint_id IN ('bp-aliyun-linux','bp-huawei-linux','bp-ctyun-linux','bp-tencent-cvm')",
        ],
    ),
    (
        7,
        [
            # 单管理员：清理旧版内置演示账号（zhangwei / viewer 等非 admin 账号）及其会话，
            # 并把保留下来的 admin 统一为管理员角色。
            "DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE username <> 'admin')",
            "DELETE FROM users WHERE username <> 'admin'",
            "UPDATE users SET role='admin', disabled=0 WHERE username='admin'",
        ],
    ),
    (
        8,
        [
            # 新增主机只需提供 IP / SSH 用户名 / 密码：口令经 core.vault 加密后落在
            # ssh_password（空串/旧资产表示走系统公钥，不存口令）；提权方式由探测结果写入
            # privilege + sudo_mode（'' | 'nopass' | 'password'）。
            "ALTER TABLE assets ADD COLUMN ssh_password TEXT",
            "ALTER TABLE assets ADD COLUMN sudo_mode TEXT NOT NULL DEFAULT ''",
        ],
    ),
    (
        9,
        [
            # 云主机关联（天翼云 OpenAPI 只读识别）：记录实例 / VPC / 子网 / 安全组快照，
            # 基线检查时再按资源池实时拉取安全组与 VPC 子网做合规判定。
            "ALTER TABLE assets ADD COLUMN cloud_provider TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_region_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_region_name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_instance_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_instance_name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_vpc_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_vpc_name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_vpc_cidr TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE assets ADD COLUMN cloud_subnet_ids TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE assets ADD COLUMN cloud_security_groups TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE assets ADD COLUMN cloud_synced_at TEXT",
        ],
    ),
    (
        10,
        [
            # 环境改为必填项、不设默认：此前由云主机自动识别导入时默认写入的「初始交付」重置为待补充
            "UPDATE assets SET environment='' WHERE cloud_instance_id <> '' AND environment='delivery' "
            "AND note LIKE '%由天翼云只读 OpenAPI 自动识别导入%'",
        ],
    ),
    (
        11,
        [
            # CTyunOS（ID=ctyunos）属 RHEL 系且已通过真机验证：此前未归并导致识别为 other / 兼容性待验证
            "UPDATE assets SET os_family='rhel' WHERE os_family='other' AND lower(os_name) LIKE '%ctyunos%'",
            "UPDATE assets SET compat='verified' WHERE compat='pending' AND os_family='rhel' "
            "AND lower(os_name) LIKE '%ctyunos%'",
        ],
    ),
    (
        12,
        [
            # 记录最近一次连通性探测（成功/失败）的说明：状态为「不可达」时体检直接复用该结论与原因，
            # 不再重新探测；仅「未检测」状态才会在体检时触发连通性检查。
            "ALTER TABLE assets ADD COLUMN status_detail TEXT NOT NULL DEFAULT ''",
        ],
    ),
    (
        13,
        [
            # 应用漏洞扫描（公网暴露面主动探测）历史记录：payload 存完整探测结果与风险项，
            # 与系统漏洞扫描（vuln_scans，读取主机已安装包版本）分开存储，互不影响。
            "CREATE TABLE IF NOT EXISTS app_scans ("
            "id TEXT PRIMARY KEY, created_by TEXT NOT NULL, created_at TEXT NOT NULL, payload TEXT NOT NULL)",
            "CREATE INDEX IF NOT EXISTS idx_app_scans_created ON app_scans(created_at DESC)",
        ],
    ),
    (
        14,
        [
            # P0-2 存量回填：把 compat='verified' 但不满足真机白名单的历史资产降回 pending。
            # 动机：v11 迁移曾按 os_name 把 CTyunOS（含 23.01 等未真机验证版本）置 verified；更早的
            # VERIFIED_FAMILIES 时代按系统族把 rhel/debian/openeuler/kylin/suse 存量资产一律置
            # verified。这两类都不在真机白名单（docs/09 的 7 套 x86_64 系统）内，会让未验证主机
            # 绕过 planner.precheck 的 L1/L2 拦截。
            # 语义与 backend/app/services/assets.py 的 _distro_token / _norm_arch / _version_matches /
            # _initial_compat 一致：发行版 token + 版本（exact 或 <期望>.%）+ 架构 x86_64/amd64/x64；
            # 只降不升（compat='pending' 的资产不动）；管理员仍可在主机管理中手工重设 verified（写审计）。
            "UPDATE assets SET compat='pending' WHERE compat='verified' AND NOT ("
            # Ubuntu 22.04 / 26.04（os_family='debian' 且 os_name 含 ubuntu）
            "(COALESCE(os_family,'')='debian' AND LOWER(TRIM(COALESCE(os_name,''))) LIKE '%ubuntu%' "
            "AND LOWER(TRIM(COALESCE(arch,''))) IN ('x86_64','amd64','x64') "
            "AND (TRIM(COALESCE(os_version,'')) IN ('22.04','26.04') "
            "OR TRIM(COALESCE(os_version,'')) LIKE '22.04.%' OR TRIM(COALESCE(os_version,'')) LIKE '26.04.%')) "
            # CTyunOS 4 / 25.07（os_family='rhel' 且 os_name 含 ctyunos）
            "OR (COALESCE(os_family,'')='rhel' AND LOWER(TRIM(COALESCE(os_name,''))) LIKE '%ctyunos%' "
            "AND LOWER(TRIM(COALESCE(arch,''))) IN ('x86_64','amd64','x64') "
            "AND (TRIM(COALESCE(os_version,'')) IN ('4','25.07') "
            "OR TRIM(COALESCE(os_version,'')) LIKE '4.%' OR TRIM(COALESCE(os_version,'')) LIKE '25.07.%')) "
            # CentOS Linux 8（NAME 含 "CentOS Linux" 且不含 Stream；docs/09 未注明小版本，按 8、8.x 放行）
            "OR (COALESCE(os_family,'')='rhel' AND LOWER(TRIM(COALESCE(os_name,''))) LIKE '%centos linux%' "
            "AND LOWER(TRIM(COALESCE(os_name,''))) NOT LIKE '%stream%' "
            "AND LOWER(TRIM(COALESCE(arch,''))) IN ('x86_64','amd64','x64') "
            "AND (TRIM(COALESCE(os_version,''))='8' OR TRIM(COALESCE(os_version,'')) LIKE '8.%')) "
            # CentOS 6.8（无 os-release，redhat-release 回退解析为 os_name='CentOS'，仅 6.8 放行）
            "OR (COALESCE(os_family,'')='rhel' AND LOWER(TRIM(COALESCE(os_name,'')))='centos' "
            "AND LOWER(TRIM(COALESCE(os_name,''))) NOT LIKE '%stream%' "
            "AND LOWER(TRIM(COALESCE(arch,''))) IN ('x86_64','amd64','x64') "
            "AND (TRIM(COALESCE(os_version,''))='6.8' OR TRIM(COALESCE(os_version,'')) LIKE '6.8.%')) "
            # openEuler 22.03（os_family='openeuler' 且 os_name 含 openeuler）
            "OR (COALESCE(os_family,'')='openeuler' AND LOWER(TRIM(COALESCE(os_name,''))) LIKE '%openeuler%' "
            "AND LOWER(TRIM(COALESCE(arch,''))) IN ('x86_64','amd64','x64') "
            "AND (TRIM(COALESCE(os_version,''))='22.03' OR TRIM(COALESCE(os_version,'')) LIKE '22.03.%')) "
            # openSUSE Leap 16.0（os_family='suse' 且 os_name 同时含 opensuse 与 leap）
            "OR (COALESCE(os_family,'')='suse' AND LOWER(TRIM(COALESCE(os_name,''))) LIKE '%opensuse%' "
            "AND LOWER(TRIM(COALESCE(os_name,''))) LIKE '%leap%' "
            "AND LOWER(TRIM(COALESCE(arch,''))) IN ('x86_64','amd64','x64') "
            "AND (TRIM(COALESCE(os_version,''))='16.0' OR TRIM(COALESCE(os_version,'')) LIKE '16.0.%'))"
            ")",
        ],
    ),
]


def connect() -> sqlite3.Connection:
    conn = getattr(_local, "conn", None)
    if conn is None:
        config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(config.DB_PATH), timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        _local.conn = conn
    return conn


def close() -> None:
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
        _local.conn = None


@contextlib.contextmanager
def tx():
    """写事务。SQLite 的 BEGIN IMMEDIATE 能避免多线程下的写饥饿升级失败。"""
    conn = connect()
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def query(sql: str, params: Iterable[Any] = ()) -> list[dict]:
    cur = connect().execute(sql, tuple(params))
    return [dict(r) for r in cur.fetchall()]


def query_one(sql: str, params: Iterable[Any] = ()) -> dict | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params: Iterable[Any] = ()) -> int:
    with tx() as conn:
        cur = conn.execute(sql, tuple(params))
        return cur.lastrowid or 0


def insert(table: str, data: dict) -> None:
    cols = ", ".join(data)
    marks = ", ".join("?" for _ in data)
    with tx() as conn:
        conn.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(_enc(v) for v in data.values()))


def update(table: str, pk_col: str, pk: str, data: dict) -> None:
    if not data:
        return
    sets = ", ".join(f"{k}=?" for k in data)
    with tx() as conn:
        conn.execute(f"UPDATE {table} SET {sets} WHERE {pk_col}=?", tuple(_enc(v) for v in data.values()) + (pk,))


def _enc(value: Any) -> Any:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return value


def dec(value: Any, default: Any = None) -> Any:
    """读取 JSON 列；非 JSON 内容原样返回。"""
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def next_id(prefix: str) -> str:
    """人类可读的业务 ID：前缀-日期-当日序号（DO-20261214-0007）。"""
    day = dt.date.today().strftime("%Y%m%d")
    scope = f"{prefix}:{day}"
    with tx() as conn:
        row = conn.execute("SELECT value FROM counters WHERE scope=?", (scope,)).fetchone()
        nxt = (row["value"] if row else 0) + 1
        conn.execute(
            "INSERT INTO counters (scope, value) VALUES (?, ?) "
            "ON CONFLICT(scope) DO UPDATE SET value=excluded.value",
            (scope, nxt),
        )
    return f"{prefix}-{day}-{nxt:04d}"


def setting(key: str, default: str | None = None) -> str | None:
    row = query_one("SELECT value FROM settings WHERE key=?", (key,))
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def init_db() -> dict:
    """应用未执行的迁移，返回 {from, to, applied}。可重复调用（幂等）。"""
    global _initialized
    with _init_lock:
        config.ensure_dirs()
        conn = connect()
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        current = query_one("SELECT MAX(version) AS v FROM schema_migrations")
        start = current["v"] if current and current["v"] else 0
        applied: list[int] = []
        for version, statements in MIGRATIONS:
            if version <= start:
                continue
            with tx() as c:
                for stmt in statements:
                    c.execute(stmt)
                c.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", (version, utcnow()))
            applied.append(version)
        _initialized = True
        return {"from": start, "to": max(v for v, _ in MIGRATIONS), "applied": applied}


def schema_version() -> int:
    row = query_one("SELECT MAX(version) AS v FROM schema_migrations")
    return int(row["v"]) if row and row["v"] else 0
