"""进程内状态与持久化（原型阶段）。

正式实现将替换为 PostgreSQL + SQLAlchemy；此处刻意保持同一组实体名，
使 services 层在迁移时无需重写。审计日志已按 docs/03 的要求做成
只追加 + 哈希链，回放可校验篡改。
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import threading
import datetime as dt

ROOT = pathlib.Path(__file__).resolve().parents[3]
VAR_DIR = ROOT / "var"
STATE_FILE = VAR_DIR / "state.json"


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def new_id(prefix: str, seq: int) -> str:
    return f"{prefix}-{dt.date.today():%Y%m%d}-{seq:04d}"


class Store:
    """单进程内存状态，落盘为 JSON 快照。所有变更走 save()。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.data: dict = {
            "meta": {"schema": 1, "created_at": now_iso(), "seq": {}},
            "assets": [],
            "orders": {},
            "plans": {},
            "tasks": {},
            "approvals": {},
            "audit": [],
            "counters": {},
        }

    # ---------- 原子访问 ----------

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def next_seq(self, kind: str) -> int:
        with self._lock:
            cur = int(self.data["counters"].get(kind, 0)) + 1
            self.data["counters"][kind] = cur
            return cur

    # ---------- 审计（只追加 + 哈希链） ----------

    def audit(self, actor: str, action: str, target: str, detail: dict | None = None,
              request_id: str | None = None, result: str = "success") -> dict:
        with self._lock:
            chain = self.data["audit"]
            prev = chain[-1]["hash"] if chain else "0" * 64
            entry = {
                "seq": len(chain) + 1,
                "ts": now_iso(),
                "actor": actor,
                "action": action,
                "target": target,
                "result": result,
                "detail": detail or {},
                "request_id": request_id,
                "prev_hash": prev,
            }
            body = json.dumps(entry, sort_keys=True, ensure_ascii=False)
            entry["hash"] = hashlib.sha256((prev + body).encode("utf-8")).hexdigest()
            chain.append(entry)
            return entry

    def verify_audit_chain(self) -> dict:
        with self._lock:
            prev = "0" * 64
            for e in self.data["audit"]:
                body = {k: v for k, v in e.items() if k != "hash"}
                expect = hashlib.sha256(
                    (prev + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode("utf-8")
                ).hexdigest()
                if e.get("prev_hash") != prev or e.get("hash") != expect:
                    return {"ok": False, "broken_at": e.get("seq")}
                prev = e["hash"]
            return {"ok": True, "entries": len(self.data["audit"]), "head": prev}

    # ---------- 持久化 ----------

    def save(self) -> None:
        with self._lock:
            VAR_DIR.mkdir(parents=True, exist_ok=True)
            tmp = STATE_FILE.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, STATE_FILE)

    def load(self) -> bool:
        if not STATE_FILE.exists():
            return False
        try:
            with self._lock:
                self.data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            return True
        except (json.JSONDecodeError, OSError):
            return False


STORE = Store()
