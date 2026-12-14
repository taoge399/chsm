"""审计日志：只追加 + 哈希链。

表上有触发器禁止 UPDATE/DELETE；每次写入把上一条的 hash 串进来，
任何一条被改都会让后序全部对不上。校验接口可以自证完整性，
也可以导出成文件后用独立脚本核对（见 docs/07 §审计）。
"""

from __future__ import annotations

import hashlib
import json

from . import db

GENESIS = "0" * 64


def _canon(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def audit(
    actor: str,
    action: str,
    target: str | None = None,
    result: str = "success",
    detail: dict | None = None,
    request_id: str | None = None,
) -> dict:
    ts = db.utcnow()
    body = {
        "ts": ts,
        "actor": actor,
        "action": action,
        "target": target,
        "result": result,
        "detail": detail or {},
        "request_id": request_id,
    }
    with db.tx() as conn:
        row = conn.execute("SELECT seq, hash FROM audit_logs ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else GENESIS
        digest = hashlib.sha256((prev + _canon(body)).encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO audit_logs (ts, actor, action, target, result, detail, request_id, prev_hash, hash) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                ts,
                actor,
                action,
                target,
                result,
                json.dumps(detail or {}, ensure_ascii=False),
                request_id,
                prev,
                digest,
            ),
        )
    return {**body, "prev_hash": prev, "hash": digest}


def verify() -> dict:
    prev = GENESIS
    count = 0
    for row in db.query("SELECT * FROM audit_logs ORDER BY seq ASC"):
        body = {
            "ts": row["ts"],
            "actor": row["actor"],
            "action": row["action"],
            "target": row["target"],
            "result": row["result"],
            "detail": db.dec(row["detail"], {}),
            "request_id": row["request_id"],
        }
        expect = hashlib.sha256((prev + _canon(body)).encode("utf-8")).hexdigest()
        if row["prev_hash"] != prev or row["hash"] != expect:
            return {"ok": False, "entries": count, "broken_at": row["seq"], "head": prev}
        prev = row["hash"]
        count += 1
    return {"ok": True, "entries": count, "head": prev}


def tail(limit: int = 50, actor: str | None = None, action: str | None = None) -> list[dict]:
    sql = "SELECT * FROM audit_logs WHERE 1=1"
    params: list = []
    if actor:
        sql += " AND actor=?"
        params.append(actor)
    if action:
        sql += " AND action LIKE ?"
        params.append(f"{action}%")
    sql += " ORDER BY seq DESC LIMIT ?"
    params.append(max(1, min(limit, 500)))
    rows = db.query(sql, params)
    for r in rows:
        r["detail"] = db.dec(r["detail"], {})
    return rows
