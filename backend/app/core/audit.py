"""操作日志：只追加，记录谁在什么时候对什么做了什么。

内部版不做哈希链；表上仍保留禁止 UPDATE/DELETE 的触发器，避免被误改。
需要完整防篡改审计链的场合，请使用带哈希链的历史版本。
"""

from __future__ import annotations

import json

from . import db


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
                "",
                "",
            ),
        )
    return body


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
