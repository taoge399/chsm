"""体检进度：进程内临时状态，供前端在体检请求进行期间轮询展示进度条。

设计取舍：
- 体检仍是同步接口（返回完整 run），不引入后台任务表；进度只保存在内存里，
  以 asset_id 为键，进程重启即清空——进度是瞬时信息，不需要落库。
- 前端在 POST /assets/{id}/check 进行期间轮询 GET /assets/{id}/check/progress。
"""

from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_items: dict[str, dict] = {}
_STALE_SECONDS = 180


def start(asset_id: str, message: str = "准备体检…", *, key: str | None = None) -> None:
    k = key or asset_id
    now = time.time()
    with _lock:
        _items[k] = {
            "asset_id": asset_id,
            "running": True,
            "stage": "prepare",
            "message": message,
            "done": 0,
            "total": 0,
            "percent": 2,
            "started_at": now,
            "updated_at": now,
            "finished_at": None,
            "error": None,
        }


def update(asset_id: str, *, key: str | None = None, **kw) -> None:
    k = key or asset_id
    with _lock:
        cur = _items.get(k)
        if cur is None:
            return
        cur.update(kw)
        if "percent" in kw:
            cur["percent"] = max(0, min(100, int(kw["percent"])))
        cur["updated_at"] = time.time()


def finish(asset_id: str, ok: bool = True, error: str | None = None,
           message: str = "体检完成", *, key: str | None = None) -> None:
    k = key or asset_id
    now = time.time()
    with _lock:
        cur = _items.get(k)
        if cur is None:
            return
        cur.update({
            "running": False,
            "percent": 100 if ok else int(cur.get("percent") or 0),
            "message": message if ok else (error or "体检失败"),
            "error": None if ok else (error or "体检失败"),
            "finished_at": now,
            "updated_at": now,
        })


def get(asset_id: str, *, key: str | None = None) -> dict | None:
    k = key or asset_id
    now = time.time()
    with _lock:
        cur = _items.get(k)
        if cur is None:
            return None
        data = dict(cur)
    if data.get("running") and now - float(data.get("updated_at") or now) > _STALE_SECONDS:
        # 进程异常退出或线程卡死时，避免前端永远停在“体检中”
        data["running"] = False
        data["error"] = data.get("error") or "体检进度长时间未更新，请稍后重试"
        data["message"] = data["error"]
    end = data.get("finished_at") or data.get("updated_at") or now
    data["elapsed"] = round(max(0.0, end - float(data.get("started_at") or end)), 1)
    return data
