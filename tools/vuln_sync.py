"""同步漏洞库命令行入口。

用法：
    python tools/vuln_sync.py                 # 同步全部数据源到 CHSM_VAR_DIR/vuln/
    python tools/vuln_sync.py --sources debian,ubuntu,rocky
    python tools/vuln_sync.py --list          # 列出可用数据源
    python tools/vuln_sync.py --from-dir DIR  # 离线/内网：优先使用 DIR 下的原始文件

说明：同步过程会从公开接口下载原始数据（合计约 200 MB 量级，用后即删），
产出约十几 MB 的 gzip 紧凑库。数据文件不随软件分发，软件本体保持小巧。
需要代理时设置环境变量 HTTPS_PROXY（例如 http://127.0.0.1:7890）。
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.services import vulnsync  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="同步发行版漏洞数据，生成离线紧凑库")
    parser.add_argument("--sources", default="", help="逗号分隔的数据源，默认全部：" + ",".join(list(vulnsync.OSV_SOURCES) + ["ubuntu"]))
    parser.add_argument("--out-dir", default="", help="输出目录，默认 CHSM_VAR_DIR/vuln")
    parser.add_argument("--from-dir", default="", help="优先使用该目录下的原始文件（离线/内网镜像）")
    parser.add_argument("--list", action="store_true", help="列出可用数据源后退出")
    args = parser.parse_args()

    if args.list:
        for key, src in vulnsync.OSV_SOURCES.items():
            print(f"{key:10s} OSV 数据包  {src['label']}")
        print(f"{'ubuntu':10s} Canonical OVAL  " + ", ".join(f"{v}({s})" for s, v in vulnsync.UBUNTU_SERIES))
        return 0

    sources = [s.strip() for s in args.sources.split(",") if s.strip()] or None
    last = [0.0]

    def progress(msg: str) -> None:
        now = time.time()
        if now - last[0] >= 0.5 or msg.startswith(("数据源", "使用本地")):
            last[0] = now
            print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    try:
        meta = vulnsync.sync(sources=sources, progress=progress,
                             out_dir=args.out_dir or None, local_dir=args.from_dir or None)
    except Exception as exc:  # noqa: BLE001
        print(f"同步失败：{exc}", file=sys.stderr)
        return 1
    print("同步完成：")
    print(json.dumps({k: meta.get(k) for k in ("db_version", "built_at", "records", "file", "size_bytes")},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
