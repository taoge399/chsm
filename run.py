"""本地启动入口：python run.py [端口]

正式部署走 Docker / systemd，这里只是开发与演示的便捷入口。
"""

import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))

from app.main import main  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        os.environ.setdefault("CHSM_PORT", sys.argv[1])
    main()
