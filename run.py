import sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))

from app.main import main  # noqa: E402

if __name__ == "__main__":
    main()
