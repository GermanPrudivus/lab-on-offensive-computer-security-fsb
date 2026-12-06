import pathlib
import sys

# Allow both `python3 attack ...` (directory entry) and `python3 -m attack ...`.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from attack.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
