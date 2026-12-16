"""Desktop launcher: double-click to open SurfaceLens without a console window."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from surfacelens.cli import main  # noqa: E402

main(sys.argv[1:] if sys.argv[1:] == ["monitor"] else ["app", "--allow-private"])
