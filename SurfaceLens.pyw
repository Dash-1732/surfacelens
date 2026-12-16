"""Desktop launcher: double-click to open SurfaceLens without a console window."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from surfacelens.cli import main  # noqa: E402

main(["app", "--allow-private"])
