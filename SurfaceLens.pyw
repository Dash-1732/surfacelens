"""Desktop launcher: double-click to open SurfaceLens without a console window."""

import os
import sys
from pathlib import Path

if sys.stdout is None:  # windowed launch (pythonw or the packaged .exe) has no console
    sys.stdout = sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from surfacelens.cli import main  # noqa: E402

main(sys.argv[1:] if sys.argv[1:] == ["monitor"] else ["app", "--allow-private"])
