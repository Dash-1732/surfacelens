# PyInstaller spec: build with  .venv-build\Scripts\pyinstaller packaging\surfacelens.spec --noconfirm
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).parent

a = Analysis(
    [str(ROOT / "SurfaceLens.pyw")],
    pathex=[str(ROOT / "src")],
    datas=[(str(ROOT / "src" / "surfacelens" / "web"), "surfacelens/web")],
    hiddenimports=collect_submodules("surfacelens"),
    excludes=["tkinter", "unittest", "pydoc", "test"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="SurfaceLens",
    console=False,
    icon=str(ROOT / "assets" / "surfacelens.ico"),
    version=str(ROOT / "packaging" / "version.txt"),
)
coll = COLLECT(exe, a.binaries, a.datas, name="SurfaceLens")
