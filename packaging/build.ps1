# Builds dist\SurfaceLens-<version>-windows.zip: the app folder, install.ps1, uninstall.ps1 and a double-click installer.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
$venv = Join-Path $root ".venv-build"
if (-not (Test-Path $venv)) { python -m venv $venv; & "$venv\Scripts\python" -m pip install -q pyinstaller==6.22.3 }
& "$venv\Scripts\pyinstaller" (Join-Path $PSScriptRoot "surfacelens.spec") --noconfirm --distpath (Join-Path $root "dist") --workpath (Join-Path $root "build")
$version = (Select-String -Path (Join-Path $root "src\surfacelens\__init__.py") -Pattern '__version__ = "(.+)"').Matches[0].Groups[1].Value
$stage = Join-Path $root "dist\package"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory $stage | Out-Null
Copy-Item (Join-Path $root "dist\SurfaceLens") $stage -Recurse
Copy-Item (Join-Path $PSScriptRoot "install.ps1"), (Join-Path $PSScriptRoot "uninstall.ps1"), (Join-Path $PSScriptRoot "Installer SurfaceLens.cmd") $stage
$zip = Join-Path $root "dist\SurfaceLens-$version-windows.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip
Write-Host "Package: $zip"
