# SurfaceLens installer for the current user (no administrator rights needed).
# Copies the app to %LOCALAPPDATA%\Programs\SurfaceLens, adds Start menu and Desktop shortcuts,
# and registers an uninstaller in Settings > Apps.
$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "SurfaceLens"
if (-not (Test-Path (Join-Path $src "SurfaceLens.exe"))) { throw "SurfaceLens.exe not found next to this script." }
$dest = Join-Path $env:LOCALAPPDATA "Programs\SurfaceLens"

Get-Process SurfaceLens -ErrorAction SilentlyContinue | Stop-Process -Force
if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item (Join-Path $src "*") $dest -Recurse -Force
Copy-Item (Join-Path $PSScriptRoot "uninstall.ps1") $dest -Force

$exe = Join-Path $dest "SurfaceLens.exe"
$shell = New-Object -ComObject WScript.Shell
foreach ($dir in @([Environment]::GetFolderPath("Programs"), [Environment]::GetFolderPath("Desktop"))) {
    $lnk = $shell.CreateShortcut((Join-Path $dir "SurfaceLens.lnk"))
    $lnk.TargetPath = $exe
    $lnk.WorkingDirectory = $dest
    $lnk.IconLocation = "$exe,0"
    $lnk.Description = "SurfaceLens - attack surface scanner"
    $lnk.Save()
}

$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SurfaceLens"
New-Item -Path $key -Force | Out-Null
$size = [int]((Get-ChildItem $dest -Recurse | Measure-Object Length -Sum).Sum / 1KB)
$values = @{
    DisplayName = "SurfaceLens"; DisplayVersion = "0.1.0"; Publisher = "El Houssine Asdadi"
    DisplayIcon = $exe; InstallLocation = $dest; EstimatedSize = $size; NoModify = 1; NoRepair = 1
    UninstallString = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$dest\uninstall.ps1`""
}
foreach ($k in $values.Keys) { Set-ItemProperty -Path $key -Name $k -Value $values[$k] }
Write-Host "SurfaceLens installed in $dest"
