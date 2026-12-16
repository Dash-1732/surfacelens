# Removes SurfaceLens for the current user. Scan history in %USERPROFILE%\.surfacelens is kept.
$ErrorActionPreference = "SilentlyContinue"
Get-Process SurfaceLens | Stop-Process -Force
schtasks /Delete /F /TN "SurfaceLens-Surveillance" 2>$null | Out-Null
foreach ($dir in @([Environment]::GetFolderPath("Programs"), [Environment]::GetFolderPath("Desktop"))) {
    Remove-Item (Join-Path $dir "SurfaceLens.lnk") -Force
}
Remove-Item "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SurfaceLens" -Recurse -Force
$dest = Join-Path $env:LOCALAPPDATA "Programs\SurfaceLens"
Start-Process powershell -WindowStyle Hidden -ArgumentList "-NoProfile -Command Start-Sleep 2; Remove-Item '$dest' -Recurse -Force"
Write-Host "SurfaceLens removed. Your history is kept in $env:USERPROFILE\.surfacelens"
