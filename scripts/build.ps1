<#
.SYNOPSIS
  Builds Less Secure Desktop with Meson + MSVC and fills the portable dist\ folder.
.EXAMPLE
  scripts\build.ps1            # configure (first time), compile, install to dist\
  scripts\build.ps1 -Clean     # wipe build\ and dist\ first
#>
param([switch]$Clean)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($Clean) {
    Remove-Item -Recurse -Force build, dist -ErrorAction SilentlyContinue
}
if (-not (Test-Path build\build.ninja)) {
    meson setup build --vsenv --backend=ninja --prefix="$root\dist" --bindir=.
    if ($LASTEXITCODE) { throw "meson setup failed" }
}
meson compile -C build
if ($LASTEXITCODE) { throw "build failed" }
meson install -C build --only-changed | Out-Null
if ($LASTEXITCODE) { throw "install failed" }

Write-Host "`nBuilt. Portable folder: $root\dist" -ForegroundColor Green
Get-ChildItem dist -Name
Write-Host "`nNext (elevated terminal): dist\LsdService.exe register   [--audit]"
