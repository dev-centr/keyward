#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$iconDir  = Join-Path $repoRoot 'assets\icons'
$glyphSvg = Join-Path $iconDir 'keyward-glyph.svg'
$markSvg  = Join-Path $iconDir 'keyward-mark.svg'
$icoOut   = Join-Path $iconDir 'keyward.ico'
$rcFile   = Join-Path $iconDir 'keyward.rc'
$resOut   = Join-Path $iconDir 'keyward.res'

$env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
$inkscape = (Get-Command inkscape.com -ErrorAction SilentlyContinue).Source
if (-not $inkscape) { $inkscape = (Get-Command inkscape -ErrorAction SilentlyContinue).Source }
if (-not $inkscape) { throw 'inkscape not found on PATH.' }
$magick = (Get-Command magick.exe -ErrorAction SilentlyContinue).Source
if (-not $magick) { $magick = (Get-Command magick -ErrorAction SilentlyContinue).Source }
if (-not $magick) { throw 'magick not found on PATH.' }

$tmpDir = Join-Path $env:LOCALAPPDATA "AgentWorkspace\temp\scratch\2026-12-30\keyward-icon-build"
if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

$pngs = @()
foreach ($size in @(16, 24, 32, 48, 64, 128, 256)) {
    $src = if ($size -le 24) { $glyphSvg } else { $markSvg }
    $out = Join-Path $tmpDir "$size.png"
    & $inkscape $src --export-type=png --export-filename=$out --export-width=$size --export-height=$size
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $out)) { throw "Inkscape failed at ${size}px" }
    $pngs += $out
}
& $magick @pngs $icoOut
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $icoOut)) { throw 'magick failed building .ico' }

# Explicitly locate Windows SDK rc.exe (avoid pnpm's rc.ps1 shim).
$kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
$rcExe = Get-ChildItem $kits -Recurse -Filter 'rc.exe' -ErrorAction SilentlyContinue |
    Where-Object FullName -match '\\x64\\' | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $rcExe) {
    $rcExe = Get-Command llvm-rc -ErrorAction Stop
    $rcPath = $rcExe.Source
} else {
    $rcPath = $rcExe.FullName
}
Push-Location $iconDir
try {
    & $rcPath /nologo /fo $resOut $rcFile
    if ($LASTEXITCODE -ne 0) { throw "rc.exe failed ($LASTEXITCODE)" }
} finally { Pop-Location }
Write-Output "Built $icoOut and $resOut"
