param([switch]$SkipTests, [switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$Python = $env:CAMPUS_KEEPER_PYTHON
if (-not $Python) {
    $Python = "D:\Anaconda\envs\campuslogin\python.exe"
}

$Version = [regex]::Match(
    (Get-Content -LiteralPath (Join-Path $Root 'campus_keeper_app.py') -Raw),
    '(?m)^APP_VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"'
).Groups[1].Value
if (-not $Version) { throw 'Cannot determine APP_VERSION from campus_keeper_app.py' }

Write-Host "=== Building CampusKeeper v$Version release ==="

if (-not $SkipTests) {
    Write-Host "Running unit tests..."
    & $Python -m unittest discover -s (Join-Path $Root 'tests') -p 'test_*.py'
    if ($LASTEXITCODE -ne 0) { throw "Unit tests failed: $LASTEXITCODE" }
}

$PortableDir = Join-Path $Root "CampusKeeperClientPortable_$Version"
$UpgradeZip = Join-Path $Root "CampusKeeper_Upgrade_$Version.zip"

if (-not $SkipBuild) {
    & (Join-Path $Root 'build_upgrade.ps1')
    if ($LASTEXITCODE -ne 0) { throw "build_upgrade.ps1 failed: $LASTEXITCODE" }
}

$Iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
if (-not $Iscc) {
    foreach ($candidate in @(
        'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
        'C:\Program Files\Inno Setup 6\ISCC.exe'
    )) {
        if (Test-Path -LiteralPath $candidate) { $Iscc = $candidate; break }
    }
}
if (-not $Iscc) { throw 'Inno Setup (ISCC.exe) not found. Install via: scoop install extras/inno-setup' }

$OutDir = Join-Path $Root "release_output\v$Version"
if (Test-Path -LiteralPath $OutDir) { Remove-Item -LiteralPath $OutDir -Recurse -Force }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

Write-Host "Compiling Windows Setup EXE via $Iscc..."
& $Iscc `
    "/DAppVersion=$Version" `
    "/DSourceDir=$PortableDir" `
    "/DOutputDir=$OutDir" `
    (Join-Path $Root 'installer.iss')
if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed: $LASTEXITCODE" }

Copy-Item -LiteralPath $UpgradeZip -Destination (Join-Path $OutDir (Split-Path -Leaf $UpgradeZip)) -Force

# Generate SHA256SUMS.txt for in-app auto-updater verification
$Assets = Get-ChildItem -LiteralPath $OutDir -File | Sort-Object Name
$SumLines = foreach ($f in $Assets) {
    $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($f.Name)"
}
$SumsPath = Join-Path $OutDir 'SHA256SUMS.txt'
[IO.File]::WriteAllText($SumsPath, ($SumLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))

Write-Host "`n=== Release assets ready in $OutDir ==="
Get-ChildItem -LiteralPath $OutDir -File | Select-Object Name, Length | Format-Table -AutoSize
