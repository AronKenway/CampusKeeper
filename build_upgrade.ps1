param([switch]$UseExistingBuild)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$Version = [regex]::Match((Get-Content -LiteralPath (Join-Path $Root 'campus_keeper_app.py') -Raw),
    '(?m)^APP_VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"').Groups[1].Value
if (-not $Version) { throw 'Cannot determine the application version.' }
$PackageName = "CampusKeeperClientPortable_$Version"
if (-not $UseExistingBuild) {
    & (Join-Path $Root 'build_portable.ps1') -PackageName $PackageName -SkipArchive
}

$client = Join-Path $Root $PackageName
$assets = Join-Path $Root 'upgrade_assets'
$name = "CampusKeeper_Upgrade_$Version"
$stage = Join-Path $Root ("build\upgrade-" + [Guid]::NewGuid().ToString('N') + "\$name")
$payload = (New-Item -Path (Join-Path $stage 'payload') -ItemType Directory -Force).FullName
Copy-Item -LiteralPath (Join-Path $client 'CampusKeeper.exe') -Destination $payload
Copy-Item -LiteralPath (Join-Path $client '_internal') -Destination $payload -Recurse
Copy-Item -LiteralPath (Join-Path $assets 'Upgrade.bat'), (Join-Path $assets 'README.txt') -Destination $stage
# Windows PowerShell 5.1 needs a BOM to read non-ASCII scripts reliably.
$source = Get-Content -LiteralPath (Join-Path $assets 'Upgrade-CampusKeeper.ps1') -Raw -Encoding UTF8
[IO.File]::WriteAllText((Join-Path $stage 'Upgrade-CampusKeeper.ps1'), $source, [Text.UTF8Encoding]::new($true))

$zip = Join-Path $Root "$name.zip"
Compress-Archive -LiteralPath $stage -DestinationPath $zip -Force
Write-Host "Upgrade ready: $zip"
