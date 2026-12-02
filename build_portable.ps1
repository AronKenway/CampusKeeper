param([string]$PackageName = "CampusKeeperClientPortable", [switch]$SkipArchive)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = $env:CAMPUS_KEEPER_PYTHON
if (-not $Python) {
    $Python = "D:\Anaconda\envs\campuslogin\python.exe"
}

$DistDir = Join-Path $Root "dist"
$BuildDir = Join-Path $Root "build"
$SpecFile = Join-Path $Root "CampusKeeper.spec"
if ($PackageName -notmatch '^CampusKeeperClientPortable(?:_[A-Za-z0-9.-]+)?$') {
    throw "Invalid package name"
}
$PackageDir = Join-Path $Root $PackageName
$PackageZip = Join-Path $Root ($PackageName + ".zip")
$PythonDir = Split-Path -Parent $Python
$CondaLibraryBin = Join-Path $PythonDir "Library\bin"

Write-Host "Using Python: $Python"

Push-Location $Root
try {
    & $Python -m PyInstaller `
        --noconfirm `
        --clean `
        --onedir `
        --windowed `
        --name CampusKeeper `
        --hidden-import selenium.webdriver.edge.webdriver `
        --hidden-import selenium.webdriver.edge.service `
        --hidden-import selenium.webdriver.edge.options `
        --hidden-import selenium.webdriver.chromium.webdriver `
        --hidden-import selenium.webdriver.chromium.service `
        --hidden-import selenium.webdriver.chromium.options `
        (Join-Path $Root "campus_keeper_app.py")

    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed: $LASTEXITCODE" }
} finally {
    Pop-Location
}

if (Test-Path -LiteralPath $PackageDir) {
    $ResolvedRoot = (Resolve-Path -LiteralPath $Root).Path
    $ResolvedPackage = (Resolve-Path -LiteralPath $PackageDir).Path
    if ((Split-Path -Parent $ResolvedPackage) -ne $ResolvedRoot) {
        throw "Refusing to replace a package outside the workspace"
    }
    Remove-Item -LiteralPath $PackageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $PackageDir | Out-Null
New-Item -ItemType Directory -Path (Join-Path $PackageDir "drivers") | Out-Null

Copy-Item -Path (Join-Path $DistDir "CampusKeeper\*") -Destination $PackageDir -Recurse -Force
Copy-Item -LiteralPath (Join-Path $CondaLibraryBin "libssl-3-x64.dll") -Destination (Join-Path $PackageDir "_internal\libssl-3-x64.dll") -Force
Copy-Item -LiteralPath (Join-Path $CondaLibraryBin "libcrypto-3-x64.dll") -Destination (Join-Path $PackageDir "_internal\libcrypto-3-x64.dll") -Force
Copy-Item -LiteralPath (Join-Path $Root "drivers\msedgedriver.exe") -Destination (Join-Path $PackageDir "drivers\msedgedriver.exe") -Force
Copy-Item -LiteralPath (Join-Path $Root "portable_assets\start_campus_keeper.bat") -Destination (Join-Path $PackageDir "start_campus_keeper.bat") -Force
Copy-Item -LiteralPath (Join-Path $Root "portable_assets\stop_campus_keeper.bat") -Destination (Join-Path $PackageDir "stop_campus_keeper.bat") -Force
Copy-Item -LiteralPath (Join-Path $Root "portable_assets\README.txt") -Destination (Join-Path $PackageDir "README.txt") -Force

# PyInstaller can collect Anaconda's ICU 73 DLLs, while the PySide6 wheel uses
# the Windows ICU forwarder. Keeping the Conda copies makes QtCore fail with
# WinError 127 ("The specified procedure could not be found").
$ConflictingQtDlls = @(
    (Join-Path $PackageDir "_internal\icuuc.dll"),
    (Join-Path $PackageDir "_internal\icudt73.dll")
)
foreach ($Dll in $ConflictingQtDlls) {
    if (Test-Path -LiteralPath $Dll) {
        Remove-Item -LiteralPath $Dll -Force
    }
}

if (-not $SkipArchive) {
    Compress-Archive -LiteralPath $PackageDir -DestinationPath $PackageZip -Force
    Write-Host "Portable ZIP: $PackageZip"
}

Write-Host "Portable package ready:"
Write-Host "  $PackageDir"
