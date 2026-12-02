$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Python = $env:CAMPUS_KEEPER_PYTHON
if (-not $Python) {
    $Python = "D:\Anaconda\envs\campuslogin\python.exe"
}

$Name = "CampusKeeper_EdgeDriver_Updater"
$DistDir = Join-Path $Root "patch_dist"
$BuildDir = Join-Path $Root "patch_build"
$SpecDir = Join-Path $Root "patch_build"
$OutputExe = Join-Path $Root ($Name + ".exe")
$OutputZip = Join-Path $Root ($Name + ".zip")
$ReleaseZip = Join-Path $Root ($Name + "_" + (Get-Date -Format "yyyyMMdd") + ".zip")
$Readme = Join-Path $Root "EdgeDriver_Patch_README.txt"

& $Python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --exclude-module tkinter `
    --exclude-module _tkinter `
    --name $Name `
    --distpath $DistDir `
    --workpath $BuildDir `
    --specpath $SpecDir `
    (Join-Path $Root "edge_driver_patch.py")

Copy-Item -LiteralPath (Join-Path $DistDir ($Name + ".exe")) -Destination $OutputExe -Force

if (Test-Path -LiteralPath $OutputZip) {
    Remove-Item -LiteralPath $OutputZip -Force
}
Compress-Archive -LiteralPath $OutputExe, $Readme -DestinationPath $OutputZip -Force
Copy-Item -LiteralPath $OutputZip -Destination $ReleaseZip -Force

Write-Host "EdgeDriver patch ready:"
Write-Host "  $OutputExe"
Write-Host "  $OutputZip"
Write-Host "  $ReleaseZip"
