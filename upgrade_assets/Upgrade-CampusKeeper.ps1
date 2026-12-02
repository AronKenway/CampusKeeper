param([string]$Target, [switch]$NonInteractive, [switch]$NoLaunch, [int]$WaitPid = 0)

$ErrorActionPreference = 'Stop'

function Get-ClientProcesses([string]$Executable) {
    Get-CimInstance Win32_Process -Filter "Name='CampusKeeper.exe'" |
        Where-Object { -not $Executable -or -not $_.ExecutablePath -or $_.ExecutablePath -eq $Executable }
}

function Assert-RegularItem([string]$Path, [bool]$Directory) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unsupported path: $Path"
    }
    $item
}

try {
    if (-not $NonInteractive) {
        Add-Type -AssemblyName System.Windows.Forms
        [Windows.Forms.Application]::EnableVisualStyles()
    }

    if (-not $Target) {
        if ($NonInteractive) { throw 'Specify -Target in non-interactive mode.' }
        $runningPaths = @(Get-ClientProcesses | Where-Object ExecutablePath |
            ForEach-Object { Split-Path -LiteralPath $_.ExecutablePath } | Sort-Object -Unique)
        if ($runningPaths.Count -eq 1) { $Target = $runningPaths[0] }
        else {
            $dialog = New-Object Windows.Forms.FolderBrowserDialog
            try {
                $dialog.Description = '请选择包含 CampusKeeper.exe 的旧客户端目录。'
                $dialog.ShowNewFolderButton = $false
                if ($dialog.ShowDialog() -ne 'OK') { exit 0 }
                $Target = $dialog.SelectedPath
            } finally { $dialog.Dispose() }
        }
    }

    $Target = (Assert-RegularItem $Target $true).FullName
    if ($Target -eq [IO.Path]::GetPathRoot($Target)) { throw 'Select the client folder, not a drive root.' }
    $payload = (Assert-RegularItem (Join-Path $PSScriptRoot 'payload') $true).FullName
    if ($payload.Equals($Target, 'OrdinalIgnoreCase') -or
        $payload.StartsWith($Target.TrimEnd('\') + '\', 'OrdinalIgnoreCase') -or
        $Target.StartsWith($payload.TrimEnd('\') + '\', 'OrdinalIgnoreCase')) {
        throw 'Extract the upgrade package outside the existing client folder.'
    }
    $exe = (Assert-RegularItem (Join-Path $Target 'CampusKeeper.exe') $false).FullName
    $internal = (Assert-RegularItem (Join-Path $Target '_internal') $true).FullName
    $newExe = (Assert-RegularItem (Join-Path $payload 'CampusKeeper.exe') $false).FullName
    $newInternal = (Assert-RegularItem (Join-Path $payload '_internal') $true).FullName
    if (-not (Test-Path -LiteralPath (Join-Path $newInternal 'python311.dll') -PathType Leaf)) {
        throw 'Upgrade package is incomplete. Extract the whole ZIP first.'
    }

    if (-not $NonInteractive) {
        $answer = [Windows.Forms.MessageBox]::Show(
            "就地升级这个客户端？`n`n$Target`n`n账号池、设置、日志和 EdgeDriver 将原样保留。",
            'CampusKeeper 升级', 'OKCancel', 'Question')
        if ($answer -ne 'OK') { exit 0 }
    }

    $lockPath = Join-Path $Target '.campuskeeper-upgrade.lock'
    if (Test-Path -LiteralPath $lockPath) { $null = Assert-RegularItem $lockPath $false }
    $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        if ($WaitPid -gt 0) {
            $waitDeadline = (Get-Date).AddSeconds(25)
            while ((Get-Date) -lt $waitDeadline) {
                $alive = Get-Process -Id $WaitPid -ErrorAction SilentlyContinue
                if (-not $alive -and @(Get-ClientProcesses $exe).Count -eq 0) { break }
                Start-Sleep -Milliseconds 300
            }
        }
        while (@(Get-ClientProcesses $exe).Count -gt 0) {
            if ($NonInteractive) { throw 'Exit CampusKeeper before upgrading.' }
            $answer = [Windows.Forms.MessageBox]::Show(
                '请右键点击 CampusKeeper 托盘图标并选择“退出”，再点“重试”。只关窗口可能还在后台运行。',
                'CampusKeeper 升级', 'RetryCancel', 'Information')
            if ($answer -ne 'Retry') { exit 0 }
        }

        $stamp = (Get-Date -Format 'yyyyMMdd_HHmmss') + '_' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
        $stage = (New-Item -ItemType Directory -Path (Join-Path $Target ".upgrade-stage-$stamp")).FullName
        $backup = (New-Item -ItemType Directory -Path (Join-Path $Target "CampusKeeper-backup-$stamp")).FullName
        Write-Host '正在准备新版程序文件…'
        Copy-Item -LiteralPath $newExe -Destination $stage
        Copy-Item -LiteralPath $newInternal -Destination $stage -Recurse
        if (@(Get-ClientProcesses $exe).Count -gt 0) { throw '客户端重新启动了，请退出后重试。' }

        $oldExe = Join-Path $backup 'CampusKeeper.exe'
        $oldInternal = Join-Path $backup '_internal'
        $stagedExe = Join-Path $stage 'CampusKeeper.exe'
        $stagedInternal = Join-Path $stage '_internal'
        $installedExe = $false
        $installedInternal = $false
        try {
            # All moves are within the validated install folder, on one volume.
            Move-Item -LiteralPath $exe -Destination $oldExe
            Move-Item -LiteralPath $internal -Destination $oldInternal
            Move-Item -LiteralPath $stagedInternal -Destination $internal
            $installedInternal = $true
            Move-Item -LiteralPath $stagedExe -Destination $exe
            $installedExe = $true
        } catch {
            try {
                if ($installedExe) { Move-Item -LiteralPath $exe -Destination $stagedExe }
                if ($installedInternal) { Move-Item -LiteralPath $internal -Destination $stagedInternal }
                if (Test-Path -LiteralPath $oldInternal) { Move-Item -LiteralPath $oldInternal -Destination $internal }
                if (Test-Path -LiteralPath $oldExe) { Move-Item -LiteralPath $oldExe -Destination $exe }
            } catch {
                throw "自动恢复未完成。旧程序备份：$backup。$($_.Exception.Message)"
            }
            throw
        }
        Remove-Item -LiteralPath $stage -ErrorAction SilentlyContinue
    } finally { $lock.Dispose() }

    $message = "升级完成。`n旧程序备份：$backup"
    if (-not $NoLaunch) {
        try { Start-Process -FilePath $exe -WorkingDirectory $Target }
        catch { $message += "`n请手动打开 CampusKeeper.exe：$($_.Exception.Message)" }
    }
    Write-Host $message
    if (-not $NonInteractive) { $null = [Windows.Forms.MessageBox]::Show($message, 'CampusKeeper 升级') }
} catch {
    $message = "升级未完成：$($_.Exception.Message)"
    [Console]::Error.WriteLine($message)
    if (-not $NonInteractive) { $null = [Windows.Forms.MessageBox]::Show($message, 'CampusKeeper 升级') }
    exit 1
}
