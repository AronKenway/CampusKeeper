param([string]$Target, [switch]$NonInteractive, [switch]$NoLaunch, [int]$WaitPid = 0)

$ErrorActionPreference = 'Stop'

$UpgradeLogDir = Join-Path $env:LOCALAPPDATA 'CampusKeeper'
if (-not (Test-Path -LiteralPath $UpgradeLogDir)) { New-Item -ItemType Directory -Path $UpgradeLogDir -Force | Out-Null }
$UpgradeLogPath = Join-Path $UpgradeLogDir 'upgrade_last.log'

function Write-UpgradeLog([string]$Text) {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Text"
    try { Add-Content -LiteralPath $UpgradeLogPath -Value $line -Encoding UTF8 } catch {}
    Write-Host $Text
}

function Move-ItemWithRetry([string]$Source, [string]$Destination, [int]$Attempts = 12) {
    for ($i = 1; $i -le $Attempts; $i++) {
        try {
            Move-Item -LiteralPath $Source -Destination $Destination
            return
        } catch {
            if ($i -eq $Attempts) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
}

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
        Write-UpgradeLog "正在准备新版程序文件… Target=$Target WaitPid=$WaitPid"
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
            # Retry moves briefly in case Defender or OS holds a transient handle after exit.
            Move-ItemWithRetry $exe $oldExe
            Move-ItemWithRetry $internal $oldInternal
            Move-ItemWithRetry $stagedInternal $internal
            $installedInternal = $true
            Move-ItemWithRetry $stagedExe $exe
            $installedExe = $true
        } catch {
            try {
                if ($installedExe) { Move-ItemWithRetry $exe $stagedExe 4 }
                if ($installedInternal) { Move-ItemWithRetry $internal $stagedInternal 4 }
                if (Test-Path -LiteralPath $oldInternal) { Move-ItemWithRetry $oldInternal $internal 4 }
                if (Test-Path -LiteralPath $oldExe) { Move-ItemWithRetry $oldExe $exe 4 }
            } catch {
                throw "自动恢复未完成。旧程序备份：$backup。$($_.Exception.Message)"
            }
            throw
        }
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    } finally { $lock.Dispose() }

    $message = "升级完成。`n旧程序备份：$backup"
    if (-not $NoLaunch) {
        try { Start-Process -FilePath $exe -WorkingDirectory $Target }
        catch { $message += "`n请手动打开 CampusKeeper.exe：$($_.Exception.Message)" }
    }
    Write-UpgradeLog $message
    if (-not $NonInteractive) { $null = [Windows.Forms.MessageBox]::Show($message, 'CampusKeeper 升级') }
} catch {
    $message = "升级未完成：$($_.Exception.Message)"
    Write-UpgradeLog $message
    [Console]::Error.WriteLine($message)
    if ($WaitPid -gt 0 -and -not $NoLaunch) {
        # Auto-update mode: never fail silently! Show error popup and relaunch old client if present.
        try {
            Add-Type -AssemblyName System.Windows.Forms
            $null = [Windows.Forms.MessageBox]::Show(
                "$message`n`n日志：$UpgradeLogPath`n如目录受权限限制，请从 GitHub 下载安装程序覆盖安装。",
                'CampusKeeper 自动更新失败', 'OK', 'Warning')
        } catch {}
        if ($exe -and (Test-Path -LiteralPath $exe)) {
            try { Start-Process -FilePath $exe -WorkingDirectory $Target } catch {}
        }
    } elseif (-not $NonInteractive) {
        $null = [Windows.Forms.MessageBox]::Show($message, 'CampusKeeper 升级')
    }
    exit 1
}
