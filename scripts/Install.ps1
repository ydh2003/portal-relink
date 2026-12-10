$ErrorActionPreference = 'Stop'
$Source = $PSScriptRoot
$Data = Join-Path $env:LOCALAPPDATA 'InternetGuard'
$App = Join-Path $Data 'app'
$User = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$TaskName = 'InternetGuard-' + $User.User.Value
if ((Read-Host 'Install per-user startup task and offline app? Type YES') -ne 'YES') { return }
if (-not (Test-Path -LiteralPath (Join-Path $Source 'InternetGuard.exe'))) { throw 'Extract the complete release folder first.' }
if (Get-Process -Name 'InternetGuard','InternetGuard-cli','InternetGuard-Updater' -ErrorAction SilentlyContinue) { throw 'Wait for any update to finish and exit Internet Guard through its tray menu before installing.' }
New-Item -ItemType Directory -Path $App -Force | Out-Null
if ([IO.Path]::GetFullPath($Source) -ne [IO.Path]::GetFullPath($App)) {
    Get-ChildItem -LiteralPath $Source | Copy-Item -Destination $App -Recurse -Force
}
$Exe = Join-Path $App 'InternetGuard.exe'
$Action = New-ScheduledTaskAction -Execute $Exe -Argument ('run --data-dir "' + $Data + '"') -WorkingDirectory $App
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $User.Name
$Principal = New-ScheduledTaskPrincipal -UserId $User.Name -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval ([TimeSpan]::FromMinutes(1)) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description 'Local offline network guardian. No model dependency. Auto-auth disabled until verified.' -Force | Out-Null
Write-Host ('Installed: ' + $Exe)
Write-Host 'Launch InternetGuard.exe and finish setup. Auto-auth is disabled by default. No network/proxy settings or credentials were changed by this installer.'
