param([switch]$RemoveData, [switch]$RemoveCredentials)
$ErrorActionPreference = 'Stop'
$Data = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'InternetGuard'))
$App = Join-Path $Data 'app'
if (Get-Process -Name 'InternetGuard','InternetGuard-cli','InternetGuard-Updater' -ErrorAction SilentlyContinue) { throw 'Wait for any update to finish, then exit via the tray so temporary proxy settings can be restored.' }
if (Test-Path -LiteralPath (Join-Path $Data 'proxy-recovery.dpapi')) { throw 'Recovery is pending. Launch the program to restore proxy settings before uninstalling.' }
if ((Read-Host 'Remove Internet Guard startup task and app? Type YES') -ne 'YES') { return }
$TaskName = 'InternetGuard-' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
$Target = if ($RemoveData) { $Data } else { $App }
if (Test-Path -LiteralPath $Target) {
    $Resolved = (Resolve-Path -LiteralPath $Target).Path
    $Expected = [IO.Path]::GetFullPath($Target)
    if ($Resolved -ne $Expected -or ($Expected -ne $Data -and -not $Expected.StartsWith($Data + '\', [StringComparison]::OrdinalIgnoreCase))) { throw 'Unexpected uninstall path; stopped.' }
    if ((Get-Item -LiteralPath $Target -Force).LinkType) { throw 'Refusing to recursively remove a linked directory.' }
    if (Get-ChildItem -LiteralPath $Target -Force -Recurse | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}) { throw 'Linked child directory found; remove links manually before uninstalling.' }
    Remove-Item -LiteralPath $Resolved -Recurse -Force
}
if ($RemoveCredentials) { & cmdkey.exe /delete:InternetGuard/portal }
Write-Host 'Uninstalled. User data and credentials are preserved unless explicitly selected for deletion.'
