param([switch]$Archive, [string]$DistPath = 'dist')
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $Python)) { throw 'Create a CPython 3.12 virtual environment in .venv first.' }
Push-Location $Root
try {
    $Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DistPath)
    & $Python -m pip install -r requirements.lock
    if ($LASTEXITCODE) { throw 'Dependency installation failed.' }
    & $Python -m pip install --no-deps -e .
    if ($LASTEXITCODE) { throw 'Project installation failed.' }
    $env:PLAYWRIGHT_BROWSERS_PATH = Join-Path $Root '.cache\browsers'
    & $Python -m playwright install chromium
    if ($LASTEXITCODE) { throw 'Browser download failed.' }
    & $Python -m pytest -q --basetemp '.cache\pytest'
    if ($LASTEXITCODE) { throw 'Tests failed; no release is built.' }
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $Root '.cache\pyinstaller'
    & $Python -m PyInstaller --noconfirm --distpath $Destination InternetGuard.spec
    if ($LASTEXITCODE) { throw 'Packaging failed.' }
    $Out = Join-Path $Destination 'InternetGuard'
    $BrowserOut = Join-Path $Out '_internal\browsers'
    New-Item -ItemType Directory -Path $BrowserOut -Force | Out-Null
    Get-ChildItem -LiteralPath $env:PLAYWRIGHT_BROWSERS_PATH | Where-Object {$_.Name -ne '.links'} | Copy-Item -Destination $BrowserOut -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install.ps1') -Destination $Out
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Uninstall.ps1') -Destination $Out
    Copy-Item -LiteralPath (Join-Path $Root 'README.md') -Destination $Out
    Copy-Item -LiteralPath (Join-Path $Root 'START-HERE.md') -Destination $Out
    Copy-Item -LiteralPath (Join-Path $Root 'CHANGELOG.md') -Destination $Out
    Copy-Item -LiteralPath (Join-Path $Root 'LICENSE') -Destination $Out
    Copy-Item -LiteralPath (Join-Path $Root 'requirements.lock') -Destination $Out
    & (Join-Path $Out 'InternetGuard-cli.exe') smoke --data-dir (Join-Path $Root '.cache\release-smoke') --output (Join-Path $Destination 'smoke-result.json')
    if ($LASTEXITCODE) { throw 'Packaged offline smoke test failed.' }
    if ($Archive) { Compress-Archive -LiteralPath $Out -DestinationPath (Join-Path $Destination 'InternetGuard-Windows-x64.zip') -Force }
} finally { Pop-Location }
