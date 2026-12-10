# Build on Windows using the project venv; no user captures/configs are collected.
from pathlib import Path
from PyInstaller.utils.hooks import collect_all

root = Path(SPECPATH)
play_data, play_bins, play_hidden = collect_all('playwright')
# Browser assets are copied by build.ps1 after collection. This keeps the Python
# build independent of the (large) download; release smoke validates completeness.
a = Analysis([str(root / 'launcher.py')], pathex=[str(root / 'src')],
    binaries=play_bins, datas=play_data,
    hiddenimports=play_hidden + ['pystray._win32', 'win32cred', 'win32timezone', 'win32crypt', 'win32security',
        'win32file', 'win32event', 'win32api', 'pywintypes', 'ntsecuritycon'],
    hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=['pytest'], noarchive=False)
pyz = PYZ(a.pure)
gui = EXE(pyz, a.scripts, [], exclude_binaries=True, name='InternetGuard',
    debug=False, bootloader_ignore_signals=False, strip=False, upx=False, console=False)
cli = EXE(pyz, a.scripts, [], exclude_binaries=True, name='InternetGuard-cli',
    debug=False, bootloader_ignore_signals=False, strip=False, upx=False, console=True)
worker = Analysis([str(root / 'update_launcher.py')], pathex=[str(root / 'src')], excludes=['pytest'])
updater = EXE(PYZ(worker.pure), worker.scripts, worker.binaries, worker.datas,
    name='InternetGuard-Updater', debug=False, strip=False, upx=False, console=False)
bundle = COLLECT(gui, cli, updater, a.binaries, a.datas, strip=False, upx=False, name='InternetGuard')
