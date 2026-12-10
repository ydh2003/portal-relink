"""Regression coverage for Pywin32 imports invisible to static packagers."""
import ast
from pathlib import Path
import subprocess
import sys

import pytest


def test_packager_explicitly_collects_native_timezone_dependency():
    spec = Path(__file__).resolve().parents[1] / "InternetGuard.spec"
    tree = ast.parse(spec.read_text(encoding="utf-8"))
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Analysis":
            for keyword in node.keywords:
                if keyword.arg == "hiddenimports":
                    imports.extend(item.value for item in ast.walk(keyword.value)
                                   if isinstance(item, ast.Constant) and isinstance(item.value, str))
    assert "win32timezone" in imports


@pytest.mark.skipif(sys.platform != "win32", reason="native FILETIME conversion is Windows-only")
def test_missing_timezone_breaks_native_conversion_in_fresh_process():
    # A fresh process avoids cached C++ timezone objects from earlier tests.
    # Read only this test file's metadata, never the Windows credential store.
    code = """
import sys, importlib.abc, win32file
class BlockTimezone(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'win32timezone':
            raise ModuleNotFoundError('simulated missing module', name=fullname)
sys.modules.pop('win32timezone', None)
sys.meta_path.insert(0, BlockTimezone())
try:
    win32file.FindFilesW(sys.argv[1])
except ModuleNotFoundError as exc:
    if exc.name == 'win32timezone':
        print('expected_native_dependency_failure')
    else:
        raise
else:
    raise RuntimeError('missing dependency was not exercised')
"""
    result = subprocess.run([sys.executable, "-c", code, str(Path(__file__).resolve())],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "expected_native_dependency_failure"
