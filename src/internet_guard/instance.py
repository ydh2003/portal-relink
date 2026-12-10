import ctypes
import hashlib
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def instance_lock():
    """Exclude competing operations on the current Windows user's network state."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p)
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    name = "Local\\InternetGuard-" + hashlib.sha256(str(Path.home()).lower().encode()).hexdigest()[:20]
    ctypes.set_last_error(0)
    handle = kernel.CreateMutexW(None, False, name)
    already_exists = ctypes.get_last_error() == 183
    try:
        yield bool(handle) and not already_exists
    finally:
        if handle:
            kernel.CloseHandle(handle)


def wait_for_exit(pid):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = (ctypes.c_void_p, ctypes.c_ulong)
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return ctypes.get_last_error() == 87  # PID no longer exists
    try:
        return kernel.WaitForSingleObject(handle, 90000) == 0
    finally:
        kernel.CloseHandle(handle)
