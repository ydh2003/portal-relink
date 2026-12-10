import ctypes as c
from ctypes import wintypes as w
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class SystemProxy:
    flags: int
    server: str = ""
    bypass: str = ""
    pac: str = ""

    @property
    def active(self):
        return bool(self.flags & (2 | 4 | 8))

    def serializable(self):
        return asdict(self)


class Value(c.Union):
    _fields_ = [("number", w.DWORD), ("string", c.c_void_p), ("filetime", w.FILETIME)]


class Option(c.Structure):
    _fields_ = [("option", w.DWORD), ("value", Value)]


class OptionList(c.Structure):
    _fields_ = [("size", w.DWORD), ("connection", w.LPWSTR), ("count", w.DWORD),
                ("error", w.DWORD), ("options", c.POINTER(Option))]


class WinInetProxy:
    def __init__(self):
        self.api = c.WinDLL("wininet", use_last_error=True)
        self.kernel = c.WinDLL("kernel32", use_last_error=True)
        self.kernel.GlobalFree.argtypes = [c.c_void_p]
        self.api.InternetQueryOptionW.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, c.POINTER(w.DWORD)]
        self.api.InternetSetOptionW.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, w.DWORD]

    def read(self):
        options = (Option * 4)()
        for i, key in enumerate((1, 2, 3, 4)):
            options[i].option = key
        listing = OptionList(c.sizeof(OptionList), None, 4, 0, options)
        size = w.DWORD(c.sizeof(listing))
        if not self.api.InternetQueryOptionW(None, 75, c.byref(listing), c.byref(size)):
            raise OSError("proxy_read_failed")
        strings = []
        try:
            for opt in options[1:]:
                strings.append(c.wstring_at(opt.value.string) if opt.value.string else "")
            return SystemProxy(options[0].value.number, *strings)
        finally:
            for opt in options[1:]:
                if opt.value.string:
                    self.kernel.GlobalFree(opt.value.string)

    def set_flags(self, flags):
        # Only change flags. Never rewrite server/PAC/bypass values owned by the user.
        options = (Option * 1)()
        options[0].option = 1
        options[0].value.number = flags
        listing = OptionList(c.sizeof(OptionList), None, 1, 0, options)
        if not self.api.InternetSetOptionW(None, 75, c.byref(listing), c.sizeof(listing)):
            raise OSError("proxy_write_failed")
        self.api.InternetSetOptionW(None, 39, None, 0)
        self.api.InternetSetOptionW(None, 37, None, 0)
