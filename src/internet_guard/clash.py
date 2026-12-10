"""Local Mihomo API only. Never opens a remote controller or modifies profiles."""
import http.client
import ctypes
import io
import json
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml


@dataclass(frozen=True)
class ClashState:
    available: bool = False
    tun_enabled: bool = False
    mode: str = ""
    proxy_url: str = ""
    identity: str = ""
    tun: dict = field(default_factory=dict, repr=False)


class PipeStream(io.RawIOBase):
    """Overlapped pipe I/O: a stalled local API cannot hang restoration forever."""
    def __init__(self, name, timeout):
        import win32file
        import win32con
        self.file = win32file
        self.deadline = time.monotonic() + timeout
        self.handle = win32file.CreateFile(name, win32con.GENERIC_READ | win32con.GENERIC_WRITE,
            0, None, win32con.OPEN_EXISTING, win32con.FILE_FLAG_OVERLAPPED, None)

    def readable(self):
        return True

    def _operate(self, size=None, data=None):
        import pywintypes
        import win32event
        overlap = pywintypes.OVERLAPPED()
        overlap.hEvent = win32event.CreateEvent(None, True, False, None)
        try:
            if data is None:
                code, buffer = self.file.ReadFile(self.handle, size, overlap)
            else:
                code, _ = self.file.WriteFile(self.handle, data, overlap)
                buffer = b""
            if code == 997:
                remaining = max(0, int((self.deadline - time.monotonic()) * 1000))
                if win32event.WaitForSingleObject(overlap.hEvent, remaining) != win32event.WAIT_OBJECT_0:
                    self.file.CancelIoEx(self.handle, overlap)
                    try:
                        self.file.GetOverlappedResult(self.handle, overlap, True)
                    except pywintypes.error:
                        pass
                    raise TimeoutError("clash_pipe_timeout")
            count = self.file.GetOverlappedResult(self.handle, overlap, True)
            return bytes(buffer[:count]) if data is None else count
        except pywintypes.error as exc:
            if data is None and exc.winerror in (109, 232):
                return b""
            raise OSError("clash_pipe_unavailable") from None
        finally:
            overlap.hEvent.Close()

    def readinto(self, target):
        data = self._operate(size=len(target))
        target[:len(data)] = data
        return len(data)

    def write_request(self, data):
        offset = 0
        while offset < len(data):
            count = self._operate(data=data[offset:])
            if not count:
                raise OSError("clash_pipe_write_failed")
            offset += count

    def close(self):
        if not self.closed:
            self.handle.Close()
        super().close()


class ClashClient:
    def __init__(self, config_path="", timeout=5):
        self.config_path = Path(config_path) if config_path else (
            Path(os.environ.get("APPDATA", "")) / "io.github.clash-verge-rev.clash-verge-rev" / "clash-verge.yaml")
        self.timeout = timeout

    def _controller(self):
        raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8-sig")) or {}
        secret = raw.get("secret", "")
        if not isinstance(secret, str) or "\r" in secret or "\n" in secret:
            raise ValueError("invalid_clash_secret")
        pipe = raw.get("external-controller-pipe")
        if isinstance(pipe, str) and pipe.startswith("\\\\.\\pipe\\") and len(pipe) < 200:
            return "pipe", pipe, secret
        endpoint = raw.get("external-controller", "")
        parsed = urlsplit("http://" + endpoint) if isinstance(endpoint, str) else None
        if parsed and not parsed.username and not parsed.password and not parsed.path and parsed.hostname in ("127.0.0.1", "localhost", "::1") and parsed.port:
            return "http", "http://" + endpoint, secret
        raise ValueError("local_clash_controller_not_configured")

    def _request(self, method, route, body=None):
        kind, endpoint, secret = self._controller()
        auth = {"Authorization": "Bearer " + secret} if secret else {}
        if kind == "http":
            with httpx.Client(trust_env=False, timeout=self.timeout, follow_redirects=False) as client:
                result = client.request(method, endpoint + route, headers=auth, json=body)
                result.raise_for_status()
                return result.json() if result.content else {}
        encoded = json.dumps(body).encode("utf-8") if body is not None else b""
        headers = {"Host": "localhost", "Connection": "close", **auth}
        if body is not None:
            headers.update({"Content-Type": "application/json", "Content-Length": str(len(encoded))})
        payload = (f"{method} {route} HTTP/1.1\r\n" +
                   "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n").encode("ascii") + encoded
        with PipeStream(endpoint, self.timeout) as stream:
            stream.write_request(payload)
            reader = io.BufferedReader(stream)
            sock = type("PipeSocket", (), {"makefile": lambda _self, *_args: reader})()
            response = http.client.HTTPResponse(sock)
            response.begin()
            raw = response.read(262145)
            if len(raw) > 262144 or response.status not in (200, 204):
                raise OSError("clash_api_rejected")
            return json.loads(raw) if raw else {}

    def _instance(self, kind, endpoint):
        """Identify the actual controller process, including its creation time.

        The same pipe/port can be reused after a Clash restart. Configuration
        paths alone cannot safely identify the owner of a restoration record.
        A denied process query disables TUN mutation, never triggers elevation.
        """
        if sys.platform != "win32":
            return ""
        from ctypes import wintypes as w
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        pid = w.DWORD()
        try:
            if kind == "pipe":
                kernel.GetNamedPipeServerProcessId.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
                with PipeStream(endpoint, self.timeout) as stream:
                    if not kernel.GetNamedPipeServerProcessId(int(stream.handle), ctypes.byref(pid)):
                        return ""
            else:
                parsed = urlsplit(endpoint)
                family = socket.AF_INET6 if parsed.hostname == "::1" else socket.AF_INET
                api = ctypes.WinDLL("iphlpapi", use_last_error=True)
                size = w.DWORD()
                api.GetExtendedTcpTable(None, ctypes.byref(size), False, family, 3, 0)
                buffer = ctypes.create_string_buffer(size.value)
                if api.GetExtendedTcpTable(buffer, ctypes.byref(size), False, family, 3, 0):
                    return ""
                raw = buffer.raw
                count = struct.unpack_from("<I", raw)[0]
                row_size, port_offset, pid_offset = (56, 20, 52) if family == socket.AF_INET6 else (24, 8, 20)
                owners = set()
                for i in range(count):
                    offset = 4 + i * row_size
                    port = socket.ntohs(struct.unpack_from("<I", raw, offset + port_offset)[0] & 0xffff)
                    local = raw[offset:offset + 16] if family == socket.AF_INET6 else raw[offset + 4:offset + 8]
                    expected = socket.inet_pton(family, "::1" if family == socket.AF_INET6 else "127.0.0.1")
                    wildcard = bytes(16 if family == socket.AF_INET6 else 4)
                    if port == parsed.port and local in (expected, wildcard):
                        owners.add(struct.unpack_from("<I", raw, offset + pid_offset)[0])
                if len(owners) != 1:
                    return ""
                pid.value = owners.pop()
            kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
            kernel.OpenProcess.restype = w.HANDLE
            kernel.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
            kernel.CloseHandle.argtypes = [w.HANDLE]
            handle = kernel.OpenProcess(0x1000, False, pid.value)  # QUERY_LIMITED_INFORMATION
            if not handle:
                return ""
            try:
                times = [w.FILETIME() for _ in range(4)]
                if not kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
                    return ""
                created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
                return f"{pid.value}:{created}"
            finally:
                kernel.CloseHandle(handle)
        except Exception:
            return ""

    def read(self):
        try:
            kind, endpoint, _ = self._controller()
            instance = self._instance(kind, endpoint)
            data = self._request("GET", "/configs")
            tun = data.get("tun")
            if not isinstance(tun, dict) or not isinstance(tun.get("enable"), bool):
                return ClashState()
            after_kind, after_endpoint, _ = self._controller()
            if (kind, endpoint) != (after_kind, after_endpoint):
                return ClashState()
            after_instance = self._instance(kind, endpoint)
            if instance != after_instance:
                return ClashState()
            port = data.get("mixed-port")
            proxy = f"http://127.0.0.1:{port}" if isinstance(port, int) and 1 <= port <= 65535 else ""
            identity = (str(self.config_path.resolve()) + "|" + kind + "|" + endpoint
                        + "|instance=" + instance) if instance else ""
            return ClashState(True, tun["enable"], data.get("mode", ""), proxy, identity, tun)
        except Exception:
            return ClashState()

    def set_tun(self, enabled, expected_identity):
        state = self.read()
        if not expected_identity or not state.available or state.identity != expected_identity:
            raise OSError("clash_controller_changed")
        # Retain all existing TUN fields; never send an abbreviated replacement config.
        desired = {**state.tun, "enable": enabled}
        self._request("PATCH", "/configs", {"tun": desired})
        after = self.read()
        if not after.available or after.identity != expected_identity or after.tun_enabled != enabled:
            raise OSError("clash_tun_change_failed")
        if any(after.tun.get(k) != v for k, v in state.tun.items() if k != "enable"):
            raise OSError("clash_tun_fields_changed")
