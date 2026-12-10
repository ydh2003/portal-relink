import dataclasses

import pytest

from internet_guard.clash import ClashState
from internet_guard.config import Config
from internet_guard.models import AuthCode, Credentials, FormEvidence, NetworkSnapshot, ProbeBatch, ProbeKind, ProbeResult
from internet_guard.recovery import JournalStore, ProxyCoordinator
from internet_guard.system_proxy import SystemProxy


async def no_sleep(_seconds):
    pass


class FakeSystem:
    def __init__(self, flags=3):
        self.state = SystemProxy(flags, "127.0.0.1:7897", "<local>", "")
        self.writes = []
        self.fail_restore = False

    def read(self):
        return self.state

    def set_flags(self, flags):
        if self.fail_restore and flags != 1:
            raise OSError("test_restore_failure")
        self.writes.append(flags)
        self.state = dataclasses.replace(self.state, flags=flags)


class FakeClash:
    def __init__(self, tun=False, available=True):
        self.state = ClashState(available, tun, "rule", "http://127.0.0.1:7897", "fixture-pipe",
                                {"enable": tun, "stack": "gvisor", "auto-route": True})
        self.writes = []

    def read(self):
        return self.state

    def set_tun(self, value, identity):
        if not self.state.available or identity != self.state.identity:
            raise OSError("unavailable")
        self.writes.append(value)
        self.state = dataclasses.replace(self.state, tun_enabled=value, tun={**self.state.tun, "enable": value})


class FakeNetwork:
    def __init__(self):
        self.current = NetworkSnapshot("test-guid", "WLAN", "fixture-wifi", True, "192.168.0.10", "192.168.0.1", (), 15, 15)

    def snapshot(self, _cfg):
        return self.current


class FakeProbes:
    def __init__(self, kinds=None):
        self.kinds = list(kinds or [ProbeKind.FAILURE])
        self.proxy_online = True
        self.calls = 0
        self.discovery_calls = []
        self.discovered = ProbeResult(ProbeKind.CAPTIVE, "trusted_portal_redirect", "http://portal.example/portal/init?sessionId=fixture")

    async def discover_entry(self, snapshot, portal_url=""):
        self.discovery_calls.append(portal_url)
        return self.discovered

    async def check(self, snapshot, proxy=None):
        self.calls += 1
        if proxy:
            kind = ProbeKind.ONLINE if self.proxy_online else ProbeKind.FAILURE
        else:
            kind = self.kinds.pop(0) if len(self.kinds) > 1 else self.kinds[0]
        return ProbeBatch((ProbeResult(kind, "fixture", "http://portal.example/cas-sso/login" if kind == ProbeKind.CAPTIVE else ""),))


class FakeAuth:
    def __init__(self, inspections=None, code=AuthCode.SUBMITTED):
        self.inspections = list(inspections or [FormEvidence(True)])
        self.code = code
        self.submissions = 0

    async def inspect(self, _entry):
        return self.inspections.pop(0) if len(self.inspections) > 1 else self.inspections[0]

    async def authenticate(self, _credentials, _entry):
        self.submissions += 1
        return self.code


class FakeVault:
    def get(self):
        return Credentials("dummy-user", "dummy-password")


@pytest.fixture
def cfg():
    return Config(enabled=True, interface_guid="test-guid", ssid="fixture-wifi", page_verified=True, probes_verified=True,
                  verify_delay=0, failure_threshold=1)


@pytest.fixture
def recovery(tmp_path):
    system, clash = FakeSystem(), FakeClash()
    journal = JournalStore(tmp_path / "journal.json", encrypt=False)
    return ProxyCoordinator(system, clash, journal, no_sleep)
