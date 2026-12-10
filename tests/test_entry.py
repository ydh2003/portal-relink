import asyncio
import dataclasses

import httpx
import pytest

from conftest import FakeAuth, FakeNetwork, FakeProbes
from internet_guard.config import Config, ProbeSpec
from internet_guard.entry import inspect_current_login
from internet_guard.models import AuthCode, FormEvidence, ProbeKind, ProbeResult
from internet_guard.probes import Connectivity, WINDOWS_REDIRECT


async def resolver(_host):
    return ["1.2.3.4"]


def config():
    return Config(interface_guid="test-guid", ssid="fixture-wifi")


async def test_windows_bootstrap_captures_first_portal_without_following():
    cfg = config()
    seen = []
    target = cfg.portal_origin + "/portal/init?sessionId=PRIVATE-FRESH"
    def handle(request):
        seen.append(request)
        return httpx.Response(302, headers={"Location": target})
    probe = Connectivity(cfg, lambda: httpx.MockTransport(handle), resolver)
    result = await probe.discover_entry(FakeNetwork().current)
    assert result.portal_url == target and result.kind == ProbeKind.CAPTIVE
    assert [str(r.url) for r in seen] == [WINDOWS_REDIRECT]
    assert seen[0].method == "GET" and not seen[0].content
    assert "authorization" not in seen[0].headers and "cookie" not in seen[0].headers
    assert "PRIVATE-FRESH" not in repr(result)


async def test_discovery_never_uses_saved_tail_or_old_session():
    cfg = config()
    cfg.entry_url = cfg.portal_origin + "/portal/entry/pc/authenticate"
    seen = []
    def handle(request):
        seen.append(str(request.url))
        return httpx.Response(200, text="Microsoft Connect Test")
    probe = Connectivity(cfg, lambda: httpx.MockTransport(handle), resolver)
    result = await probe.discover_entry(FakeNetwork().current)
    assert not result.portal_url
    assert cfg.entry_url not in seen
    assert result.reason == "fresh_entry_unavailable"


@pytest.mark.parametrize("target", ["http://evil.example/login", "http://portal.example.evil.example/",
                                     "http://user:pass@portal.example/", "http://portal.example:8080/login"])
async def test_bootstrap_untrusted_redirect_not_followed_or_overridden(target):
    cfg = config()
    seen = []
    def handle(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": target})
    probe = Connectivity(cfg, lambda: httpx.MockTransport(handle), resolver)
    result = await probe.discover_entry(FakeNetwork().current, portal_url=cfg.entry_url)
    assert not result.portal_url and result.reason == "unexpected_redirect"
    assert seen == [WINDOWS_REDIRECT]


async def test_fresh_probe_redirect_fallback_when_bootstrap_times_out():
    cfg = config()
    def handle(_request):
        raise httpx.ConnectTimeout("PRIVATE-DO-NOT-LOG")
    probe = Connectivity(cfg, lambda: httpx.MockTransport(handle), resolver)
    target = cfg.portal_origin + "/portal/init?sessionId=current-round"
    assert (await probe.discover_entry(FakeNetwork().current, portal_url=target)).portal_url == target


async def test_http_probe_fallback_is_direct_despite_environment_proxy(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    cfg = config()
    target = cfg.portal_origin + "/portal/init?sessionId=new"
    seen = []
    def handle(request):
        seen.append(str(request.url))
        return httpx.Response(200, text="other") if str(request.url) == WINDOWS_REDIRECT else httpx.Response(302, headers={"Location": target})
    probe = Connectivity(cfg, lambda: httpx.MockTransport(handle), resolver)
    assert (await probe.discover_entry(FakeNetwork().current)).portal_url == target
    assert seen == [WINDOWS_REDIRECT, cfg.probes[0].url]


async def test_page_check_online_does_not_open_browser_or_approve():
    auth = FakeAuth()
    async def forbidden(_entry):
        raise AssertionError("browser must not open when online")
    auth.inspect = forbidden
    probes = FakeProbes([ProbeKind.ONLINE])
    result = await inspect_current_login(config(), FakeNetwork(), probes, auth)
    assert result.detail == "already_online" and not result.ready
    assert not probes.discovery_calls


@pytest.mark.parametrize("change", [{"ssid": "other"}, {"connected": False}, {"ipv4": ""}, {"route_index": 38}])
async def test_page_check_wrong_network_or_route_no_requests(change):
    network = FakeNetwork()
    network.current = dataclasses.replace(network.current, **change)
    probes = FakeProbes()
    result = await inspect_current_login(config(), network, probes, FakeAuth())
    assert not result.ready and probes.calls == 0 and not probes.discovery_calls


async def test_page_check_no_fresh_entry_never_uses_saved_address():
    probes = FakeProbes()
    probes.discovered = ProbeResult(ProbeKind.FAILURE, "fresh_entry_unavailable")
    auth = FakeAuth()
    async def forbidden(_entry):
        raise AssertionError("saved entry must not be opened")
    auth.inspect = forbidden
    result = await inspect_current_login(config(), FakeNetwork(), probes, auth)
    assert result.code == AuthCode.UNREACHABLE and result.detail == "fresh_entry_unavailable"


async def test_page_check_cancelled_on_network_change():
    network, probes, auth = FakeNetwork(), FakeProbes(), FakeAuth()
    cancelled = asyncio.Event()
    async def switching(_entry):
        network.current = dataclasses.replace(network.current, ipv4="192.168.0.20")
        try:
            await asyncio.sleep(10)
        finally:
            cancelled.set()
    auth.inspect = switching
    result = await inspect_current_login(config(), network, probes, auth)
    assert result.detail == "network_changed" and not result.ready and cancelled.is_set()


async def test_page_check_uses_dynamic_entry_and_safe_report_metadata():
    network, probes, auth = FakeNetwork(), FakeProbes(), FakeAuth([FormEvidence(True, AuthCode.READY)])
    calls = []
    async def inspect(entry):
        calls.append(entry)
        return FormEvidence(True, AuthCode.READY)
    auth.inspect = inspect
    result = await inspect_current_login(config(), network, probes, auth)
    assert calls == [probes.discovered.portal_url]
    assert result.ready and result.entry_source == "network_redirect"
    from internet_guard.reports import make_report
    report = make_report(result)
    assert report["entry_source"] == "network_redirect" and "sessionId" not in str(report)


def test_windows_url_is_not_credential_origin_or_config_entry():
    cfg = config()
    cfg.entry_url = WINDOWS_REDIRECT
    with pytest.raises(ValueError, match="invalid_portal_configuration"):
        cfg.validate()
