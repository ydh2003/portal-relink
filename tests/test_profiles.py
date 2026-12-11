import json
from dataclasses import replace

import pytest

from internet_guard.auth import BrowserAuthenticator
from internet_guard.config import Config, ConfigStore, shared_settings
from internet_guard.models import AuthCode, FormEvidence, ProbeBatch, ProbeKind, ProbeResult
from internet_guard.network import BoundWiredNetwork
from internet_guard.profiles import (NetworkBinding, Profiles, ProfileStore, profile_components, profile_vault)
from internet_guard.security import CredentialVault
from internet_guard.srun import SessionStatus, SrunAuthenticator, SrunEvidence, capture_page
from internet_guard.srun_guard import QINGSHUIHE_ENTRY, SrunBinding

from conftest import FakeNetwork
from test_srun_guard import NativeWired


@pytest.mark.parametrize("access", ["wired", "wifi"])
@pytest.mark.parametrize("authentication", ["srun", "telecom", "custom"])
async def test_profile_runs_on_selected_binding_with_shared_settings(tmp_path, access, authentication):
    native = NativeWired() if access == "wired" else FakeNetwork()
    binding = (NetworkBinding(native.guid, "Ethernet", gateway_fingerprint=native.fingerprint)
               if access == "wired" else NetworkBinding(native.current.guid, "WLAN", native.current.ssid))
    profiles = Profiles().select(access=access, authentication=authentication).with_binding(binding)
    settings = dict(interval=22, failure_threshold=5, auth_timeout=88, allow_proxy_adjustment=False,
                    clash_config_path=str(tmp_path / "clash.yaml"))
    profiles = profiles.with_settings(**settings)
    cfg = replace(profiles.config, enabled=True, page_verified=True, probes_verified=True)
    if authentication != "srun":
        cfg = replace(cfg, portal_origin="https://portal.fixture", entry_url="https://portal.fixture/login")
    store = ProfileStore(tmp_path)
    store.save_profiles(profiles.with_config(cfg))
    reloaded = store.load_profiles()
    cfg = reloaded.config
    network, probes, browser = profile_components(reloaded.access, cfg, native, tmp_path)
    snapshot = network.snapshot(cfg)
    assert cfg.enabled and cfg.target(snapshot)
    assert isinstance(network, BoundWiredNetwork) if access == "wired" else network is native
    assert type(browser) is (SrunAuthenticator if authentication == "srun" else BrowserAuthenticator)
    assert probes.config is browser.config is cfg
    assert shared_settings(cfg) == settings
    if access == "wired":
        assert not cfg.target(replace(snapshot, gateway_fingerprint="b" * 64))
    else:
        assert not cfg.target(replace(snapshot, ssid="other-wifi"))
    if authentication == "srun":
        result = await probes.discover_entry(snapshot)
        assert result.kind == ProbeKind.CAPTIVE and result.portal_url == QINGSHUIHE_ENTRY


def test_legacy_config_and_srun_binding_keep_credentials_and_approvals(tmp_path):
    legacy_cfg = Config(enabled=True, page_verified=True, probes_verified=True, interface_guid="wifi-guid", ssid="Wi-Fi",
                        interval=37, allow_proxy_adjustment=False)
    ConfigStore(tmp_path).save(legacy_cfg)
    legacy_srun = SrunBinding(QINGSHUIHE_ENTRY, NativeWired.guid, NativeWired.fingerprint, selected=True)
    legacy_srun.save(tmp_path)
    store = ProfileStore(tmp_path)
    migrated = store.load_profiles()
    assert migrated.access == "wifi" and migrated.config.enabled
    assert profile_vault(migrated.config).target == CredentialVault.target
    store.save_profiles(migrated.select(access="wired", authentication="srun"))
    srun = store.load_profiles().config
    assert srun.page_verified and srun.probes_verified and not srun.enabled
    assert profile_vault(srun).target == legacy_srun.credential_vault().target
    assert srun.interval == 37 and not srun.allow_proxy_adjustment
    assert SrunBinding.load(tmp_path) == legacy_srun


def test_wifi_authentication_switches_use_separate_credential_targets_and_signatures(tmp_path):
    profiles = Profiles().with_binding(NetworkBinding("wifi-guid", "WLAN", "Wi-Fi"))
    store = ProfileStore(tmp_path)
    targets = []
    for authentication in ("srun", "telecom", "custom"):
        profiles = profiles.select(authentication=authentication)
        assert not profiles.config.page_verified
        targets.append(profile_vault(profiles.config).target)
        profiles = profiles.with_config(replace(profiles.config, page_verified=True, probes_verified=True))
    assert len(set(targets)) == 3
    store.save_profiles(profiles.select(authentication="telecom"))
    data = json.loads(store.path.read_text(encoding="utf-8"))
    data["desktop"]["telecom"]["submit_selector"] = "button#changed"
    store.path.write_text(json.dumps(data), encoding="utf-8")
    loaded = store.load_profiles()
    assert not loaded.config.page_verified and not loaded.config.enabled
    assert loaded.select(authentication="custom").config.page_verified
    assert not loaded.with_binding(NetworkBinding("wifi-guid", "WLAN", "another Wi-Fi")).config.probes_verified


async def test_srun_read_only_check_requires_bound_wifi_route(monkeypatch):
    from internet_guard import srun

    network = FakeNetwork()
    binding = NetworkBinding(network.current.guid, network.current.alias, network.current.ssid)
    profiles = Profiles().select(authentication="srun").with_binding(binding)
    visited = []

    async def inspect(browser, entry, include_structure):
        visited.append((entry, include_structure))
        return SrunEvidence(SessionStatus.LOGIN_REQUIRED)

    monkeypatch.setattr(srun, "_inspect_page", inspect)
    assert (await capture_page(QINGSHUIHE_ENTRY, network, binding=profiles.config)).status == SessionStatus.LOGIN_REQUIRED
    network.current = replace(network.current, route_index=12)
    assert (await capture_page(QINGSHUIHE_ENTRY, network, binding=profiles.config)).status == SessionStatus.ROUTE_NOT_CONFIRMED
    assert visited == [(QINGSHUIHE_ENTRY, True)]


@pytest.mark.parametrize("authentication", ["telecom", "custom"])
async def test_wired_web_verification_retains_fresh_entry_and_gateway_checks(tmp_path, monkeypatch, authentication):
    from internet_guard.entry import inspect_current_login

    native = NativeWired()
    profiles = Profiles().select(access="wired", authentication=authentication).with_binding(
        NetworkBinding(native.guid, "Ethernet", gateway_fingerprint=native.fingerprint))
    cfg = replace(profiles.config, portal_origin="https://portal.fixture", entry_url="https://portal.fixture/login")
    network, probes, browser = profile_components("wired", cfg, native, tmp_path)
    fresh = "https://portal.fixture/entry?execution=one-time"
    opened = []

    async def check(snapshot):
        return ProbeBatch((ProbeResult(ProbeKind.CAPTIVE, portal_url=fresh),))

    async def discover(snapshot, portal_url):
        return ProbeResult(ProbeKind.CAPTIVE, portal_url=portal_url)

    async def inspect(entry):
        opened.append(entry)
        return FormEvidence(True, AuthCode.READY)

    monkeypatch.setattr(probes, "check", check)
    monkeypatch.setattr(probes, "discover_entry", discover)
    monkeypatch.setattr(browser, "inspect", inspect)
    assert (await inspect_current_login(cfg, network, probes, browser)).ready
    native.fingerprint = "b" * 64
    assert (await inspect_current_login(cfg, network, probes, browser)).detail == "network_identity_not_confirmed"
    assert opened == [fresh]
