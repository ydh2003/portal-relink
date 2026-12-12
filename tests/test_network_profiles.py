import asyncio
import json
import queue
import time
from dataclasses import asdict, replace

import pytest

from conftest import FakeNetwork
from internet_guard.config import Config, ProbeSpec, encode_config
from internet_guard.discovery import AutoSwitch, Discovery, discover_networks
from internet_guard.models import NetworkSnapshot
from internet_guard.network import EthernetAdapter, EthernetDiagnostics
from internet_guard.profiles import (NetworkBinding, Profiles, ProfileStore, profile_components,
                                     profile_vault)
from internet_guard.srun_guard import QINGSHUIHE_ENTRY, SrunBinding
from test_srun_guard import NativeWired


HOME = NetworkBinding("card", "WLAN", "Home")
CAMPUS = NetworkBinding("card", "WLAN", "Campus")
WIRED = NetworkBinding(NativeWired.guid, "Ethernet", gateway_fingerprint=NativeWired.fingerprint)


class LocalAdapters(NativeWired):
    def __init__(self):
        self.wifi = (replace(FakeNetwork().current, guid=HOME.guid, ssid=HOME.ssid),)
        self.cables = super().ethernet().adapters

    def wifi_connections(self):
        return self.wifi

    def ethernet(self):
        return EthernetDiagnostics(self.cables)


def authorize(profiles):
    config = profiles.config.with_observation(login_form=False)
    return profiles.with_config(config).with_auto_switch(True)


def test_auto_switch_requires_verified_scope_and_explicit_per_network_consent(tmp_path):
    store = ProfileStore(tmp_path)
    plain = Profiles().with_binding(HOME)
    with pytest.raises(ValueError, match="setup_not_verified"):
        plain.with_auto_switch(True)
    saved = authorize(plain).rename(HOME, "家里").with_settings(interval=35).with_binding(CAMPUS)
    store.save_profiles(saved)
    loaded = store.load_profiles()
    assert not loaded.current.auto_switch and loaded.find(HOME).auto_switch
    returned = loaded.with_binding(replace(HOME, alias="新名字"))
    assert returned.current.auto_switch and not returned.config.enabled
    complete = returned.with_config(returned.config.with_observation(login_form=True))
    assert complete.current.auto_switch and complete.config.page_verified and complete.config.probes_verified
    assert not complete.select(authentication="telecom").select(authentication="custom").current.auto_switch
    assert not complete.forget(HOME).with_binding(HOME).current.auto_switch
    for changes in (dict(entry_url="https://changed.fixture"), dict(probes=[ProbeSpec("https://changed.fixture")]),
                    dict(page_verified=False), dict(network_scope="1" * 32)):
        changed = complete.with_config(replace(complete.config, **changes))
        assert not changed.current.auto_switch and not changed.with_config(complete.config).current.auto_switch

    raw = json.loads(store.path.read_text(encoding="utf-8"))
    record = raw["desktop"]["others"][0]
    for value in (None, "wrong", True):
        if value is None:
            record.pop("auto_signature")  # legacy library
        else:
            record["auto_signature"] = value
        store.path.write_text(json.dumps(raw), encoding="utf-8")
        if value is True:
            with pytest.raises(ValueError):
                store.load_profiles()
        else:
            assert not store.load_profiles().find(HOME).auto_switch


def test_automatic_selection_is_not_a_recommendation_or_a_route_race():
    native = LocalAdapters()
    both = discover_networks(native)
    profiles = authorize(Profiles().with_binding(HOME))
    # A manually recommended network cannot override the actual route.
    assert both.automatic(profiles) is None
    profiles = authorize(profiles.with_binding(WIRED, access="wired")).with_binding(HOME, access="wifi")
    assert both.automatic(profiles).binding == WIRED
    assert replace(both, preferred_index=15).automatic(profiles).binding == HOME
    for index in (0, 99):
        assert replace(both, preferred_index=index).automatic(profiles) is None
    active = profiles.with_config(replace(profiles.config, enabled=True))
    assert both.automatic(active) is None
    native.wifi = (NetworkSnapshot(error="wlan_access_denied"),)
    assert discover_networks(native).automatic(active) is None
    native.wifi = ()
    assert discover_networks(native).automatic(active).binding == WIRED
    native.fingerprint = "b" * 64
    assert discover_networks(native).automatic(active) is None


def test_auto_switch_needs_stable_arrival_and_reliable_departure_after_pause():
    native = LocalAdapters()
    native.cables = ()
    home = discover_networks(native)
    profiles = authorize(Profiles().with_binding(HOME)).with_binding(CAMPUS)
    gate = AutoSwitch()
    assert gate.observe(profiles, home, now=1) is None
    assert gate.observe(profiles, home, now=1.1) is None
    assert gate.observe(profiles, Discovery(), now=3) is None
    assert gate.observe(profiles, home, now=7) is None
    assert gate.observe(profiles, home, now=33) is None  # sleep / resume
    assert gate.observe(profiles, home, allowed=False, now=37) is None
    assert gate.observe(profiles, home, now=41) is None
    assert gate.observe(profiles, home, now=45).binding == HOME
    gate.hold(home)
    for second, sample in enumerate((home, Discovery(), home, Discovery(), Discovery(uncertain={"wifi"}),
                                     Discovery(), home, home, Discovery(), Discovery(), home), 12):
        assert gate.observe(profiles, sample, now=second * 4) is None
    assert gate.observe(profiles, home, now=92).binding == HOME


@pytest.mark.parametrize("scenario", ["late_pause", "edited", "network_changed", "revoked", "blocked",
                                      "restore_failed", "conflict", "write_failed"])
async def test_handoff_waits_for_old_guard_and_rechecks_before_commit(monkeypatch, recovery, scenario):
    from unittest.mock import Mock
    from internet_guard.app import DesktopApp
    from internet_guard.guard import Guard
    from internet_guard.models import State
    from internet_guard.security import CredentialVault

    app = DesktopApp.__new__(DesktopApp)
    app.loop = asyncio.get_running_loop()
    app.network = LocalAdapters()
    app.network.cables = ()
    profiles = authorize(authorize(Profiles().with_binding(HOME)).with_binding(CAMPUS))
    app.profiles = profiles.with_config(replace(profiles.config, enabled=True))
    app.config = app.profiles.config
    app.guard = Guard(app.config, None, None, None, recovery, None)
    app.events = queue.Queue()
    app._stopping = False
    app.discovery = discover_networks(app.network)
    app.auto_switch = AutoSwitch()
    now = time.monotonic()
    app.auto_switch.observe(app.profiles, app.discovery, now=now - 4)
    choice = app.auto_switch.observe(app.profiles, app.discovery, now=now)
    app._automatic_allowed = lambda: scenario != "edited"
    app._persist_profiles = Mock(side_effect=OSError())
    app.ui = Mock()
    app.root = Mock()
    reads = []
    monkeypatch.setattr(CredentialVault, "get", lambda v: reads.append((v.target, recovery.system.state.flags)))

    async with app.guard.busy:
        assert await recovery.disable_system()
        task = asyncio.create_task(app._prepare_automatic(app.profiles, choice))
        await asyncio.sleep(0)
        assert recovery.system.writes == [1] and not reads and not task.done()
        if scenario == "network_changed":
            app.network.wifi = ()
        elif scenario == "revoked":
            app.profiles = app.profiles.forget(HOME)
        elif scenario == "blocked":
            app.guard.blocked = "captcha"
        elif scenario == "restore_failed":
            recovery.system.fail_restore = True
        elif scenario == "conflict":
            recovery.system.state = replace(recovery.system.state, server="user-edited")

    if scenario in ("late_pause", "edited", "write_failed"):
        kind, args = await asyncio.to_thread(app.events.get, True, 3)
        assert kind == "auto_ready" and app.guard.busy.locked()
        assert reads == [(profile_vault(profiles.with_binding(HOME).config).target, 3)]
        if scenario == "late_pause":
            app._hold_automatic(pause_current=True)
        app._finish_automatic(*args)
    await asyncio.wait_for(task, 3)
    assert app.events.empty() and app.guard.config.ssid == CAMPUS.ssid and not app.guard.busy.locked()
    assert app._persist_profiles.call_count == int(scenario == "write_failed")
    if scenario == "restore_failed":
        assert app.guard.status.state == State.RESTORE_PENDING and recovery.pending()
    if scenario == "conflict":
        assert app.guard.blocked == "manual_proxy_change_preserved" and recovery.system.state.server == "user-edited"
    if scenario not in ("late_pause", "edited", "write_failed"):
        assert not reads


def test_discovery_prefers_known_network_then_physical_route_and_never_changes_selection():
    native = LocalAdapters()
    result = discover_networks(native)
    assert [item.access for item in result.choices] == ["wired", "wifi"]
    assert result.suggestion(Profiles()).binding == WIRED
    profiles = Profiles().with_binding(HOME).with_binding(CAMPUS)
    assert result.suggestion(profiles).binding == HOME
    assert profiles.binding == CAMPUS and not profiles.config.enabled
    assert result.suggestion(profiles.with_binding(HOME)) is None
    native.active_index = 99  # route via a virtual interface, neither actual adapter
    assert discover_networks(native).suggestion(Profiles()) is None


def test_discovery_handles_multiple_adapters_and_unavailable_identifiers():
    native = LocalAdapters()
    native.cables += (EthernetAdapter("second", "Dock", 44, "link_ready", "192.0.2.8", "192.0.2.1"),
                      EthernetAdapter("wait", "Dock", 45, "waiting_for_gateway", "192.0.2.8", ""))
    native.wifi += (replace(native.wifi[0], guid="second-wifi", alias="USB", index=41),
                    NetworkSnapshot(error="wlan_access_denied"), replace(native.wifi[0], ipv4=""))
    result = discover_networks(native)
    assert {item.index for item in result.choices} == {12, 44, 15, 41}
    assert len({item.binding.key for item in result.choices}) == 4
    assert any("权限" in hint for hint in result.hints)
    native.fingerprint = ""
    native.wifi = ()
    result = discover_networks(native)
    assert not result.choices and any("网关" in hint for hint in result.hints)


@pytest.mark.parametrize("auth", ["custom", "telecom", "srun"])
def test_same_portal_has_per_network_credentials_cookies_and_verification(tmp_path, auth):
    store = ProfileStore(tmp_path)
    profiles = Profiles()
    identities = [HOME, CAMPUS, replace(CAMPUS, guid="usb"), WIRED, replace(WIRED, gateway_fingerprint="b" * 64)]
    targets, paths = set(), set()
    for index, binding in enumerate(identities):
        access = "wifi" if binding.ssid else "wired"
        profiles = profiles.with_binding(binding, access=access).select(authentication=auth)
        cfg = profiles.config
        assert not cfg.enabled and not cfg.setup_ready
        if auth != "srun":
            cfg = replace(cfg, portal_origin="https://same.fixture", entry_url=f"https://same.fixture/site{index}")
        cfg = replace(cfg, probes=[ProbeSpec(f"https://example.test/{index}")])
        cfg = replace(cfg.with_observation(login_form=False), enabled=True)
        profiles = profiles.with_config(cfg).rename(binding, f"站点 {index}")
        targets.add(profile_vault(cfg).target)
        paths.add(profile_components(access, cfg, None, tmp_path)[2].profile)
        store.save_profiles(profiles)
        profiles = store.load_profiles()
        assert profiles.config.enabled and profiles.config.prechecked
        assert not any(c.enabled for p in profiles.others for c in p.configs.values())
    assert len(targets) == len(paths) == len(identities) == len(profiles.saved)
    profiles = profiles.with_settings(interval=67, allow_proxy_adjustment=False)
    for index, binding in enumerate(identities):
        renamed = replace(binding, guid=binding.guid.upper(), alias="new alias")
        profiles = profiles.with_binding(renamed, access="wifi" if binding.ssid else "wired")
        cfg = profiles.config
        assert profiles.current.title == f"站点 {index}" and cfg.authentication == auth
        assert cfg.prechecked and not cfg.enabled and cfg.probes[0].url.endswith(f"/{index}")
        assert cfg.interval == 67 and not cfg.allow_proxy_adjustment
        assert profile_vault(cfg).target in targets and len(profiles.saved) == len(identities)


def test_forget_is_local_and_does_not_reuse_credentials_or_restore_old_approval(tmp_path):
    profiles = Profiles().with_binding(HOME).rename(HOME, "宿舍")
    old = profiles.config.with_observation(login_form=False)
    profiles = profiles.with_config(old).with_binding(CAMPUS).rename(CAMPUS, "图书馆")
    with pytest.raises(ValueError, match="duplicate_network_name"):
        profiles.rename(CAMPUS, "宿舍")
    with pytest.raises(ValueError, match="invalid_network_name"):
        profiles.rename(HOME, "x" * 33)
    profiles = profiles.forget(HOME)
    assert profiles.current.title == "图书馆" and len(profiles.saved) == 1
    profiles = profiles.with_binding(HOME)
    assert not profiles.config.setup_ready and profile_vault(profiles.config).target != profile_vault(old).target
    store = ProfileStore(tmp_path)
    store.save_profiles(profiles.forget(HOME))
    loaded = store.load_profiles()
    assert not loaded.current.bound and not loaded.config.enabled
    assert len(loaded.saved) == 1 and loaded.find(CAMPUS).title == "图书馆"


def test_v018_desktop_migrates_each_provider_to_its_actual_binding_and_backs_up_once(tmp_path):
    def old_config(cfg):
        raw = encode_config(cfg)
        for field in ("network_scope", "precheck_signature", "legacy_vault_origin"):
            raw.pop(field)
        return raw

    custom = Config(interface_guid=HOME.guid, ssid=HOME.ssid, entry_url="https://old.fixture/login",
                    portal_origin="https://old.fixture", interval=24, probes_verified=True, page_verified=True)
    telecom = replace(custom, authentication="telecom", ssid=CAMPUS.ssid, enabled=True)
    srun = SrunBinding(QINGSHUIHE_ENTRY, WIRED.guid, WIRED.gateway_fingerprint).config(enabled=False)
    raw = old_config(custom)
    raw["desktop"] = dict(access="wifi", authentication="telecom", srun=old_config(srun),
                          telecom=old_config(telecom), bindings={"wifi": asdict(CAMPUS), "wired": asdict(WIRED)})
    store = ProfileStore(tmp_path)
    original = json.dumps(raw).encode()
    store.path.write_bytes(original)
    profiles = store.load_profiles()
    assert profiles.config.enabled and profiles.binding == CAMPUS and len(profiles.saved) == 3
    assert profile_vault(profiles.config).target == "InternetGuard/telecom"
    assert store.path.read_bytes() == original
    store.save_profiles(profiles)
    profiles = store.load_profiles().with_binding(HOME)
    assert profiles.config.setup_ready and profiles.config.interval == 24 and not profiles.config.enabled
    assert profile_vault(profiles.config).target == "InternetGuard/portal"
    profiles = profiles.select(access="wired")
    assert profiles.authentication == "srun" and profiles.config.setup_ready
    assert profile_vault(profiles.config).target == profile_vault(srun).target
    store.save_profiles(profiles)
    assert (tmp_path / "config.before-networks.json").read_bytes() == original


@pytest.mark.parametrize("corruption", ["enabled", "duplicate", "mismatch", "credential_scope", "future"])
def test_broken_archive_never_activates_or_aliases_a_network(tmp_path, corruption):
    store = ProfileStore(tmp_path)
    profiles = Profiles().with_binding(HOME)
    profiles = profiles.with_config(profiles.config.with_observation(login_form=False)).with_binding(CAMPUS)
    store.save_profiles(profiles)
    raw = json.loads(store.path.read_text(encoding="utf-8"))
    desktop = raw["desktop"]
    archived = desktop["others"][0]
    if corruption == "enabled":
        archived["custom"]["enabled"] = True
    elif corruption == "duplicate":
        desktop["others"].append(archived)
    elif corruption == "credential_scope":
        archived["custom"]["network_scope"] = raw["network_scope"]
    elif corruption == "mismatch":
        archived["binding"]["ssid"] = "changed"
    else:
        desktop["version"] = 99
    store.path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError):
        store.load_profiles()
    before = store.path.read_bytes()
    with pytest.raises(OSError):
        store.save_profiles(Profiles())
    assert store.path.read_bytes() == before


@pytest.mark.parametrize("access", ["wired", "wifi"])
@pytest.mark.parametrize("auth", ["telecom", "srun", "custom"])
def test_cli_uses_active_desktop_network_without_mutating_profiles(tmp_path, monkeypatch, access, auth):
    from internet_guard import __main__ as cli, clash, network, system_proxy, probes, srun
    from internet_guard.models import ProbeBatch, ProbeResult, ProbeKind
    from conftest import FakeClash, FakeSystem

    native = LocalAdapters()
    native.snapshot = lambda cfg: native.wifi[0]
    monkeypatch.setattr(network, "WindowsNetwork", lambda: native)
    monkeypatch.setattr(system_proxy, "WinInetProxy", FakeSystem)
    monkeypatch.setattr(clash, "ClashClient", lambda _: FakeClash())
    profiles = Profiles().with_binding(CAMPUS).with_binding(WIRED if access == "wired" else HOME, access=access)
    profiles = profiles.select(authentication=auth)
    store = ProfileStore(tmp_path)
    store.save_profiles(profiles)
    before = store.path.read_bytes()
    report = tmp_path / "out.json"
    options = ["--data-dir", str(tmp_path), "--output", str(report)]
    assert cli.main(["diagnose", *options]) == 0
    details = json.loads(report.read_text(encoding="utf-8"))
    assert details["network"]["guid"] == profiles.binding.guid and details["saved_networks"] == 2
    assert details["authentication"] == auth and details["access"] == access
    calls = []

    async def online(self, snapshot):
        calls.append((self.config.authentication, snapshot.guid))
        return ProbeBatch((ProbeResult(ProbeKind.ONLINE),))

    async def captured(entry, net, *, binding):
        calls.append((binding.authentication, net.snapshot(binding).guid))
        return srun.SrunEvidence(srun.SessionStatus.AUTHENTICATED)

    monkeypatch.setattr(probes.Connectivity, "check", online)
    monkeypatch.setattr(srun, "capture_page", captured)
    assert cli.main(["inspect", *options]) == 0
    assert calls == [(auth, profiles.binding.guid)]
    assert store.path.read_bytes() == before
    assert not json.loads(report.read_text(encoding="utf-8"))["credentials_submitted"]
