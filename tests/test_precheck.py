from dataclasses import replace

import pytest

from conftest import FakeAuth, FakeNetwork, FakeProbes, FakeVault, no_sleep
from internet_guard.config import Config, ProbeSpec, decode_config, encode_config
from internet_guard.guard import Guard
from internet_guard.models import AuthCode, FormEvidence, ProbeKind, ProbeResult, State
from internet_guard.profiles import NetworkBinding, ProfileStore, Profiles, profile_vault


@pytest.mark.parametrize("login_form", [True, False])
def test_either_half_allows_setup_but_repeating_it_never_approves_both(tmp_path, login_form):
    profiles = Profiles().with_binding(NetworkBinding("wifi-guid", "WLAN", "campus"))
    checked = profiles.config.with_observation(login_form=login_form)
    store = ProfileStore(tmp_path)
    store.save_profiles(profiles.with_config(replace(checked, enabled=True)))
    loaded = store.load_profiles()
    cfg = loaded.config
    assert cfg.enabled and cfg.setup_ready and cfg.prechecked
    assert cfg.page_verified == login_form and not cfg.probes_verified
    assert cfg.with_observation(login_form=login_form).prechecked
    assert not loaded.with_binding(NetworkBinding("wifi-guid", "WLAN", "other")).config.setup_ready
    assert loaded.with_settings(interval=35).config.prechecked
    full = cfg.with_observation(login_form=not login_form)
    assert full.enabled and full.page_verified and full.probes_verified and not full.prechecked
    assert full.with_observation(login_form=False).page_verified


@pytest.mark.parametrize("change", [
    {"interface_guid": "different"}, {"ssid": "another"}, {"gateway_fingerprint": "changed"},
    {"authentication": "telecom"}, {"entry_url": "http://portal.example/start"},
    {"auth_path": "/other"}, {"username_selector": "input#other"},
    {"probes": [ProbeSpec("https://different.example/")]},
])
def test_precheck_never_crosses_network_site_or_rule_changes(change):
    pending = Config(enabled=True, interface_guid="a", ssid="wifi").with_observation(login_form=False)
    modified = replace(pending, **change)
    assert not modified.setup_ready
    with pytest.raises(ValueError, match="setup_not_verified"):
        modified.validate()
    raw = encode_config(replace(modified, enabled=False))
    raw["enabled"] = True
    loaded = decode_config(raw)
    assert not loaded.enabled and not loaded.precheck_signature


@pytest.mark.parametrize("provider", ["custom", "telecom"])
def test_new_portal_cannot_silently_reuse_legacy_site_credentials(provider):
    old = Config(authentication=provider, portal_origin="https://old.fixture", entry_url="https://old.fixture/")
    raw = encode_config(old)
    raw.pop("legacy_vault_origin")
    raw.pop("precheck_signature")
    migrated = decode_config(raw)
    original = profile_vault(migrated).target
    assert original == ("InternetGuard/portal" if provider == "custom" else "InternetGuard/telecom")
    other = replace(migrated, portal_origin="https://new.fixture", entry_url="https://new.fixture/")
    assert profile_vault(other).target != original
    assert profile_vault(decode_config(encode_config(other))).target == profile_vault(other).target
    assert profile_vault(replace(other, portal_origin="http://new.fixture")).target != profile_vault(other).target


def pending_guard(recovery, *, login_form=False):
    cfg = Config(enabled=True, interface_guid="test-guid", ssid="fixture-wifi", failure_threshold=1,
                 verify_delay=0, allow_proxy_adjustment=False).with_observation(login_form=login_form)
    completed = []
    guard = Guard(cfg, FakeNetwork(), FakeProbes([ProbeKind.ONLINE]),
                  FakeAuth([FormEvidence(True, AuthCode.READY)]), recovery, FakeVault(),
                  sleep=no_sleep, on_setup_verified=completed.append)
    return guard, completed


async def test_online_precheck_waits_for_real_form_and_fresh_entry_before_using_vault(recovery):
    guard, completed = pending_guard(recovery)
    await guard.tick()
    assert not completed and not guard.auth.submissions and not guard.probes.discovery_calls
    guard.probes.kinds = [ProbeKind.CAPTIVE, ProbeKind.ONLINE]
    accesses = []

    def read():
        accesses.append((len(guard.probes.discovery_calls), len(completed)))
        return FakeVault().get()

    guard.vault.get = read
    await guard.tick()
    assert accesses == [(2, 1)] and completed == [guard.config]
    assert guard.auth.submissions == 1 and guard.status.state == State.ONLINE


@pytest.mark.parametrize("failure", ["no_redirect", "untrusted", "captcha", "changed", "mismatch", "second_entry"])
async def test_precheck_is_not_permission_to_skip_live_validation(recovery, failure):
    guard, completed = pending_guard(recovery)
    guard.probes.kinds = [ProbeKind.FAILURE]
    guard.vault.get = lambda: pytest.fail("unverified login must not read credentials")
    if failure == "no_redirect":
        guard.probes.discovered = ProbeResult(ProbeKind.FAILURE, "fresh_entry_unavailable")
    elif failure == "untrusted":
        guard.probes.discovered = ProbeResult(ProbeKind.CAPTIVE, portal_url="https://elsewhere.fixture/")
    elif failure == "mismatch":
        guard.network.current = replace(guard.network.current, ssid="different")
    elif failure == "second_entry":
        async def expire(_entry):
            guard.probes.discovered = ProbeResult(ProbeKind.FAILURE, "fresh_entry_unavailable")
            return FormEvidence(True, AuthCode.READY)
        guard.auth.inspect = expire
    else:
        guard.auth.inspections = [FormEvidence(False, AuthCode.CAPTCHA if failure == "captcha" else AuthCode.PAGE_CHANGED)]
    await guard.tick()
    assert not completed and not guard.auth.submissions and guard.status.state != State.ONLINE
    assert not recovery.system.writes and not recovery.clash.writes


async def test_captive_first_finishes_after_online_check_on_original_network_only(recovery):
    guard, completed = pending_guard(recovery, login_form=True)
    original = guard.network.current
    guard.network.current = replace(original, route_index=38)
    await guard.tick()
    assert not completed
    guard.network.current = original
    await guard.tick()
    assert completed == [guard.config] and not guard.auth.submissions
