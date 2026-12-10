import asyncio
import dataclasses

from internet_guard.guard import Guard
from internet_guard.models import AuthCode, FormEvidence, ProbeKind, ProbeResult, State
from conftest import FakeAuth, FakeNetwork, FakeProbes, FakeVault, no_sleep


def create(cfg, recovery, probes=None, auth=None):
    return Guard(cfg, FakeNetwork(), probes or FakeProbes(), auth or FakeAuth(), recovery, FakeVault(), sleep=no_sleep)


async def test_online_does_not_login_or_modify(cfg, recovery):
    guard = create(cfg, recovery, FakeProbes([ProbeKind.ONLINE]))
    await guard.tick()
    assert guard.status.state == State.ONLINE
    assert not guard.auth.submissions
    assert not recovery.system.writes


async def test_direct_auth_does_not_modify_proxy(cfg, recovery):
    guard = create(cfg, recovery, FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE, ProbeKind.ONLINE]))
    await guard.tick()
    assert guard.status.state == State.ONLINE
    assert guard.auth.submissions == 1
    assert not recovery.system.writes


async def test_unconfirmed_page_checks_internet_before_asking_for_help(cfg, recovery):
    probes = FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE, ProbeKind.ONLINE])
    auth = FakeAuth(code=AuthCode.LOGIN_UNCONFIRMED)
    guard = create(cfg, recovery, probes, auth)
    await guard.tick()
    assert guard.status.state == State.ONLINE and not guard.blocked
    assert auth.submissions == 1


async def test_pending_confirmation_recovers_on_later_probes_without_resubmitting(cfg, recovery):
    probes = FakeProbes()
    auth = FakeAuth(code=AuthCode.LOGIN_UNCONFIRMED)
    guard = create(cfg, recovery, probes, auth)
    await guard.tick()
    assert guard.status.state == State.USER_ACTION and guard.blocked == AuthCode.LOGIN_UNCONFIRMED
    await guard.tick()
    assert guard.status.state == State.USER_ACTION and auth.submissions == 1
    probes.kinds = [ProbeKind.ONLINE]
    await guard.tick()
    assert guard.status.state == State.ONLINE and not guard.blocked
    assert auth.submissions == 1


async def test_pending_confirmation_distinguishes_portal_session_from_internet(cfg, recovery):
    auth = FakeAuth(code=AuthCode.LOGIN_UNCONFIRMED)
    guard = create(cfg, recovery, auth=auth)
    await guard.tick()
    auth.inspections = [FormEvidence(False, AuthCode.SESSION_ACTIVE)]
    await guard.tick()
    assert guard.status.state == State.BACKOFF and guard.status.reason == "portal_session_active"
    assert not guard.blocked and auth.submissions == 1


async def test_auth_discovers_again_before_submission(cfg, recovery):
    probes = FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE])
    seen, submitted = [], []
    async def discover(_snapshot, portal_url=""):
        probes.discovery_calls.append(portal_url)
        return ProbeResult(ProbeKind.CAPTIVE, portal_url=cfg.portal_origin + "/portal/init?sessionId=" + str(len(probes.discovery_calls)))
    probes.discover_entry = discover
    auth = FakeAuth()
    async def inspect(entry):
        seen.append(entry)
        return FormEvidence(True)
    async def authenticate(_credentials, entry):
        submitted.append(entry)
        auth.submissions += 1
        return AuthCode.SUBMITTED
    auth.inspect, auth.authenticate = inspect, authenticate
    guard = create(cfg, recovery, probes, auth)
    await guard.tick()
    assert guard.status.state == State.ONLINE
    assert seen == [cfg.portal_origin + "/portal/init?sessionId=1"]
    assert submitted == [cfg.portal_origin + "/portal/init?sessionId=2"]
    assert not recovery.system.writes


async def test_untrusted_fresh_entry_no_adjustment_or_submission(cfg, recovery):
    probes = FakeProbes()
    probes.discovered = ProbeResult(ProbeKind.FAILURE, "unexpected_redirect")
    guard = create(cfg, recovery, probes)
    await guard.tick()
    assert guard.status.state == State.USER_ACTION and not guard.auth.submissions
    assert not recovery.system.writes


async def test_fresh_entry_failure_does_not_submit_saved_tail(cfg, recovery):
    probes = FakeProbes()
    probes.discovered = ProbeResult(ProbeKind.FAILURE, "fresh_entry_unavailable")
    cfg.allow_proxy_adjustment = False
    guard = create(cfg, recovery, probes)
    await guard.tick()
    assert guard.status.state == State.BACKOFF and not guard.auth.submissions
    assert not recovery.system.writes


async def test_no_fresh_submission_flow_never_reads_credentials(cfg, recovery):
    probes = FakeProbes()
    count = 0
    async def discover(_snapshot, portal_url=""):
        nonlocal count
        count += 1
        return (ProbeResult(ProbeKind.CAPTIVE, portal_url=cfg.portal_origin + "/portal/init?sessionId=current")
                if count == 1 else ProbeResult(ProbeKind.FAILURE, "fresh_entry_unavailable"))
    probes.discover_entry = discover
    guard = create(cfg, recovery, probes)
    def forbidden():
        raise AssertionError("credentials must not be read")
    guard.vault.get = forbidden
    await guard.tick()
    assert guard.status.state == State.BACKOFF and not guard.auth.submissions
    assert not guard.blocked and not recovery.system.writes


async def test_proxy_retry_does_not_reuse_pre_adjustment_entry(cfg, recovery):
    probes = FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE])
    auth = FakeAuth([FormEvidence(False, AuthCode.UNREACHABLE), FormEvidence(True)])
    guard = create(cfg, recovery, probes, auth)
    await guard.tick()
    assert guard.status.state == State.ONLINE
    assert probes.discovery_calls == ["http://portal.example/cas-sso/login", "", ""]
    assert recovery.system.writes == [1, 3]


async def test_adjust_restore_after_success(cfg, recovery):
    auth = FakeAuth([FormEvidence(False, AuthCode.UNREACHABLE), FormEvidence(True)])
    guard = create(cfg, recovery, FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE]), auth)
    await guard.tick()
    assert guard.status.state == State.ONLINE
    assert recovery.system.writes == [1, 3]
    assert not recovery.pending()


async def test_captcha_pauses_without_submission(cfg, recovery):
    guard = create(cfg, recovery, auth=FakeAuth([FormEvidence(False, AuthCode.CAPTCHA)]))
    await guard.tick()
    await guard.tick()
    assert guard.status.state == State.USER_ACTION
    assert not guard.auth.submissions


async def test_credential_error_restores_and_stops(cfg, recovery):
    auth = FakeAuth([FormEvidence(False, AuthCode.UNREACHABLE), FormEvidence(True)], AuthCode.CREDENTIAL_ERROR)
    guard = create(cfg, recovery, auth=auth)
    await guard.tick()
    assert guard.status.state == State.USER_ACTION
    assert recovery.system.state.flags == 3
    await guard.tick()
    assert auth.submissions == 1


async def test_non_target_never_authenticates(cfg, recovery):
    guard = create(cfg, recovery)
    guard.network.current = dataclasses.replace(guard.network.current, ssid="different-wifi")
    await guard.tick()
    assert guard.status.state == State.WRONG_NETWORK
    assert not guard.auth.submissions


async def test_link_down_waits(cfg, recovery):
    guard = create(cfg, recovery)
    guard.network.current = dataclasses.replace(guard.network.current, connected=False, ipv4="")
    await guard.tick()
    assert guard.status.state == State.WAIT_NETWORK


async def test_disabled_still_restores_crash_journal(cfg, recovery):
    await recovery.disable_system()
    cfg.enabled = False
    guard = create(cfg, recovery)
    await guard.tick()
    assert guard.status.state == State.PAUSED
    assert recovery.system.state.flags == 3


async def test_restore_pending_blocks_auth(cfg, recovery):
    await recovery.disable_system()
    recovery.system.fail_restore = True
    guard = create(cfg, recovery)
    await guard.tick()
    assert guard.status.state == State.RESTORE_PENDING
    assert not guard.auth.submissions


async def test_proxy_failure_not_login_loop(cfg, recovery):
    probes = FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE])
    probes.proxy_online = False
    guard = create(cfg, recovery, probes)
    await guard.tick()
    assert guard.status.state == State.PROXY_FAULT
    await guard.tick()
    assert guard.auth.submissions == 1


async def test_backoff_no_fast_retries(cfg, recovery):
    guard = create(cfg, recovery)
    await guard.tick()
    assert guard.status.state == State.BACKOFF
    await guard.tick()
    assert guard.auth.submissions == 1


async def test_failure_threshold(cfg, recovery):
    cfg.failure_threshold = 3
    guard = create(cfg, recovery)
    await guard.tick()
    await guard.tick()
    assert not guard.auth.submissions
    await guard.tick()
    assert guard.auth.submissions == 1


async def test_network_change_cancels_and_restores(cfg, recovery):
    guard = create(cfg, recovery)
    await recovery.disable_system()
    snapshot = guard.network.current
    guard.network.current = dataclasses.replace(snapshot, ipv4="192.168.0.11")
    from internet_guard.guard import NetworkChanged
    import pytest
    with pytest.raises(NetworkChanged):
        await guard._guarded(asyncio.sleep(10), snapshot)
    await recovery.restore()
    assert recovery.system.state.flags == 3


async def test_unverified_setup_never_adjusts_or_submits(cfg, recovery):
    cfg.page_verified = False
    guard = create(cfg, recovery, auth=FakeAuth([FormEvidence(False, AuthCode.UNREACHABLE)]))
    await guard.tick()
    assert guard.status.state == State.USER_ACTION
    assert not recovery.system.writes and not guard.auth.submissions


async def test_unexpected_route_never_submits(cfg, recovery):
    guard = create(cfg, recovery)
    guard.network.current = dataclasses.replace(guard.network.current, route_index=38)
    await guard.tick()
    assert guard.status.state == State.USER_ACTION
    assert not guard.auth.submissions


async def test_timeout_restores_before_retry(cfg, recovery):
    cfg.auth_timeout = 0.05
    auth = FakeAuth([FormEvidence(False, AuthCode.UNREACHABLE), FormEvidence(True)])
    async def slow(_credentials, _entry):
        await asyncio.sleep(10)
    auth.authenticate = slow
    guard = create(cfg, recovery, auth=auth)
    await guard.tick()
    assert recovery.system.state.flags == 3
    assert not recovery.pending()
    assert guard.status.state == State.BACKOFF


async def test_unused_clash_does_not_block_restored_direct_access(cfg, recovery):
    recovery.system.state = dataclasses.replace(recovery.system.state, flags=1)
    probes = FakeProbes([ProbeKind.CAPTIVE, ProbeKind.ONLINE])
    probes.proxy_online = False
    guard = create(cfg, recovery, probes)
    await guard.tick()
    assert guard.status.state == State.ONLINE


async def test_ip_change_resets_failure_history(cfg, recovery):
    cfg.failure_threshold = 3
    guard = create(cfg, recovery)
    await guard.tick()
    await guard.tick()
    guard.network.current = dataclasses.replace(guard.network.current, ipv4="192.168.0.12")
    await guard.tick()
    assert guard.failures == 1 and not guard.auth.submissions


async def test_resume_time_gap_discards_failure_history(cfg, recovery):
    cfg.failure_threshold = 3
    guard = create(cfg, recovery)
    now = [0]
    guard.clock = lambda: now[0]
    await guard.tick()
    now[0] = 15
    await guard.tick()
    now[0] = 3600
    await guard.tick()
    assert guard.failures == 1 and not guard.auth.submissions


async def test_suspend_during_authentication_cancels_old_flow(cfg, recovery):
    import pytest
    from internet_guard.guard import NetworkChanged
    guard = create(cfg, recovery)
    now = [0]
    guard.clock = lambda: now[0]
    async def suspended_sleep(_):
        now[0] = 3600
        await asyncio.sleep(0)
    guard.sleep = suspended_sleep
    with pytest.raises(NetworkChanged):
        await guard._guarded(asyncio.sleep(10), guard.network.current)


async def test_initial_paused_status_is_published_once(cfg, recovery):
    cfg.enabled = False
    statuses = []
    guard = create(cfg, recovery)
    guard.callback = statuses.append
    await guard.tick()
    await guard.tick()
    assert len(statuses) == 1 and statuses[0].state == State.PAUSED
