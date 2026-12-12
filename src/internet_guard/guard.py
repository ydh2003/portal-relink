import asyncio
import logging
import time

from .models import AuthCode, FormEvidence, GuardStatus, ProbeKind, State


class NetworkChanged(Exception):
    pass


class Guard:
    def __init__(self, config, network, probes, auth, coordinator, vault, callback=None,
                 clock=time.monotonic, sleep=asyncio.sleep, *, on_setup_verified=None):
        self.config, self.network, self.probes, self.auth = config, network, probes, auth
        self.coordinator, self.vault = coordinator, vault
        self.callback = callback or (lambda _: None)
        self.on_setup_verified = on_setup_verified or (lambda _: None)
        self.clock, self.sleep = clock, sleep
        self.failures = 0
        self.retry = 0
        self.next_attempt = 0
        self.blocked = ""
        self.status = GuardStatus(State.PAUSED)
        self.status_emitted = False
        self.final_restore = None
        self.last_network = None
        self.observed_identity = None
        self.last_tick_time = None
        self.stop_event = asyncio.Event()
        self.wake = asyncio.Event()
        self.busy = asyncio.Lock()
        self.log = logging.getLogger("internet_guard")

    def emit(self, state, reason=""):
        value = GuardStatus(state, reason, self.failures, time.time())
        changed = not self.status_emitted or (state, reason) != (self.status.state, self.status.reason)
        if changed:
            self.status_emitted = True
            self.log.info("state=%s reason=%s", state.value, reason)
        if changed or value.failures != self.status.failures:
            self.callback(value)
        self.status = value

    def update(self, config, clear_block=False):
        self.config = config
        self.probes.config = config
        self.auth.config = config
        if clear_block:
            self.blocked = ""
            self.failures = 0
            self.next_attempt = 0
        self.wake.set()

    @property
    def automatic_switch_allowed(self):
        # use_profile clears a block; an automatic handoff must never do that implicitly.
        return not self.blocked and self.status.state not in (State.USER_ACTION, State.PROXY_FAULT, State.RESTORE_PENDING)

    def use_profile(self, config, network, probes, auth, vault):
        """Replace the active profile while the owner holds busy."""
        self.network, self.probes, self.auth, self.vault = network, probes, auth, vault
        self.observed_identity = self.last_network = self.last_tick_time = None
        self.retry = 0
        self.status_emitted = False
        self.update(config, clear_block=True)

    async def _network(self):
        snapshot = await asyncio.to_thread(self.network.snapshot, self.config)
        self.last_network = snapshot
        return snapshot

    async def _guarded(self, awaitable, snapshot, *, require_route=False):
        async def watch():
            previous = self.clock()
            while True:
                now = self.clock()
                if now - previous > 5:
                    raise NetworkChanged()  # suspend/resume or stalled worker
                previous = now
                if self.stop_event.is_set() or not self.config.enabled:
                    raise NetworkChanged()
                current = await self._network()
                if current.identity != snapshot.identity or not current.connected or not self.config.target(current):
                    raise NetworkChanged()
                if require_route and (not current.index or current.route_index != current.index):
                    raise NetworkChanged()
                await self.sleep(1)
        operation = asyncio.create_task(awaitable)
        watcher = asyncio.create_task(watch())
        try:
            done, _ = await asyncio.wait((operation, watcher), return_when=asyncio.FIRST_COMPLETED)
            if watcher in done:
                await watcher
            return await operation
        finally:
            for task in (operation, watcher):
                if not task.done():
                    task.cancel()
            await asyncio.gather(operation, watcher, return_exceptions=True)

    async def _observe_online(self, snapshot):
        # A captive-first setup still needs a positive check on the same direct network.
        if (self.config.prechecked and self.config.page_verified and snapshot.index
                and snapshot.route_index == snapshot.index):
            current = await self._network()
            if (self.config.enabled and current.identity == snapshot.identity and self.config.target(current)
                    and current.connected and current.index == snapshot.index and current.route_index == current.index):
                self.on_setup_verified(self.config)

    async def _verify(self, snapshot, proxy=None):
        first = await self._guarded(self.probes.check(snapshot, proxy=proxy), snapshot)
        if not first.online:
            return False
        await self._guarded(self.sleep(self.config.verify_delay), snapshot)
        online = (await self._guarded(self.probes.check(snapshot, proxy=proxy), snapshot)).online
        if online and not proxy:
            await self._observe_online(snapshot)
        return online

    async def _recheck_pending_login(self, snapshot):
        try:
            if await self._verify(snapshot):
                self.blocked = ""
                self.failures = self.retry = 0
                self.next_attempt = 0
                self.emit(State.ONLINE)
                return
            evidence = await self._guarded(self.auth.inspect(self.config.entry_url), snapshot)
        except NetworkChanged:
            self.emit(State.WAIT_NETWORK, "network_changed_or_paused")
            return
        if evidence.code == AuthCode.SESSION_ACTIVE:
            self.blocked = ""
            self._backoff("portal_session_active")
        else:
            self.emit(State.USER_ACTION, self.blocked)

    def _backoff(self, reason):
        seconds = (15, 30, 60, 120, 300)[min(self.retry, 4)]
        self.retry += 1
        self.next_attempt = self.clock() + seconds
        self.emit(State.BACKOFF, reason)

    async def _perform(self, snapshot, entry, original_clash):
        adjusted = False
        async def discover(known=""):
            result = await self._guarded(self.probes.discover_entry(snapshot, portal_url=known), snapshot)
            if result.reason == "unexpected_redirect" or (result.portal_url and not self.config.trusted(result.portal_url)):
                return "", FormEvidence(False, AuthCode.PAGE_CHANGED, detail="untrusted_entry")
            if result.kind != ProbeKind.CAPTIVE or not result.portal_url:
                return "", FormEvidence(False, AuthCode.UNREACHABLE, detail="fresh_entry_unavailable")
            return result.portal_url, None

        async def inspect_fresh(known=""):
            current_entry, failure = await discover(known)
            evidence = failure or await self._guarded(self.auth.inspect(current_entry), snapshot,
                                                      require_route=self.config.prechecked)
            return current_entry, evidence

        if not self.config.setup_ready:
            self.blocked = "setup_not_verified"
            return AuthCode.PAGE_CHANGED, False, adjusted
        if not snapshot.index or snapshot.route_index != snapshot.index:
            if not (snapshot.route_index and original_clash.tun_enabled and self.config.allow_proxy_adjustment):
                self.blocked = "physical_route_not_confirmed"
                return AuthCode.CANCELLED, False, adjusted
            self.emit(State.PROXY_ADJUSTING)
            adjusted |= await self.coordinator.disable_tun()
            await self._guarded(self.sleep(2), snapshot)
            current = await self._network()
            if not current.index or current.route_index != current.index:
                self.blocked = "physical_route_not_confirmed"
                return AuthCode.CANCELLED, False, adjusted
            entry = ""  # a URL observed before a route adjustment is no longer fresh
        entry, evidence = await inspect_fresh(entry)
        if not evidence.ready and evidence.code == AuthCode.UNREACHABLE and self.config.allow_proxy_adjustment:
            self.emit(State.PROXY_ADJUSTING)
            adjusted |= await self.coordinator.disable_system()
            await self._guarded(self.sleep(1), snapshot)
            entry, evidence = await inspect_fresh()
            if not evidence.ready and evidence.code == AuthCode.UNREACHABLE and original_clash.tun_enabled:
                adjusted |= await self.coordinator.disable_tun()
                await self._guarded(self.sleep(2), snapshot)
                entry, evidence = await inspect_fresh()
        if evidence.code == AuthCode.SESSION_ACTIVE:
            self.emit(State.VERIFYING)
            return evidence.code, await self._verify(snapshot), adjusted
        if not evidence.ready:
            return evidence.code, False, adjusted
        if self.config.prechecked and evidence.code != AuthCode.READY:
            return AuthCode.PAGE_CHANGED, False, adjusted
        current = await self._network()
        if not current.index or current.route_index != current.index:
            self.blocked = "physical_route_not_confirmed"
            return AuthCode.CANCELLED, False, adjusted
        # Authentication opens a new official flow, not an inspection session's
        # potentially single-use URL. Browser-side field/origin checks run again.
        entry, failure = await discover()
        if failure:
            return failure.code, False, adjusted
        current = await self._network()
        if (not self.config.enabled or self.stop_event.is_set() or current.identity != snapshot.identity
                or not current.connected or not self.config.target(current)):
            raise NetworkChanged()
        if not current.index or current.route_index != current.index:
            self.blocked = "physical_route_not_confirmed"
            return AuthCode.CANCELLED, False, adjusted
        if self.config.prechecked and not self.config.page_verified:
            # The first real redirect and form have now been checked, not just an online probe.
            self.on_setup_verified(self.config)
        try:
            credentials = await asyncio.to_thread(self.vault.get)
        except Exception:
            self.blocked = "credentials_unavailable"
            return AuthCode.CANCELLED, False, adjusted
        self.emit(State.AUTHENTICATING)
        code = await self._guarded(self.auth.authenticate(credentials, entry), snapshot, require_route=True)
        del credentials
        if code in (AuthCode.SUBMITTED, AuthCode.SESSION_ACTIVE, AuthCode.LOGIN_UNCONFIRMED):
            self.emit(State.VERIFYING)
            return code, await self._verify(snapshot), adjusted
        return code, False, adjusted

    async def _attempt(self, snapshot, entry):
        code = AuthCode.UNREACHABLE
        direct_ok = False
        restore = None
        adjusted = False
        original_clash = await asyncio.to_thread(self.coordinator.clash.read)
        try:
            original_proxy_active = (await asyncio.to_thread(self.coordinator.system.read)).active
        except Exception:
            original_proxy_active = False
        try:
            code, direct_ok, adjusted = await asyncio.wait_for(
                self._perform(snapshot, entry, original_clash), self.config.auth_timeout)
        except NetworkChanged:
            code = AuthCode.CANCELLED
        except asyncio.TimeoutError:
            code = AuthCode.UNREACHABLE
        except asyncio.CancelledError:
            code = AuthCode.CANCELLED
            raise
        except Exception:
            self.blocked = "proxy_or_auth_control_failed"
        finally:
            # Restoration is not gated by enabled/network/model availability.
            restore = await asyncio.shield(self.coordinator.restore())
            if not restore.complete:
                self.emit(State.RESTORE_PENDING, "proxy_restore_failed")
            elif restore.conflict:
                self.blocked = "manual_proxy_change_preserved"
        if not restore.complete:
            return
        if self.blocked:
            self.emit(State.USER_ACTION, self.blocked)
            return
        if code in (AuthCode.CAPTCHA, AuthCode.CREDENTIAL_ERROR, AuthCode.ACCOUNT_RESTRICTED,
                    AuthCode.PAGE_CHANGED):
            self.blocked = code.value
            self.emit(State.USER_ACTION, self.blocked)
            return
        if code == AuthCode.CANCELLED:
            self.failures = 0
            self.emit(State.WAIT_NETWORK, "network_changed_or_paused")
            return
        if direct_ok:
            self.failures = self.retry = 0
            self.next_attempt = 0
            current = await self._network()
            if current.identity != snapshot.identity or not self.config.enabled:
                return
            # A proxy health failure is not a reason to log in again.
            restored_clash = await asyncio.to_thread(self.coordinator.clash.read)
            proxy_was_in_use = original_proxy_active or original_clash.tun_enabled
            if proxy_was_in_use and restored_clash.available and restored_clash.proxy_url:
                if not (await self.probes.check(current, proxy=restored_clash.proxy_url)).online:
                    self.blocked = "proxy_health_failed"
                    self.emit(State.PROXY_FAULT, self.blocked)
                    return
            elif proxy_was_in_use and original_clash.available and not restored_clash.available:
                self.blocked = "clash_unavailable_after_restore"
                self.emit(State.PROXY_FAULT, self.blocked)
                return
            self.emit(State.ONLINE)
        elif code == AuthCode.SESSION_ACTIVE:
            self._backoff("portal_session_active")
        elif code == AuthCode.LOGIN_UNCONFIRMED:
            self.blocked = code.value
            self.emit(State.USER_ACTION, self.blocked)
        else:
            self._backoff("authentication_or_connectivity_failed")

    async def tick(self):
        async with self.busy:
            restored = await self.coordinator.restore()
            if not restored.complete:
                self.emit(State.RESTORE_PENDING, "proxy_restore_failed")
                return
            if restored.conflict:
                self.blocked = "manual_proxy_change_preserved"
            snapshot = await self._network()
            now = self.clock()
            resumed = self.last_tick_time is not None and now - self.last_tick_time > max(30, self.config.interval * 2)
            self.last_tick_time = now
            if snapshot.identity != self.observed_identity or resumed:
                self.observed_identity = snapshot.identity
                self.failures = self.retry = 0
                self.next_attempt = 0
            if not self.config.enabled:
                self.failures = 0
                self.emit(State.PAUSED)
                return
            pending_login = self.blocked == AuthCode.LOGIN_UNCONFIRMED
            if self.blocked and not pending_login:
                self.emit(State.PROXY_FAULT if self.blocked in ("proxy_health_failed", "clash_unavailable_after_restore")
                          else State.USER_ACTION, self.blocked)
                return
            if not self.config.target(snapshot):
                self.failures = 0
                self.emit(State.WRONG_NETWORK, snapshot.error or "network_identity_mismatch")
                return
            if not snapshot.connected or not snapshot.ipv4 or not snapshot.gateway:
                self.failures = 0
                self.emit(State.WAIT_NETWORK)
                return
            if pending_login:
                await self._recheck_pending_login(snapshot)
                return
            batch = await self.probes.check(snapshot)
            if batch.online:
                await self._observe_online(snapshot)
                self.failures = self.retry = 0
                self.emit(State.ONLINE)
                return
            self.failures += 1
            if self.failures < self.config.failure_threshold:
                self.emit(State.CHECKING, "consecutive_probe_failure")
                return
            if self.clock() < self.next_attempt:
                self.emit(State.BACKOFF, "retry_delay")
                return
            # No password submission for plain Internet/DNS failures. Inspection is read-only.
            entry = batch.portal_url
            if entry and not self.config.trusted(entry):
                self.blocked = "untrusted_redirect"
                self.emit(State.USER_ACTION, self.blocked)
                return
            self.emit(State.AUTH_REQUIRED)
            await self._attempt(snapshot, entry)

    async def run(self):
        try:
            while not self.stop_event.is_set():
                started = self.clock()
                self.wake.clear()
                try:
                    await self.tick()
                except Exception:
                    self.emit(State.USER_ACTION, "local_guard_error")
                delay = max(0.1, self.config.interval - (self.clock() - started))
                try:
                    await asyncio.wait_for(self.wake.wait(), delay)
                except asyncio.TimeoutError:
                    pass
        finally:
            result = await asyncio.shield(self.coordinator.restore())
            self.final_restore = result
            if not result.complete:
                self.emit(State.RESTORE_PENDING, "proxy_restore_failed")

    def stop(self):
        self.stop_event.set()
        self.wake.set()
