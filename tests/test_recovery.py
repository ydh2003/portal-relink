import dataclasses
import asyncio
import threading

import pytest

from internet_guard.recovery import JournalStore, ProxyCoordinator
from conftest import FakeClash, FakeSystem, no_sleep


async def test_normal_restore_and_clear(recovery):
    await recovery.disable_system()
    assert recovery.system.state.flags == 1
    assert recovery.pending()
    result = await recovery.restore()
    assert result.complete and not result.conflict
    assert recovery.system.state.flags == 3
    assert not recovery.pending()


async def test_tun_restore_reverse_order(recovery):
    recovery.clash = FakeClash(tun=True)
    await recovery.disable_system()
    await recovery.disable_tun()
    assert not recovery.clash.state.tun_enabled
    result = await recovery.restore()
    assert result.complete
    assert recovery.clash.writes == [False, True]
    assert recovery.system.writes == [1, 3]


async def test_crash_recovery_new_coordinator(recovery):
    await recovery.disable_system()
    restarted = ProxyCoordinator(recovery.system, recovery.clash, recovery.journal, no_sleep)
    assert (await restarted.restore()).complete
    assert recovery.system.state.flags == 3


async def test_preserve_manual_change(recovery):
    await recovery.disable_system()
    recovery.system.state = dataclasses.replace(recovery.system.state, server="127.0.0.1:9999")
    result = await recovery.restore()
    assert result.complete and result.conflict
    assert recovery.system.state.server == "127.0.0.1:9999"
    assert recovery.system.writes == [1]


async def test_restore_failure_keeps_journal(recovery):
    await recovery.disable_system()
    recovery.system.fail_restore = True
    assert not (await recovery.restore()).complete
    assert recovery.pending()
    recovery.system.fail_restore = False
    assert (await recovery.restore()).complete


async def test_persist_failure_never_writes(recovery, monkeypatch):
    def fail(_):
        raise OSError("disk_full")
    monkeypatch.setattr(recovery.journal, "save", fail)
    with pytest.raises(OSError):
        await recovery.disable_system()
    assert not recovery.system.writes


async def test_record_written_but_write_not_applied(recovery):
    original = recovery.system.state
    await recovery._record({"kind": "system", "original": original.serializable(),
                           "temporary": dataclasses.replace(original, flags=1).serializable(), "done": False})
    assert (await recovery.restore()).complete
    assert not recovery.system.writes


async def test_unavailable_clash_blocks_restore(recovery):
    recovery.clash = FakeClash(tun=True)
    await recovery.disable_tun()
    recovery.clash.state = dataclasses.replace(recovery.clash.state, available=False)
    assert not (await recovery.restore()).complete
    assert recovery.pending()


async def test_missing_clash_still_restores_system_proxy(recovery):
    recovery.clash = FakeClash(tun=True)
    await recovery.disable_system()
    await recovery.disable_tun()
    recovery.clash.state = dataclasses.replace(recovery.clash.state, available=False)
    assert not (await recovery.restore()).complete
    assert recovery.system.state.flags == 3
    assert recovery.pending()


async def test_user_tun_configuration_not_overwritten(recovery):
    recovery.clash = FakeClash(tun=True)
    await recovery.disable_tun()
    recovery.clash.state = dataclasses.replace(recovery.clash.state,
        tun={**recovery.clash.state.tun, "stack": "system"})
    result = await recovery.restore()
    assert result.complete and result.conflict
    assert recovery.clash.writes == [False]


def test_corrupt_record_fails_closed(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{broken", encoding="utf-8")
    store = JournalStore(path, encrypt=False)
    with pytest.raises(ValueError):
        store.load()


def test_dpapi_roundtrip(tmp_path):
    import sys
    if sys.platform != "win32":
        pytest.skip("Windows DPAPI")
    store = JournalStore(tmp_path / "encrypted.bin")
    value = {"schema": 1, "steps": [], "transaction": "dummy-sensitive-value"}
    store.save(value)
    assert b"dummy-sensitive-value" not in store.path.read_bytes()
    assert store.load() == value


async def test_cancelled_write_finishes_before_restore(recovery, monkeypatch):
    started, release = threading.Event(), threading.Event()
    original = recovery.system.set_flags
    def slow_write(flags):
        if flags == 1:
            started.set()
            assert release.wait(5)
        original(flags)
    monkeypatch.setattr(recovery.system, "set_flags", slow_write)
    task = asyncio.create_task(recovery.disable_system())
    assert await asyncio.to_thread(started.wait, 5)
    task.cancel()
    restore = asyncio.create_task(recovery.restore())
    await asyncio.sleep(0.02)
    assert not task.done() and not restore.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (await restore).complete
    assert recovery.system.writes == [1, 3]
    assert not recovery.pending()


async def test_restarted_clash_keeps_recovery_pending(recovery):
    recovery.clash = FakeClash(tun=True)
    await recovery.disable_tun()
    recovery.clash.state = dataclasses.replace(recovery.clash.state, identity="new-process")
    assert not (await recovery.restore()).complete
    assert recovery.pending()
    assert recovery.clash.writes == [False]
