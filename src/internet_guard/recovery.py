import asyncio
import json
import uuid
from dataclasses import dataclass
from pathlib import Path

from .config import atomic_write
from .system_proxy import SystemProxy


class JournalStore:
    def __init__(self, path: Path, encrypt=True):
        self.path = path
        self.encrypt = encrypt

    def load(self):
        if not self.path.exists():
            return None
        data = self.path.read_bytes()
        if self.encrypt:
            import win32crypt
            data = win32crypt.CryptUnprotectData(data, None, None, None, 0)[1]
        result = json.loads(data)
        if result.get("schema") != 1 or not isinstance(result.get("steps"), list):
            raise ValueError("invalid_recovery_record")
        return result

    def save(self, value):
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        if self.encrypt:
            import win32crypt
            data = win32crypt.CryptProtectData(data, "InternetGuard recovery", None, None, None, 1)
        atomic_write(self.path, data)

    def clear(self):
        self.path.unlink(missing_ok=True)


@dataclass(frozen=True)
class RestoreResult:
    complete: bool
    conflict: bool = False


class ProxyCoordinator:
    def __init__(self, system, clash, journal, sleep=asyncio.sleep):
        self.system, self.clash, self.journal, self.sleep = system, clash, journal, sleep
        self.lock = asyncio.Lock()

    def pending(self):
        return self.journal.load() is not None

    async def _mutation(self, function, *args):
        # Cancelling to_thread does not stop its OS call. Keep the transaction
        # lock until that call finishes, otherwise restore can clear the journal
        # just before an abandoned thread disables the proxy again.
        operation = asyncio.create_task(asyncio.to_thread(function, *args))
        try:
            return await asyncio.shield(operation)
        except asyncio.CancelledError:
            while not operation.done():
                try:
                    await asyncio.shield(operation)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break
            if not operation.cancelled():
                operation.exception()  # retrieve failures; the journal remains
            raise

    async def _record(self, step):
        record = self.journal.load() or {"schema": 1, "transaction": uuid.uuid4().hex, "steps": []}
        record["steps"].append(step)
        # Persist BEFORE making the external write, including the write-uncertainty window.
        self.journal.save(record)

    async def disable_system(self):
        async with self.lock:
            original = await asyncio.to_thread(self.system.read)
            if not original.active:
                return False
            temporary = SystemProxy(1, original.server, original.bypass, original.pac)
            await self._record({"kind": "system", "original": original.serializable(),
                                "temporary": temporary.serializable(), "done": False})
            await self._mutation(self.system.set_flags, 1)
            if await asyncio.to_thread(self.system.read) != temporary:
                raise OSError("system_proxy_overridden")
            return True

    async def disable_tun(self):
        async with self.lock:
            original = await asyncio.to_thread(self.clash.read)
            if not original.available or not original.identity:
                raise OSError("clash_control_unavailable")
            if not original.tun_enabled:
                return False
            await self._record({"kind": "tun", "identity": original.identity,
                                "original": True, "temporary": False,
                                "tun_fields": {k: v for k, v in original.tun.items() if k != "enable"},
                                "done": False})
            await self._mutation(self.clash.set_tun, False, original.identity)
            return True

    async def _restore_one(self, step):
        if step["kind"] == "system":
            current = await asyncio.to_thread(self.system.read)
            original, temporary = SystemProxy(**step["original"]), SystemProxy(**step["temporary"])
            if current == original:
                return False  # crash before write or already restored
            if current != temporary:
                return True  # preserve detectable manual edits
            await self._mutation(self.system.set_flags, original.flags)
            if await asyncio.to_thread(self.system.read) != original:
                raise OSError("system_restore_failed")
            return False
        if step["kind"] == "tun":
            current = await asyncio.to_thread(self.clash.read)
            if not current.available or current.identity != step["identity"]:
                raise OSError("clash_restore_unavailable")
            if current.tun_enabled == step["original"]:
                return False
            if any(current.tun.get(k) != v for k, v in step.get("tun_fields", {}).items()):
                return True
            await self._mutation(self.clash.set_tun, step["original"], step["identity"])
            return False
        raise ValueError("unknown_recovery_step")

    async def restore(self):
        async with self.lock:
            try:
                record = self.journal.load()
            except Exception:
                return RestoreResult(False)
            if not record:
                return RestoreResult(True)
            conflict = record.get("conflict", False)
            complete = True
            for step in reversed(record["steps"]):
                if step.get("done"):
                    continue
                for attempt in range(3):
                    try:
                        conflict |= await self._restore_one(step)
                        step["done"] = True
                        record["conflict"] = conflict
                        self.journal.save(record)
                        break
                    except Exception:
                        if attempt < 2:
                            await self.sleep(2)
                else:
                    # A missing TUN controller must not prevent restoring WinINet.
                    complete = False
            if not complete:
                return RestoreResult(False, conflict)
            try:
                self.journal.clear()
            except Exception:
                return RestoreResult(False, conflict)
            return RestoreResult(True, conflict)
