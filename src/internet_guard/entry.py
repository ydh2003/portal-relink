"""Read-only page calibration through a fresh, network-generated portal entry."""
import asyncio
from dataclasses import replace

from .models import AuthCode, FormEvidence, ProbeKind


async def inspect_current_login(config, network, probes, auth, phase=None):
    phase = phase or (lambda _text: None)
    snapshot = await asyncio.to_thread(network.snapshot, config)
    if not (config.target(snapshot) and snapshot.connected and snapshot.ipv4 and snapshot.gateway):
        return FormEvidence(False, AuthCode.CANCELLED, detail="network_identity_not_confirmed")
    if not snapshot.index or snapshot.route_index != snapshot.index:
        return FormEvidence(False, AuthCode.UNREACHABLE, detail="physical_route_not_confirmed")

    def unchanged(current):
        return (current.identity == snapshot.identity and config.target(current) and current.connected
                and current.index == snapshot.index and current.route_index == current.index)

    async def flow():
        phase("检查当前是否已联网")
        batch = await probes.check(snapshot)
        if batch.online:
            return FormEvidence(False, AuthCode.ONLINE_CHECKED, detail="already_online")
        phase("等待网络返回登录页网址")
        result = await probes.discover_entry(snapshot, portal_url=batch.portal_url)
        if result.reason == "unexpected_redirect" or (result.portal_url and not config.trusted(result.portal_url)):
            return FormEvidence(False, AuthCode.PAGE_CHANGED, detail="untrusted_entry")
        if result.kind != ProbeKind.CAPTIVE or not result.portal_url:
            return FormEvidence(False, AuthCode.UNREACHABLE, detail="fresh_entry_unavailable")
        if not unchanged(await asyncio.to_thread(network.snapshot, config)):
            return FormEvidence(False, AuthCode.CANCELLED, detail="network_changed")
        phase("打开登录页并查找表单")
        evidence = await auth.inspect(result.portal_url)
        return replace(evidence, entry_source="network_redirect")

    async def watch():
        while True:
            if not unchanged(await asyncio.to_thread(network.snapshot, config)):
                return FormEvidence(False, AuthCode.CANCELLED, detail="network_changed")
            await asyncio.sleep(1)

    operation, watcher = asyncio.create_task(flow()), asyncio.create_task(watch())
    try:
        done, _ = await asyncio.wait((operation, watcher), return_when=asyncio.FIRST_COMPLETED)
        result = await (watcher if watcher in done else operation)
        if not unchanged(await asyncio.to_thread(network.snapshot, config)):
            return FormEvidence(False, AuthCode.CANCELLED, detail="network_changed")
        return result
    finally:
        for task in (operation, watcher):
            if not task.done():
                task.cancel()
        await asyncio.gather(operation, watcher, return_exceptions=True)
