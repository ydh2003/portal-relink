import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import httpx

from .config import ProbeSpec
from .models import ProbeBatch, ProbeKind, ProbeResult


WINDOWS_REDIRECT = "http://www.msftconnecttest.com/redirect"


def fake_ip(address):
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False


class Connectivity:
    def __init__(self, config, transport_factory=None, resolver=None, *, bootstrap_url=WINDOWS_REDIRECT):
        self.config = config
        self.transport_factory = transport_factory
        self.resolver = resolver or self._resolve
        # Only test fixtures override this. It is not a persisted authentication
        # origin, and is never opened in the credential-bearing browser.
        self.bootstrap_url = bootstrap_url

    async def _resolve(self, hostname):
        infos = await asyncio.to_thread(socket.getaddrinfo, hostname, None, socket.AF_INET)
        return tuple({x[4][0] for x in infos})

    async def check(self, snapshot, proxy=None):
        results = await asyncio.gather(*(self._bounded(p, snapshot, proxy) for p in self.config.probes))
        return ProbeBatch(tuple(results))

    async def discover_entry(self, snapshot, portal_url=""):
        """Get a current captive redirect, without following it or sending secrets.

        The official browser must visit the FIRST portal URL so that its own
        cookie jar receives every subsequent same-origin initialization step.
        Dynamic URLs remain in memory only; the saved entry is not a substitute.
        """
        if not (self.config.target(snapshot) and snapshot.connected and snapshot.ipv4 and snapshot.gateway):
            return ProbeResult(ProbeKind.FAILURE, "network_identity_not_confirmed")
        result = await self._bounded(ProbeSpec(self.bootstrap_url, body="Microsoft Connect Test"), snapshot, None)
        if result.kind == ProbeKind.CAPTIVE or result.reason == "unexpected_redirect":
            return result
        # A redirect from this round's ordinary probes is also fresh. Never use
        # a URL from the configuration or a previous proxy/network transaction.
        if portal_url and self.config.trusted(portal_url):
            return ProbeResult(ProbeKind.CAPTIVE, "trusted_portal_redirect", portal_url)
        http_probes = [p for p in self.config.probes if urlsplit(p.url).scheme == "http"
                       and p.url != self.bootstrap_url]
        results = await asyncio.gather(*(self._bounded(p, snapshot, None) for p in http_probes))
        for item in results:
            if item.kind == ProbeKind.CAPTIVE:
                return item
        if any(item.reason == "unexpected_redirect" for item in results):
            return ProbeResult(ProbeKind.FAILURE, "unexpected_redirect")
        return ProbeResult(ProbeKind.FAILURE, "fresh_entry_unavailable")

    async def _bounded(self, spec, snapshot, proxy):
        try:
            return await asyncio.wait_for(self._one(spec, snapshot, proxy), self.config.probe_timeout)
        except asyncio.TimeoutError:
            return ProbeResult(ProbeKind.FAILURE, "probe_total_timeout")

    async def _one(self, spec, snapshot, proxy):
        try:
            if proxy is None:
                try:
                    addresses = await self.resolver(urlsplit(spec.url).hostname)
                except OSError:
                    return ProbeResult(ProbeKind.FAILURE, "dns_resolution_failed")
                if not addresses:
                    return ProbeResult(ProbeKind.FAILURE, "dns_resolution_failed")
                if any(fake_ip(a) for a in addresses):
                    return ProbeResult(ProbeKind.FAKE_IP, "dns_fake_ip")
            transport = (self.transport_factory() if self.transport_factory else
                         httpx.AsyncHTTPTransport(local_address=snapshot.ipv4 or None, retries=0, trust_env=False))
            # Explicit proxy calls are health checks AFTER restoring original settings.
            if proxy:
                transport = None
            async with httpx.AsyncClient(transport=transport, proxy=proxy, trust_env=False,
                                         follow_redirects=False, timeout=self.config.probe_timeout,
                                         headers={"User-Agent": "InternetGuard/0.1"}) as client:
                async with client.stream("GET", spec.url) as response:
                    raw = bytearray()
                    async for chunk in response.aiter_bytes():
                        raw.extend(chunk)
                        if len(raw) > 131072:
                            break
                    if response.status_code in (301, 302, 303, 307, 308):
                        target = urljoin(spec.url, response.headers.get("location", ""))
                        if self.config.trusted(target):
                            return ProbeResult(ProbeKind.CAPTIVE, "trusted_portal_redirect", target)
                        return ProbeResult(ProbeKind.FAILURE, "unexpected_redirect")
                    expected = spec.body is None or raw.decode("utf-8", "replace").strip() == spec.body
                    if response.status_code == spec.status and expected:
                        return ProbeResult(ProbeKind.ONLINE, "expected_response")
                    return ProbeResult(ProbeKind.FAILURE, "unexpected_response")
        except (httpx.HTTPError, OSError, asyncio.TimeoutError):
            return ProbeResult(ProbeKind.FAILURE, "transport_or_dns_failure")
        except Exception:
            return ProbeResult(ProbeKind.FAILURE, "probe_error")
