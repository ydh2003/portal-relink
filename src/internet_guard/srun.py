"""Inspect and authenticate an explicitly selected SRun portal."""
import asyncio
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

import httpx

from .auth import BrowserAuthenticator
from .config import Config
from .models import AuthCode, FormEvidence
from .network import WindowsNetwork


LOGIN_PATH = "/srun_portal_pc"
SUCCESS_PATH = "/srun_portal_success"
STATUS_PATHS = {
    "/cgi-bin/rad_user_info", "/v1/srun_portal_detect",
    "/v2/srun_portal_bg_switch", "/v2/srun_portal_message",
    "/v2/srun_portal_captcha_image", "/v2/srun_portal_captcha_image_info",
}
STATUS_CALLBACK = "portalRelinkStatus"

class SessionStatus(StrEnum):
    AUTHENTICATED = "authenticated"
    LOGIN_REQUIRED = "login_required"
    CAPTCHA_REQUIRED = "captcha_required"
    UNRECOGNIZED_PAGE = "unrecognized_page"
    INVALID_ENTRY = "invalid_srun_entry"
    ROUTE_NOT_CONFIRMED = "wired_route_not_confirmed"
    PORTAL_UNAVAILABLE = "portal_unavailable"
    NETWORK_CHANGED = "network_changed"


@dataclass(frozen=True)
class SrunEvidence:
    status: SessionStatus
    structure: tuple[dict, ...] = ()


def _parse_entry(entry):
    url = urlsplit(entry)
    if (url.scheme not in ("http", "https") or url.username is not None or url.password is not None
            or url.fragment or url.path != LOGIN_PATH or not url.hostname):
        raise ValueError("invalid_srun_entry")
    host = str(IPv4Address(url.hostname))
    query = parse_qs(url.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
    if (query.keys() - {"ac_id", "theme"} or len(query.get("ac_id", [])) != 1
            or not re.fullmatch(r"[0-9]{1,8}", query["ac_id"][0])):
        raise ValueError("invalid_srun_entry")
    if "theme" in query and (len(query["theme"]) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", query["theme"][0])):
        raise ValueError("invalid_srun_entry")
    port = url.port
    origin = f"{url.scheme}://{host}" + (f":{port}" if port is not None else "")
    return host, origin


def portal_config(entry):
    _, origin = _parse_entry(entry)
    return Config(portal_origin=origin, entry_url=entry, auth_path=LOGIN_PATH,
                  username_selector="input#username", password_selector="input#password[type=password]",
                  submit_selector='button:text-is("校园网登录")')


async def _read_request(request):
    if request.method != "GET":
        return False
    path = urlsplit(request.url).path
    if request.is_navigation_request():
        return path in {LOGIN_PATH, SUCCESS_PATH}
    return path.startswith("/static/") or path in STATUS_PATHS


def _route_adapter(network, host, config=None):
    if config is not None:
        return _bound_route(network, config)
    index = network.route_index(host)
    if index:
        return next((adapter for adapter in network.ethernet().adapters
                     if adapter.index == index and adapter.status == "link_ready"), None)
    return None


def _bound_route(network, config):
    snapshot = network.snapshot(config)
    if (config.target(snapshot) and snapshot.connected and snapshot.ipv4 and snapshot.gateway
            and snapshot.index and snapshot.route_index == snapshot.index):
        return snapshot
    return None


async def _login_fields(browser, page):
    if not browser.config.trusted(page.url) or urlsplit(page.url).path != LOGIN_PATH:
        return None
    username = await browser._visible_one(page, browser.config.username_selector)
    password = await browser._visible_one(page, browser.config.password_selector)
    login = await browser._visible_one(page, browser.config.submit_selector)
    if (username and password and login and await username.is_editable()
            and await password.is_editable() and await login.is_enabled()):
        return username, password, login
    return None


async def _page_status(browser, page):
    if browser.config.trusted(page.url):
        path = urlsplit(page.url).path
        if path == SUCCESS_PATH and await browser._visible_one(page, "button#logout"):
            return SessionStatus.AUTHENTICATED
        if path == LOGIN_PATH:
            if await page.locator("input#captcha:visible").count():
                return SessionStatus.CAPTCHA_REQUIRED
            if await _login_fields(browser, page):
                return SessionStatus.LOGIN_REQUIRED
    return SessionStatus.UNRECOGNIZED_PAGE


async def _inspect_page(browser, entry, include_structure):
    async with browser._context(request_policy=_read_request) as context:
        page = await _open_page(browser, context, entry)
        status = await _page_status(browser, page)
        structure = await browser._structure(page) if include_structure else ()
        return SrunEvidence(status, structure)


async def _open_page(browser, context, entry):
    page = context.pages[0] if context.pages else await context.new_page()
    await browser._navigate(page, entry)
    await page.wait_for_load_state("networkidle", timeout=8000)
    return page


def _auth_code(status):
    return {
        SessionStatus.AUTHENTICATED: AuthCode.SESSION_ACTIVE,
        SessionStatus.CAPTCHA_REQUIRED: AuthCode.CAPTCHA,
        SessionStatus.LOGIN_REQUIRED: AuthCode.READY,
    }.get(status, AuthCode.PAGE_CHANGED)


class SrunAuthenticator(BrowserAuthenticator):
    def __init__(self, config, profile, network):
        super().__init__(config, profile)
        self.network = network

    async def _bound_route(self):
        return await asyncio.to_thread(_bound_route, self.network, self.config)

    async def _session_active(self, route):
        """Check the portal session without using the credential-bearing page."""
        if await self._bound_route() != route:
            return False
        transport = httpx.AsyncHTTPTransport(local_address=route.ipv4, trust_env=False)
        url = self.config.portal_origin + "/cgi-bin/rad_user_info"
        try:
            async with asyncio.timeout(3), httpx.AsyncClient(transport=transport, trust_env=False) as client:
                async with client.stream("GET", url, params={"callback": STATUS_CALLBACK}) as response:
                    if response.status_code != 200:
                        return False
                    body = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=4096):
                        body.extend(chunk)
                        if len(body) > 8192:
                            return False
            wrapped = bytes(body).strip().removesuffix(b";").rstrip()
            prefix = f"{STATUS_CALLBACK}(".encode("ascii")
            if not wrapped.startswith(prefix) or not wrapped.endswith(b")"):
                return False
            session = json.loads(wrapped[len(prefix):-1])
        except (TimeoutError, httpx.HTTPError, OSError, ValueError):
            return False
        return (isinstance(session, dict) and session.get("error") == "ok"
                and session.get("online_ip") == route.ipv4
                and isinstance(session.get("user_name"), str) and bool(session["user_name"])
                and await self._bound_route() == route)

    async def inspect(self, entry=None):
        route = await self._bound_route()
        if entry != self.config.entry_url or route is None:
            return FormEvidence(False, AuthCode.CANCELLED)
        if await self._session_active(route):
            return FormEvidence(False, AuthCode.SESSION_ACTIVE)
        try:
            code = _auth_code((await _inspect_page(self, entry, False)).status)
            return FormEvidence(code == AuthCode.READY, code)
        except Exception:
            return FormEvidence(False, AuthCode.UNREACHABLE)

    async def authenticate(self, credentials, entry=None):
        route = await self._bound_route()
        if route is None or entry != self.config.entry_url:
            return AuthCode.CANCELLED
        armed = submitted = False
        access_id = parse_qs(urlsplit(entry).query)["ac_id"]

        async def allow_request(request):
            nonlocal submitted
            if await _read_request(request):
                return True
            if not armed or request.method != "GET" or request.resource_type not in ("xhr", "fetch", "script"):
                return False
            url = urlsplit(request.url)
            if url.path == "/cgi-bin/get_challenge":
                return not submitted and await self._bound_route() == route
            if url.path != "/cgi-bin/srun_portal" or submitted:
                return False
            query = parse_qs(url.query)
            if query.get("action") != ["login"] or query.get("ac_id") != access_id:
                return False
            if await self._bound_route() != route or submitted:
                return False
            submitted = True
            return True

        try:
            async with self._context(request_policy=allow_request) as context:
                page = await _open_page(self, context, entry)
                code = _auth_code(await _page_status(self, page))
                if code != AuthCode.READY:
                    return code
                fields = await _login_fields(self, page)
                if not fields or await self._bound_route() != route:
                    return AuthCode.CANCELLED
                if human := await self._human_condition(page):
                    return human
                username, password, login = fields
                await username.fill(credentials.username)
                await password.fill(credentials.password)
                code = _auth_code(await _page_status(self, page))
                if code != AuthCode.READY:
                    return code
                if await self._bound_route() != route:
                    return AuthCode.CANCELLED
                armed = True
                await login.click()
                for attempt in range(30):
                    if await self._bound_route() != route:
                        return AuthCode.CANCELLED
                    if submitted and attempt % 4 == 0 and await self._session_active(route):
                        return AuthCode.SESSION_ACTIVE
                    code = _auth_code(await _page_status(self, page))
                    if code == AuthCode.SESSION_ACTIVE:
                        return code
                    if human := await self._human_condition(page):
                        return human
                    if code == AuthCode.CAPTCHA:
                        return code
                    await asyncio.sleep(0.5)
        except Exception:
            if not submitted:
                return AuthCode.UNREACHABLE
        if await self._bound_route() != route:
            return AuthCode.CANCELLED
        if submitted and await self._session_active(route):
            return AuthCode.SESSION_ACTIVE
        return AuthCode.LOGIN_UNCONFIRMED


async def _inspect(entry, network, *, include_structure, binding=None):
    try:
        host, _ = _parse_entry(entry)
        config = portal_config(entry)
    except ValueError:
        return SrunEvidence(SessionStatus.INVALID_ENTRY)
    network = network if network is not None else WindowsNetwork()
    route_args = (network, host, binding) if binding is not None else (network, host)
    adapter = await asyncio.to_thread(_route_adapter, *route_args)
    if adapter is None:
        return SrunEvidence(SessionStatus.ROUTE_NOT_CONFIRMED)
    try:
        with TemporaryDirectory(prefix="portal-relink-srun-") as profile:
            browser = BrowserAuthenticator(config, Path(profile))
            evidence = await asyncio.wait_for(_inspect_page(browser, entry, include_structure), 25)
    except Exception:
        return SrunEvidence(SessionStatus.PORTAL_UNAVAILABLE)
    current = await asyncio.to_thread(_route_adapter, *route_args)
    return evidence if current == adapter else SrunEvidence(SessionStatus.NETWORK_CHANGED)


async def inspect_session(entry, network=None, *, binding=None):
    return (await _inspect(entry, network, include_structure=False, binding=binding)).status


async def capture_page(entry, network=None, *, binding=None):
    return await _inspect(entry, network, include_structure=True, binding=binding)
