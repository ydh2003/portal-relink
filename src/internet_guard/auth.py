import asyncio
import os
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from .models import AuthCode, FormEvidence
from .reports import sanitize_structure


def browser_path():
    root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2]))
    bundled = root / "browsers"
    if bundled.exists():
        return bundled
    return Path(__file__).resolve().parents[2] / ".cache" / "browsers"


class BrowserAuthenticator:
    def __init__(self, config, profile: Path):
        self.config, self.profile = config, profile
        self.lock = asyncio.Lock()

    @asynccontextmanager
    async def _context(self, visible=False, request_policy=None):
        from playwright.async_api import async_playwright
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(browser_path())
        env = {k: v for k, v in os.environ.items() if k.upper() not in
               {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}}
        async with async_playwright() as pw:
            context = await pw.chromium.launch_persistent_context(
                str(self.profile), headless=not visible, args=["--no-proxy-server", "--disable-background-networking",
                    "--disable-component-update", "--disable-sync", "--disable-default-apps"], env=env,
                service_workers="block", accept_downloads=False, ignore_https_errors=False,
                locale="zh-CN", timeout=20000)
            context._guard_navigation_away = False
            def observe_navigation(request):
                # Browser redirects do not always re-enter the route handler.
                # Observe the destination as well, retaining only a safe flag.
                try:
                    if (request.is_navigation_request() and request.frame.parent_frame is None
                            and not self.config.trusted(request.url)):
                        context._guard_navigation_away = True
                except Exception:
                    pass
            context.on("request", observe_navigation)
            async def restrict(route):
                request = route.request
                if not self.config.trusted(request.url):
                    if request.is_navigation_request() and request.frame.parent_frame is None:
                        # Track only the fact of leaving the trusted origin,
                        # not the destination/session URL. Still block it.
                        context._guard_navigation_away = True
                    await route.abort()
                elif request_policy is None:
                    await route.continue_()
                elif not await request_policy(request):
                    await route.abort()
                else:
                    try:
                        response = await route.fetch(max_redirects=0, timeout=5000)
                    except Exception:
                        await route.abort()
                        return
                    # Browser route interceptors do not inspect every redirect hop.
                    # Scoped portal flows allow same-origin script navigation.
                    if 300 <= response.status < 400:
                        await route.abort()
                    else:
                        await route.fulfill(response=response)
            await context.route("**/*", restrict)
            if request_policy is not None:
                await context.route_web_socket("**/*", lambda websocket: websocket.close())
            context.set_default_timeout(4000)
            try:
                yield context
            finally:
                await context.close()

    async def _visible_one(self, frame, selector):
        items = frame.locator(selector)
        visible = []
        count = await items.count()
        if count > 30:
            return None  # never claim uniqueness after inspecting only a prefix
        for i in range(count):
            item = items.nth(i)
            if await item.is_visible():
                visible.append(item)
        return visible[0] if len(visible) == 1 else None

    async def _fields(self, page):
        matches = []
        for frame in self._frames(page):
            if not self.config.trusted(frame.url):
                continue
            try:
                user = await self._visible_one(frame, self.config.username_selector)
                password = await self._visible_one(frame, self.config.password_selector)
                submit = await self._visible_one(frame, self.config.submit_selector)
            except Exception:
                continue  # detached frame/DOM swap; never submit a guessed target
            if (user and password and submit and await user.is_editable() and await password.is_editable()
                    and await submit.is_enabled() and await self._auth_context(frame, submit)):
                matches.append((frame, user, password, submit))
        return matches[0] if len(matches) == 1 else None

    async def _auth_context(self, frame, submit):
        # Same host is insufficient: /self/ may also expose a username/password
        # form. Accept only the calibrated CAS path or a form targeting it.
        if not self.config.trusted(frame.url):
            return False
        if urlsplit(frame.url).path == self.config.auth_path:
            return True
        try:
            action = await submit.evaluate("el => el.closest('form')?.action || ''")
            return self.config.trusted(action) and urlsplit(action).path == self.config.auth_path
        except Exception:
            return False

    def _frames(self, page):
        # Official portal may use a same-origin iframe OR a CAS popup window.
        return [frame for item in page.context.pages if not item.is_closed()
                for frame in item.frames if not frame.is_detached()]

    async def _structure(self, page):
        reports = []
        for frame in self._frames(page)[:10]:
            if not self.config.trusted(frame.url):
                continue
            try:
                # Read only structural attributes. In particular, no .value,
                # hidden fields, outerHTML, cookies or body text enters evidence.
                data = await frame.evaluate("""() => {
                    const visible = el => { const s = getComputedStyle(el), r = el.getBoundingClientRect();
                        return s.visibility !== 'hidden' && s.display !== 'none' && r.width > 0 && r.height > 0; };
                    const metadata = (el, index) => ({index, tag: el.tagName.toLowerCase(),
                        type: (el.getAttribute('type') || (el.tagName === 'INPUT' ? 'text' : 'button')).toLowerCase(),
                        name: el.getAttribute('name'), id: el.id, enabled: !el.disabled,
                        editable: !el.disabled && !el.readOnly, placeholder: el.getAttribute('placeholder')});
                    const inputs = [...document.querySelectorAll('input')].map((el, index) => ({el, index}))
                        .filter(x => x.el.type !== 'hidden' && visible(x.el));
                    const buttons = [...document.querySelectorAll('button, input[type=submit], input[type=button], [role=button]')]
                        .map((el, index) => ({el, index})).filter(x => visible(x.el));
                    return {visible_inputs: inputs.slice(0, 20).map(x => metadata(x.el, x.index)),
                        visible_buttons: buttons.slice(0, 10).map(x => ({...metadata(x.el, x.index),
                            label: (x.el.tagName === 'INPUT' ? x.el.getAttribute('aria-label') : x.el.textContent)?.slice(0, 80),
                            form_action: x.el.closest('form')?.action || ''})),
                        controls_truncated: inputs.length > 20 || buttons.length > 10};
                }""")
                for button in data["visible_buttons"]:
                    action = button.pop("form_action", "")
                    button["form_auth_path_matches"] = self.config.trusted(action) and urlsplit(action).path == self.config.auth_path
                data.update(trusted_frame=True, frame_path=urlsplit(frame.url).path,
                    frame_kind="iframe" if frame.parent_frame else "main" if frame.page == page else "popup",
                    auth_path_matches=urlsplit(frame.url).path == self.config.auth_path,
                    rule_matches=await self._rule_summary(frame))
                reports.append(data)
            except Exception:
                continue
        return tuple(sanitize_structure(reports))

    async def _rule_summary(self, frame):
        matches = {}
        for role, selector in (("username", self.config.username_selector), ("password", self.config.password_selector),
                               ("submit", self.config.submit_selector)):
            rule = {"total": 0, "visible": 0, "usable": 0, "scan_truncated": False, "selector_error": False}
            try:
                items = frame.locator(selector)
                rule["total"] = await items.count()
                rule["scan_truncated"] = rule["total"] > 30
                for i in range(min(rule["total"], 30)):
                    item = items.nth(i)
                    if await item.is_visible():
                        rule["visible"] += 1
                        if await (item.is_enabled() if role == "submit" else item.is_editable()):
                            rule["usable"] += 1
            except Exception:
                rule["selector_error"] = True
            matches[role] = rule
        return matches

    async def _human_condition(self, page):
        for frame in self._frames(page):
            if not self.config.trusted(frame.url):
                continue
            for selector in ('input[name="captcha_code"]', 'input[placeholder*="验证码"]',
                             'iframe[src*="captcha"]', '[class*="captcha"] canvas', '[class*="captcha"] img'):
                locator = frame.locator(selector)
                for i in range(min(await locator.count(), 10)):
                    if await locator.nth(i).is_visible():
                        return AuthCode.CAPTCHA
            try:
                text = (await frame.locator("body").inner_text(timeout=2000))[:30000]
            except Exception:
                continue
            if any(word in text for word in ("请完成安全验证", "拖动滑块", "滑动验证")):
                return AuthCode.CAPTCHA
            if any(word in text for word in ("密码错误", "用户名或密码错误", "账号或密码错误", "账号不存在")):
                return AuthCode.CREDENTIAL_ERROR
            if any(word in text for word in ("账户欠费", "账号欠费", "已欠费", "账号已冻结", "账号已禁用", "账号已过期", "超过设备数")):
                return AuthCode.ACCOUNT_RESTRICTED
        return None

    async def _navigate(self, page, entry):
        if not self.config.trusted(entry):
            raise ValueError("untrusted_entry")
        await page.goto(entry, wait_until="domcontentloaded", timeout=20000)
        if not self.config.trusted(page.url):
            raise ValueError("untrusted_navigation")

    async def inspect(self, entry=None):
        async with self.lock:
            context = None
            structure = ()
            try:
                async with self._context() as context:
                    page = context.pages[0] if context.pages else await context.new_page()
                    await self._navigate(page, entry or self.config.entry_url)
                    deadline = time.monotonic() + 15
                    while time.monotonic() < deadline:
                        try:
                            structure = await asyncio.wait_for(self._structure(page), 3)
                        except TimeoutError:
                            pass  # retain the last safe snapshot, never wait indefinitely
                        human = await self._human_condition(page)
                        if human:
                            return FormEvidence(False, human, structure)
                        if await self._fields(page):
                            return FormEvidence(True, AuthCode.READY, structure)
                        if context._guard_navigation_away:
                            return FormEvidence(False, AuthCode.PAGE_CHANGED, structure, detail="navigation_away")
                        await asyncio.sleep(0.5)
                    return FormEvidence(False, AuthCode.PAGE_CHANGED, structure)
            except asyncio.CancelledError:
                raise
            except ValueError:
                if context and context._guard_navigation_away:
                    return FormEvidence(False, AuthCode.PAGE_CHANGED, structure, detail="navigation_away")
                return FormEvidence(False, AuthCode.PAGE_CHANGED, structure)
            except Exception:
                if context and context._guard_navigation_away:
                    return FormEvidence(False, AuthCode.PAGE_CHANGED, structure, detail="navigation_away")
                return FormEvidence(False, AuthCode.UNREACHABLE, structure)

    async def authenticate(self, credentials, entry=None):
        async with self.lock:
            try:
                async with self._context() as context:
                    page = context.pages[0] if context.pages else await context.new_page()
                    await self._navigate(page, entry or self.config.entry_url)
                    deadline = time.monotonic() + 15
                    fields = None
                    while time.monotonic() < deadline:
                        human = await self._human_condition(page)
                        if human:
                            return human
                        fields = await self._fields(page)
                        if fields:
                            break
                        await asyncio.sleep(0.5)
                    if not fields:
                        return AuthCode.PAGE_CHANGED
                    frame, user, password, submit = fields
                    if not await self._auth_context(frame, submit):
                        return AuthCode.PAGE_CHANGED
                    await user.fill(credentials.username)
                    if not await self._auth_context(frame, submit):
                        return AuthCode.PAGE_CHANGED
                    await password.fill(credentials.password)
                    if not await self._auth_context(frame, submit) or not await self._fields(page):
                        return AuthCode.PAGE_CHANGED
                    await submit.click()
                    deadline = time.monotonic() + 25
                    while time.monotonic() < deadline:
                        await asyncio.sleep(0.5)
                        human = await self._human_condition(page)
                        if human:
                            return human
                        if not await self._fields(page):
                            # This is only "submitted", never proof that the Internet works.
                            return AuthCode.SUBMITTED
                    return AuthCode.UNREACHABLE
            except asyncio.CancelledError:
                raise
            except ValueError:
                return AuthCode.PAGE_CHANGED
            except Exception:
                return AuthCode.UNREACHABLE

    async def manual(self, stop_event=None, entry=None):
        async with self.lock:
            async with self._context(visible=True) as context:
                page = context.pages[0] if context.pages else await context.new_page()
                await self._navigate(page, entry or self.config.entry_url)
                deadline = time.monotonic() + 300
                while context.pages and time.monotonic() < deadline and not (stop_event and stop_event.is_set()):
                    await asyncio.sleep(0.5)
