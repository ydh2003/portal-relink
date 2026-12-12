"""Offline end-to-end acceptance using loopback only and simulated proxy settings."""
import asyncio
import dataclasses
import logging
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit
from http.cookies import SimpleCookie

from .auth import BrowserAuthenticator
from .clash import ClashState
from .config import Config, ProbeSpec
from .guard import Guard
from .entry import inspect_current_login
from .models import AuthCode, Credentials, FormEvidence, NetworkSnapshot, State
from .probes import Connectivity
from .recovery import JournalStore, ProxyCoordinator
from .reports import ReportStore
from .system_proxy import SystemProxy
from .security import CredentialVault


class MockPortal:
    def __init__(self, require_bootstrap=False):
        self.online = False
        self.tokens = set()
        self.submissions = 0
        self.require_bootstrap = require_bootstrap
        self.flow_tokens = set()
        self.sessions = set()
        self.initializations = 0
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def send(self, body, status=200, location=None, cookie=None):
                payload = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                if location:
                    self.send_header("Location", location)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                path = urlsplit(self.path).path
                if path == "/bootstrap":
                    flow = secrets.token_hex(16)
                    owner.flow_tokens.add(flow)
                    suffix = "&captcha=1" if "captcha=1" in self.path else ""
                    self.send("", 302, "/initialize?flowSessionId=" + flow + suffix)
                elif path == "/initialize":
                    flow = parse_qs(urlsplit(self.path).query).get("flowSessionId", [""])[0]
                    if flow not in owner.flow_tokens:
                        self.send("", 302, "http://127.0.0.1:65533/outside")
                        return
                    owner.flow_tokens.remove(flow)
                    session = secrets.token_hex(16)
                    owner.sessions.add(session)
                    owner.initializations += 1
                    target = "/login?captcha=1" if "captcha=1" in self.path else "/login"
                    self.send("", 302, target, cookie="portal_session=" + session + "; Path=/; HttpOnly; SameSite=Lax")
                elif path == "/internet":
                    self.send("ONLINE" if owner.online else "", 200 if owner.online else 302,
                              None if owner.online else "/login")
                elif path == "/connected":
                    self.send("您已成功连接网络")
                elif path == "/leave":
                    self.send("", 302, "http://127.0.0.1:65533/outside")
                elif path == "/login":
                    cookies = SimpleCookie(self.headers.get("Cookie", ""))
                    session = cookies.get("portal_session")
                    if owner.require_bootstrap and (not session or session.value not in owner.sessions):
                        self.send("", 302, "http://127.0.0.1:65533/outside")
                        return
                    token = secrets.token_hex(16)
                    owner.tokens.add(token)
                    captcha = '<input name="captcha_code" placeholder="验证码">' if "captcha" in self.path else ""
                    error = '<p>用户名或密码错误</p>' if "wrong" in self.path else ""
                    self.send('<!doctype html><meta charset="utf-8">' + error +
                        '<form method="post" action="/login"><input name="username">'
                        '<input name="password" type="password">'
                        '<input name="execution" type="hidden">' + captcha +
                        '<button type="submit">立即登录</button></form>'
                        '<script>document.querySelector("[name=execution]").value="' + token + '";</script>')
                else:
                    self.send("not found", 404)

            def do_POST(self):
                owner.submissions += 1
                body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 8192)).decode()
                fields = parse_qs(body)
                token = fields.get("execution", [""])[0]
                valid = token in owner.tokens
                owner.tokens.discard(token)
                if valid and fields.get("username") == ["test-account"] and fields.get("password") == ["test-password"]:
                    owner.online = True
                    self.send("", 303, "/connected")
                else:
                    self.send("", 303, "/login?wrong=1")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True)
        self.origin = "http://127.0.0.1:" + str(self.server.server_port)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class MockSystem:
    def __init__(self):
        self.state = SystemProxy(3, "127.0.0.1:7897", "<local>")
        self.writes = []

    def read(self):
        return self.state

    def set_flags(self, flags):
        self.writes.append(flags)
        self.state = dataclasses.replace(self.state, flags=flags)


class MockClash:
    def read(self):
        # No real localhost proxy probe; smoke test is isolated from the user's Clash.
        return ClashState(available=True, tun_enabled=False, identity="offline-fixture", proxy_url="")


class MockNetwork:
    def snapshot(self, _cfg):
        return NetworkSnapshot("offline-fixture", "WLAN", "offline-fixture", True, "127.0.0.1", "127.0.0.1", (), 1, 1)

    def wifi_connections(self):
        return (self.snapshot(None),)

    def ethernet(self):
        from .network import EthernetDiagnostics
        return EthernetDiagnostics()


class MockVault:
    def get(self):
        return Credentials("test-account", "test-password")


class MockCredentialStore:
    """Strict Pywin32 boundary simulator; never touches the Windows vault."""
    CRED_TYPE_GENERIC = 1
    CRED_PERSIST_LOCAL_MACHINE = 2
    CRED_MAX_CREDENTIAL_BLOB_SIZE = 2560

    def __init__(self):
        self.data = {}
        self.text_received = False

    def CredWrite(self, data, flags):
        if not isinstance(data["CredentialBlob"], str):
            raise TypeError("credential_write_requires_unicode_text")
        self.text_received = True
        self.data[data["TargetName"]] = {**data, "CredentialBlob": data["CredentialBlob"].encode("utf-16-le")}

    def CredRead(self, target, kind, flags):
        return dict(self.data[target])

    def CredDelete(self, target, kind, flags):
        self.data.pop(target, None)


class InitialInterference:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.first = True

    async def inspect(self, entry):
        if self.first:
            self.first = False
            return FormEvidence(False, AuthCode.UNREACHABLE)
        return await self.wrapped.inspect(entry)

    async def authenticate(self, credentials, entry):
        return await self.wrapped.authenticate(credentials, entry)


def _profile_smoke(directory):
    from .discovery import AutoSwitch, discover_networks
    from .profiles import Profiles, ProfileStore, profile_vault

    profiles = Profiles()
    detected = discover_networks(MockNetwork())
    wifi = detected.suggestion(profiles)
    original = profiles.with_binding(wifi.binding).select(authentication="telecom")
    original = original.with_config(original.config.with_observation(login_form=False))
    other = original.with_auto_switch(True).with_binding(dataclasses.replace(wifi.binding, ssid="other"))
    other = other.select(authentication="telecom")
    with TemporaryDirectory(dir=directory) as temp:
        store = ProfileStore(Path(temp))
        store.save_profiles(other)
        saved = store.load_profiles()
        restored = saved.with_binding(wifi.binding)
    gate = AutoSwitch()
    stable = gate.observe(saved, detected, now=0) is None and gate.observe(saved, detected, now=4) == wifi
    gate.hold(detected)
    return {"local_network_suggestion": wifi.access == "wifi" and not profiles.saved,
            "switch_only_with_consent": detected.automatic(original) is None and stable,
            "manual_pause_preserved": all(gate.observe(saved, detected, now=t) is None for t in (8, 12)),
            "network_profile_isolation": not other.config.setup_ready and
                profile_vault(original.config).target != profile_vault(other.config).target,
            "network_profile_roundtrip": len(restored.saved) == 2 and restored.config.prechecked and
                restored.authentication == "telecom" and not restored.config.enabled}


async def smoke(directory: Path):
    import tkinter
    window = tkinter.Tk()
    try:
        window.withdraw()
        window.update_idletasks()
        tcl_version = window.tk.call("info", "patchlevel")
    finally:
        window.destroy()
    directory.mkdir(parents=True, exist_ok=True)
    cases = {"bundled_tk_window": True}
    cases.update(_profile_smoke(directory))
    native_api = CredentialVault()._api()  # import only: do not read/write real entries
    cases["windows_credential_component"] = callable(native_api.CredWrite) and callable(native_api.CredRead)
    credential_store = MockCredentialStore()
    vault = CredentialVault(backend=credential_store)
    vault.set("test-account", "test-password")
    cases["credential_unicode_payload"] = credential_store.text_received
    cases["credential_readback"] = vault.get() == Credentials("test-account", "test-password")
    vault.delete()
    cases["credential_simulated_cleanup"] = not credential_store.data
    cases.update(await _exercise_reconnect(directory, lambda _: None, include_report=True))
    return {"ok": all(cases.values()), "cases": cases, "tk_version": tcl_version,
            "model_calls": 0, "external_network_calls": 0, "real_credentials_used": False,
            "real_proxy_changed": False, "real_login_tested": False, "credential_store_simulated": True}


async def simulate_reconnect(progress):
    """Run independently of the desktop guard, including its vault, profile and recovery journal."""
    with TemporaryDirectory(prefix="portal-relink-demo-") as directory:
        cases = await _exercise_reconnect(Path(directory), progress, include_report=False)
        return all(cases.values())


async def _exercise_reconnect(directory, progress, *, include_report):
    cases = {}
    with MockPortal(require_bootstrap=True) as portal:
        # This config exists only in memory; it can never enable production auto-auth.
        cfg = Config(interface_guid="offline-fixture", ssid="offline-fixture",
                     portal_origin=portal.origin, entry_url=portal.origin + "/login", auth_path="/login", failure_threshold=1,
                     verify_delay=0, probes=[ProbeSpec(portal.origin + "/internet", body="ONLINE")])
        auth = BrowserAuthenticator(cfg, directory / "smoke-browser")
        snapshot = MockNetwork().snapshot(cfg)
        probes = Connectivity(cfg, bootstrap_url=portal.origin + "/bootstrap")
        progress("1/3 · 模拟正常联网，检查是否会误登录…")
        portal.online = True
        online = await inspect_current_login(cfg, MockNetwork(), probes, auth)
        cases["online_precheck"] = online.code == AuthCode.ONLINE_CHECKED and not online.ready
        cfg = cfg.with_observation(login_form=False)
        cfg.enabled = True
        probes.config = auth.config = cfg
        system = MockSystem()
        journal = JournalStore(directory / "smoke-journal.json", encrypt=False)
        coordinator = ProxyCoordinator(system, MockClash(), journal)
        verified = []
        guard = Guard(cfg, MockNetwork(), probes, InitialInterference(auth), coordinator, MockVault(),
                      on_setup_verified=verified.append)
        guard.log = logging.getLogger("portal_relink_simulation")
        await guard.tick()
        cases["no_login_during_precheck"] = (guard.status.state == State.ONLINE and not verified
                                             and not portal.initializations and not portal.submissions)
        progress("2/3 · 模拟掉线，检查表单和验证码处理…")
        portal.online = False
        cases["portal_redirect_not_online"] = not (await probes.check(snapshot)).online
        evidence = await inspect_current_login(cfg, MockNetwork(), probes, auth)
        cases["unique_login_controls"] = evidence.ready
        cases["fresh_entry_initialization"] = portal.initializations == 1 and evidence.entry_source == "network_redirect"
        if include_report:
            report_path = ReportStore(directory / "reports").save(evidence)
            cases["local_inspection_report"] = report_path.exists() and bool(evidence.structure[0]["visible_buttons"])
            # Exercise the native FILETIME conversion without reading any credentials.
            import win32file
            cases["windows_native_filetime_conversion"] = bool(win32file.FindFilesW(str(report_path)))
        captcha_probes = Connectivity(cfg, bootstrap_url=portal.origin + "/bootstrap?captcha=1")
        captcha_entry = await captcha_probes.discover_entry(snapshot)
        cases["captcha_no_submission"] = (await auth.inspect(captcha_entry.portal_url)).code == AuthCode.CAPTCHA and portal.submissions == 0
        progress("3/3 · 用测试账号重连，复查模拟网络和代理还原…")
        before_auth = portal.initializations
        await guard.tick()
        cases["first_form_verified"] = verified == [cfg]
        cases["offline_auto_auth"] = guard.status.state == State.ONLINE and portal.submissions == 1
        cases["fresh_flow_before_submission"] = portal.initializations == before_auth + 2
        cases["proxy_restored"] = system.writes == [1, 3] and not coordinator.pending()
        await guard.tick()
        cases["no_repeat_when_online"] = portal.submissions == 1
        # Crash compensation on a new controller instance, still simulated settings.
        await coordinator.disable_system()
        restarted = ProxyCoordinator(system, MockClash(), journal)
        cases["restart_compensation"] = (await restarted.restore()).complete and system.state.flags == 3
    return cases
