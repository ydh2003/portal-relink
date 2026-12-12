import tkinter
import os
import subprocess
import sys
import time
import asyncio
import threading
import json

import pytest


@pytest.fixture(autouse=True)
def isolate_saved_account(monkeypatch):
    from internet_guard.network import WindowsNetwork, EthernetDiagnostics
    from internet_guard.security import CredentialVault

    monkeypatch.setattr(CredentialVault, "saved_username", lambda _vault: "")
    monkeypatch.setattr(WindowsNetwork, "wifi_connections", lambda _: ())
    monkeypatch.setattr(WindowsNetwork, "ethernet", lambda _: EthernetDiagnostics())


def isolated_ui_case(name, tmp_path):
    # Production creates one Tk application per process. Repeated destroyed Tk
    # interpreters in the development runtime can retain stale resource state;
    # run each desktop lifecycle in a fresh process, matching production.
    if os.environ.get("INTERNET_GUARD_UI_CHILD"):
        return False
    env = {**os.environ, "INTERNET_GUARD_UI_CHILD": "1", "PYTHONIOENCODING": "utf-8"}
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/test_ui.py::" + name,
                             "--basetemp", str(tmp_path / "child")], env=env, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=40)
    assert result.returncode == 0, result.stdout + result.stderr
    return True


def test_settings_default_disabled_and_clean_shutdown(tmp_path, monkeypatch):
    if isolated_ui_case("test_settings_default_disabled_and_clean_shutdown", tmp_path):
        return
    import pystray
    from internet_guard.app import DesktopApp
    from internet_guard.network import WindowsNetwork
    from conftest import FakeNetwork
    original = tkinter.Tk.__init__
    def hidden(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.withdraw()
    monkeypatch.setattr(tkinter.Tk, '__init__', hidden)
    class Icon:
        def __init__(self, *args, **kwargs):
            pass
        def run_detached(self):
            pass
        def stop(self):
            pass
        def notify(self, *args):
            pass
    monkeypatch.setattr(pystray, 'Icon', Icon)
    monkeypatch.setattr(WindowsNetwork, 'snapshot', lambda self, cfg: FakeNetwork().snapshot(cfg))
    app = DesktopApp(tmp_path / 'ui-data')
    assert not app.config.enabled
    assert not app.profiles.binding.ready("wifi")
    assert app.vars["entry_url"].get() == ""
    assert not app.config.setup_ready
    app.ui.hero_toggle_btn.invoke()
    assert app.ui.active_page == "connect"
    app.root.update_idletasks()
    app.root.after(200, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
    app.run()
    app.thread.join(timeout=5)
    assert not app.thread.is_alive()


def test_verification_progress_results_and_timeout(tmp_path, monkeypatch):
    if isolated_ui_case("test_verification_progress_results_and_timeout", tmp_path):
        return
    import pystray
    from internet_guard.app import DesktopApp
    from internet_guard.auth import BrowserAuthenticator
    from internet_guard.config import Config, ConfigStore
    from internet_guard.models import AuthCode, FormEvidence, ProbeBatch, ProbeKind, ProbeResult
    from internet_guard.network import WindowsNetwork
    from internet_guard.probes import Connectivity
    from internet_guard.recovery import RestoreResult
    from conftest import FakeNetwork
    original = tkinter.Tk.__init__
    def hidden(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.withdraw()
    monkeypatch.setattr(tkinter.Tk, "__init__", hidden)
    class Icon:
        def __init__(self, *_args, **_kwargs):
            pass
        def run_detached(self):
            pass
        def stop(self):
            pass
        def notify(self, *_args):
            pass
    monkeypatch.setattr(pystray, "Icon", Icon)
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda *_: FakeNetwork().current)
    async def captive(*_args, **_kwargs):
        return ProbeBatch((ProbeResult(ProbeKind.CAPTIVE, portal_url="http://portal.fixture/portal/init?sessionId=PRIVATE-UI"),))
    async def discover(*_args, **_kwargs):
        return ProbeResult(ProbeKind.CAPTIVE, portal_url="http://portal.fixture/portal/init?sessionId=PRIVATE-UI")
    monkeypatch.setattr(Connectivity, "check", captive)
    monkeypatch.setattr(Connectivity, "discover_entry", discover)
    directory = tmp_path / "verification-ui"
    ConfigStore(directory).save(Config(interface_guid="test-guid", ssid="fixture-wifi",
                                       portal_origin="http://portal.fixture", entry_url="http://portal.fixture/portal/"))
    app = DesktopApp(directory)
    def reports():
        return sorted(app.reports.directory.glob("inspection-*.json"))
    def last_report():
        return json.loads(reports()[-1].read_text(encoding="utf-8"))
    def pump(predicate, timeout=5):
        deadline = time.monotonic() + timeout
        while not predicate() and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert predicate()
    errors = []
    monkeypatch.setattr(app, "error", errors.append)
    try:
        pump(lambda: "已暂停" in app.status_var.get())
        assert "正在启动" not in app.status_var.get()
        gate = threading.Event()
        calls = []
        async def controlled(_self, _entry):
            calls.append(_entry)
            while not gate.is_set():
                await asyncio.sleep(0.01)
            return FormEvidence(False, AuthCode.PAGE_CHANGED, detail="navigation_away")
        monkeypatch.setattr(BrowserAuthenticator, "inspect", controlled)
        app.page_var.set("页面未验证：page_changed")
        app.verify_page()
        held = app.verify_future
        app.verify_page()
        assert app.verify_future is held
        assert "正在检查" in app.page_var.get() and "page_changed" not in app.page_var.get()
        assert str(app.ui.verify_button.cget("state")) == "disabled"
        pump(lambda: len(calls) == 1)
        assert calls[0] == "http://portal.fixture/portal/init?sessionId=PRIVATE-UI"
        assert calls[0] != app.config.entry_url
        assert not app.config.enabled and not app.config.page_verified
        gate.set()
        pump(lambda: not app.verify_running)
        assert "跳离认证站点" in app.page_var.get()
        assert "认证站点" in app.page_detail_var.get()
        assert "正在检查" not in app.detail_var.get()
        assert str(app.ui.verify_button.cget("state")) == "normal"
        assert "检查报告已保存" in app.report_var.get()
        assert len(reports()) == 1 and last_report()["detail"] == "navigation_away"
        assert not last_report()["credentials_submitted"]
        assert last_report()["entry_source"] == "network_redirect"
        assert "PRIVATE-UI" not in reports()[-1].read_text(encoding="utf-8")

        opened = []
        monkeypatch.setattr(os, "startfile", opened.append)
        app.ui.report_button.invoke()
        assert opened == [str(app.reports.directory)]

        for evidence, expected in ((FormEvidence(True, AuthCode.READY), "已识别登录页"),
                                   (FormEvidence(False, AuthCode.PAGE_CHANGED), "未匹配到"),
                                   (FormEvidence(False, AuthCode.CAPTCHA), "验证码"),
                                   (FormEvidence(False, AuthCode.UNREACHABLE), "无法打开")):
            async def result(_self, _entry, evidence=evidence):
                return evidence
            monkeypatch.setattr(BrowserAuthenticator, "inspect", result)
            app.verify_page()
            assert not app.config.page_verified
            pump(lambda: not app.verify_running)
            assert expected in app.page_var.get()
            assert app.config.page_verified == evidence.ready
            assert not app.config.enabled
            assert last_report()["outcome"] == evidence.code.value

        gate.clear()
        async def success_later(_self, _entry):
            while not gate.is_set():
                await asyncio.sleep(0.01)
            return FormEvidence(True, AuthCode.READY)
        monkeypatch.setattr(BrowserAuthenticator, "inspect", success_later)
        app.verify_page()
        app.vars["entry_url"].set("http://portal.fixture/portal/changed")
        gate.set()
        pump(lambda: not app.verify_running)
        assert "重新检查" in app.page_var.get() and not app.config.page_verified
        assert last_report()["outcome"] == "settings_changed" and not last_report()["ready"]
        app.vars["entry_url"].set(app.config.entry_url)

        gate.clear()
        app.verify_page()
        app.probe_rows[1][0].set("https://different.fixture/")
        gate.set()
        pump(lambda: not app.verify_running)
        assert last_report()["outcome"] == "settings_changed" and not app.config.setup_ready
        app.probe_rows[1][0].set(app.config.probes[1].url)

        gate.clear()
        app.verify_page()
        app.ui.cancel_button.invoke()
        pump(lambda: not app.verify_running)
        assert last_report()["outcome"] == "cancelled" and "已取消" in app.page_detail_var.get()
        assert not app.config.setup_ready and not app.ui.cancel_button.winfo_manager()
        gate.set()

        app.VERIFY_TIMEOUT = 0.05
        async def slow(_self, _entry):
            await asyncio.sleep(10)
        monkeypatch.setattr(BrowserAuthenticator, "inspect", slow)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "检查超时" in app.page_var.get()
        assert str(app.ui.verify_button.cget("state")) == "normal"
        assert last_report()["outcome"] == "timeout"
        assert last_report()["structure"] == []  # no stale form from a previous check

        gate.clear()
        occupied = threading.Event()
        async def hold_busy():
            async with app.guard.busy:
                occupied.set()
                while not gate.is_set():
                    await asyncio.sleep(0.01)
        owner = asyncio.run_coroutine_threadsafe(hold_busy(), app.loop)
        pump(occupied.is_set)
        before = len(calls)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "检查超时" in app.page_var.get() and len(calls) == before
        assert last_report()["outcome"] == "timeout"
        gate.set()
        owner.result(timeout=5)

        app.VERIFY_TIMEOUT = 60
        async def broken(_self, _entry):
            raise RuntimeError("not-for-ui")
        monkeypatch.setattr(BrowserAuthenticator, "inspect", broken)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "检查失败" in app.page_var.get() and "not-for-ui" not in app.page_detail_var.get()
        assert last_report()["outcome"] == "inspection_error"

        original_restore = app.guard.coordinator.restore
        async def restore_pending():
            return RestoreResult(False)
        monkeypatch.setattr(app.guard.coordinator, "restore", restore_pending)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "待还原" in app.page_var.get()
        assert last_report()["outcome"] == "restore_pending"
        monkeypatch.setattr(app.guard.coordinator, "restore", original_restore)

        original_save = app.reports.save
        def save_failed(*_args, **_kwargs):
            raise OSError("PRIVATE-STORAGE-ERROR")
        monkeypatch.setattr(app.reports, "save", save_failed)
        async def page_ready(_self, _entry):
            return FormEvidence(True, AuthCode.READY)
        monkeypatch.setattr(BrowserAuthenticator, "inspect", page_ready)
        report_count = len(reports())
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "已识别登录页" in app.page_var.get()
        assert "保存失败" in app.report_var.get() and "PRIVATE-STORAGE-ERROR" not in app.report_var.get()
        assert len(reports()) == report_count
        assert str(app.ui.verify_button.cget("state")) == "normal" and not app.config.enabled
        monkeypatch.setattr(app.reports, "save", original_save)

        async def online(*_args, **_kwargs):
            return ProbeBatch((ProbeResult(ProbeKind.ONLINE),))
        monkeypatch.setattr(Connectivity, "check", online)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "当前已在线" in app.page_var.get()
        assert last_report()["detail"] == "already_online"
        assert last_report()["outcome"] == "already_online" and not last_report()["ready"]
        assert app.config.page_verified and app.config.probes_verified and not app.config.enabled
        monkeypatch.setattr(Connectivity, "check", captive)
        report_count = len(reports())

        app.vars["auth_path"].set("portal.fixture/portal/")
        app.verify_page()
        assert errors == ["invalid_auth_path"]
        assert not app.verify_running
        assert len(reports()) == report_count  # invalid settings never started a check
    finally:
        gate.set()
        app.root.after(100, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()
        app.thread.join(timeout=5)
    assert not app.thread.is_alive()


def test_online_setup_selfcheck_and_deferred_verification(tmp_path, monkeypatch):
    if isolated_ui_case("test_online_setup_selfcheck_and_deferred_verification", tmp_path):
        return
    from unittest.mock import Mock
    import pystray
    from internet_guard import app as desktop, smoke
    from internet_guard.config import Config, ConfigStore
    from internet_guard.models import AuthCode, Credentials, FormEvidence, ProbeBatch, ProbeKind, ProbeResult, State
    from internet_guard.network import WindowsNetwork
    from internet_guard.probes import Connectivity
    from internet_guard.security import CredentialVault
    from internet_guard.srun import SessionStatus, SrunEvidence
    from conftest import FakeClash, FakeNetwork, FakeSystem

    monkeypatch.setattr(pystray, "Icon", Mock())
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda *_: FakeNetwork().current)
    monkeypatch.setattr(desktop, "WinInetProxy", FakeSystem)
    monkeypatch.setattr(desktop, "ClashClient", lambda _: FakeClash())
    accounts = {}
    monkeypatch.setattr(CredentialVault, "set", lambda v, u, p: accounts.update({v.target: Credentials(u, p)}))
    monkeypatch.setattr(CredentialVault, "get", lambda v: accounts[v.target])
    monkeypatch.setattr(CredentialVault, "saved_username", lambda v: accounts[v.target].username)

    async def online(*_, **kwargs):
        return ProbeBatch((ProbeResult(ProbeKind.ONLINE),) * 2)

    async def active(*_, **kwargs):
        return SrunEvidence(SessionStatus.AUTHENTICATED)

    monkeypatch.setattr(Connectivity, "check", online)
    monkeypatch.setattr(desktop, "capture_page", active)
    directory = tmp_path / "online-ui"
    ConfigStore(directory).save(Config(interface_guid="test-guid", ssid="fixture-wifi", failure_threshold=1,
                                       verify_delay=0, allow_proxy_adjustment=False))
    app = desktop.DesktopApp(directory)
    app.root.withdraw()
    errors = []
    monkeypatch.setattr(app, "error", errors.append)

    def pump(condition):
        deadline = time.monotonic() + 6
        while not condition() and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert condition()

    try:
        app.ui.hero_toggle_btn.invoke()
        app.ui.auth_buttons["telecom"].invoke()
        app.vars["entry_url"].set("https://login.fixture/portal/")
        app.ui.verify_button.invoke()
        pump(lambda: not app.verify_running)
        assert app.config.prechecked and not app.config.page_verified and not app.config.probes_verified
        assert not accounts and not app.active_enabled and "预检通过" in app.page_var.get()
        assert not app.ui.auto_check._enabled and not app.auto_var.get()
        assert app.ui.next_button.winfo_manager()
        app.probe_rows[1][0].set("https://changed.fixture/")
        assert not app.form_ready and not app.ui.next_button.winfo_manager()
        app.probe_rows[1][0].set(app.config.probes[1].url)
        assert app.form_ready
        app.ui.next_button.invoke()
        app.username.set("test-user")
        app.password.set("test-pass")
        app.ui.connection_toggle.invoke()
        pump(lambda: app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert app.active_enabled and app.store.load_profiles().config.prechecked
        saved = app.store.path.read_bytes()
        app.ui.verify_button.invoke()
        pump(lambda: not app.verify_running)
        assert "仅自检" in app.page_detail_var.get() and app.active_enabled
        assert app.store.path.read_bytes() == saved
        pending = app.config
        app.pause()
        app._finish_setup(pending)
        assert not app.active_enabled and app.config.prechecked
        app.resume()
        pump(lambda: app.guard.config is app.config)

        # Simulate a real captive transition using only fake network/browser components.
        fresh = "https://login.fixture/fresh"
        stages = []

        async def check(*_, **kwargs):
            if not stages:
                return ProbeBatch((ProbeResult(ProbeKind.CAPTIVE, portal_url=fresh),))
            return await online()

        async def discover(*_, **kwargs):
            return ProbeResult(ProbeKind.CAPTIVE, portal_url=fresh)

        async def inspect(entry):
            stages.append(("inspect", entry))
            return FormEvidence(True, AuthCode.READY)

        async def authenticate(credentials, entry):
            stages.append(("login", entry))
            return AuthCode.SUBMITTED

        monkeypatch.setattr(app.guard.probes, "discover_entry", discover)
        monkeypatch.setattr(app.guard.auth, "inspect", inspect)
        monkeypatch.setattr(app.guard.auth, "authenticate", authenticate)
        monkeypatch.setattr(app.guard.probes, "check", check)
        app.refresh_status()
        pump(lambda: app.config.page_verified and app.last_guard_status.state == State.ONLINE)
        assert stages == [("inspect", fresh), ("login", fresh)]
        assert app.store.load_profiles().config.probes_verified and not app.config.prechecked
        app.pause()
        app.vars["entry_url"].set("https://another.fixture/")
        assert not app.saved_username and not app.form_ready
        monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *_, **kwargs: False)
        app.ui.auth_buttons["srun"].invoke()
        assert app.profiles.authentication == "telecom" and app.vars["entry_url"].get() == "https://another.fixture/"
        monkeypatch.setattr("tkinter.messagebox.askyesno", lambda *_, **kwargs: True)
        app.ui.auth_buttons["srun"].invoke()
        app.ui.verify_button.invoke()
        pump(lambda: not app.verify_running)
        assert app.profiles.access == "wifi" and app.config.prechecked and not app.config.page_verified
        assert "校园网会话" in app.page_var.get() and app.ui.next_button.winfo_manager()

        async def simulate(progress):
            progress("测试中")
            return True

        monkeypatch.setattr(smoke, "simulate_reconnect", simulate)
        saved = app.store.path.read_bytes()
        app.ui.switch_page("reports")
        app.ui.simulate_button.invoke()
        assert app.ui.simulate_button.cget("state") == "disabled"
        pump(lambda: app.simulation_future is None)
        assert "演练通过" in app.simulation_status.get() and app.store.path.read_bytes() == saved
        assert not errors
    finally:
        app.root.after(100, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()


def test_detect_select_return_and_manage_networks(tmp_path, monkeypatch):
    if isolated_ui_case("test_detect_select_return_and_manage_networks", tmp_path):
        return
    from dataclasses import replace
    from unittest.mock import Mock
    import pystray
    from tkinter import messagebox, simpledialog
    from internet_guard import app as desktop
    from internet_guard.models import Credentials, ProbeBatch, ProbeKind, ProbeResult
    from internet_guard.network import WindowsNetwork
    from internet_guard.probes import Connectivity
    from internet_guard.security import CredentialVault
    from conftest import FakeClash, FakeNetwork, FakeSystem

    native = FakeNetwork()
    first = native.current
    second = replace(first, ssid="Another Wi-Fi")
    vault = {}
    monkeypatch.setattr(WindowsNetwork, "wifi_connections", lambda _: (native.current,))
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda *_: native.current)
    monkeypatch.setattr(pystray, "Icon", Mock())
    monkeypatch.setattr(desktop, "WinInetProxy", FakeSystem)
    monkeypatch.setattr(desktop, "ClashClient", lambda _: FakeClash())
    monkeypatch.setattr(CredentialVault, "set", lambda v, u, p: vault.update({v.target: Credentials(u, p)}))
    monkeypatch.setattr(CredentialVault, "saved_username", lambda v: vault[v.target].username)
    monkeypatch.setattr(CredentialVault, "get", lambda v: vault[v.target])

    async def online(*_, **kwargs):
        return ProbeBatch((ProbeResult(ProbeKind.ONLINE),) * 2)

    monkeypatch.setattr(Connectivity, "check", online)
    app = desktop.DesktopApp(tmp_path / "multi")
    app.root.withdraw()
    errors = []
    monkeypatch.setattr(app, "error", errors.append)

    def pump(condition):
        deadline = time.monotonic() + 6
        while not condition() and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert condition()

    try:
        pump(lambda: app.discovery and not app._detecting)
        assert "使用推荐网络" == app.ui.hero_toggle_btn.cget("text")
        assert not app.store.path.exists() and not app.active_enabled
        # A visible recommendation must be rechecked when clicked.
        native.current = second
        app.ui.hero_toggle_btn.invoke()
        pump(lambda: not app._binding_running and not app._detecting)
        assert errors == ["detected_network_changed"] and not app.store.path.exists()
        assert second.ssid in app.status_var.get()
        app.ui.hero_toggle_btn.invoke()
        pump(lambda: app.profiles.binding.ssid == second.ssid)
        assert app.ui.active_page == "connect" and not app.active_enabled
        app.ui.auth_buttons["telecom"].invoke()
        app.vars["entry_url"].set("https://portal.fixture/login")
        app.ui.verify_button.invoke()
        pump(lambda: not app.verify_running)
        app.username.set("test-account")
        app.password.set("SECRET-TEST")
        app.ui.connection_save.invoke()
        assert app.config.prechecked and app.saved_username == "test-account"
        before = app.store.path.read_bytes()
        assert b"SECRET-TEST" not in before and b"test-account" not in before
        native.current = first
        app.ui.scan_button.invoke()
        pump(lambda: not app._detecting and app.discovery.choices[0].binding.ssid == first.ssid)
        assert app.store.path.read_bytes() == before and app.profiles.binding.ssid == second.ssid
        app.ui.detected_rows[0]["use"].invoke()
        pump(lambda: app.profiles.binding.ssid == first.ssid)
        app.ui.auth_buttons["telecom"].invoke()
        app.vars["entry_url"].set("https://portal.fixture/login")
        assert not app.form_ready and not app.saved_username and not app.password.get()
        app.ui.connection_save.invoke()
        app.ui.manage_button.invoke()
        assert len(app.ui.saved_rows) == 2
        monkeypatch.setattr(simpledialog, "askstring", lambda *_, **kw: "宿舍")
        app.ui.saved_rows[1]["rename"].invoke()
        assert app.ui.saved_rows[1]["title"].cget("text") == "宿舍"
        app.ui.saved_rows[1]["use"].invoke()
        pump(lambda: app.guard.config is app.config)
        assert app.profiles.current.title == "宿舍" and app.profiles.authentication == "telecom"
        assert app.saved_username == "test-account" and app.form_ready and not app.active_enabled
        assert app.guard.vault.target in vault and not app.guard.config.target(native.current)
        app.ui.toggle_advanced()
        app.toggle_theme()
        app.root.update_idletasks()
        monkeypatch.setattr(messagebox, "askyesno", lambda *_, **kw: False)
        app.ui.saved_rows[1]["forget"].invoke()
        assert len(app.profiles.saved) == 2
        monkeypatch.setattr(messagebox, "askyesno", lambda *_, **kw: True)
        app.ui.saved_rows[1]["forget"].invoke()
        assert len(app.profiles.saved) == 1 and app.saved_username == "test-account"
        app.ui.saved_rows[0]["forget"].invoke()
        assert not app.store.load_profiles().saved and not app.saved_username and not app.active_enabled
        assert len(vault) == 1 and errors == ["detected_network_changed"]
    finally:
        app.root.after(100, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()


def test_auto_switch_in_tray_and_manual_override(tmp_path, monkeypatch):
    if isolated_ui_case("test_auto_switch_in_tray_and_manual_override", tmp_path):
        return
    from dataclasses import replace
    from unittest.mock import Mock
    import pystray
    from internet_guard import app as desktop
    from internet_guard.models import Credentials, ProbeBatch, ProbeKind, ProbeResult, State
    from internet_guard.network import WindowsNetwork
    from internet_guard.probes import Connectivity
    from internet_guard.profiles import NetworkBinding, Profiles, ProfileStore, profile_vault
    from internet_guard.security import CredentialVault
    from conftest import FakeClash, FakeNetwork, FakeSystem

    native = FakeNetwork()
    first = native.current
    second = replace(first, ssid="other-wifi")
    directory = tmp_path / "auto"
    accounts = {}
    profiles = Profiles()
    for index, snap in enumerate((first, second)):
        profiles = profiles.with_binding(NetworkBinding(snap.guid, snap.alias, snap.ssid))
        cfg = replace(profiles.config, portal_origin="https://login.fixture", entry_url="https://login.fixture/")
        profiles = profiles.with_config(cfg.with_observation(login_form=False)).with_auto_switch(index == 0)
        accounts[profile_vault(cfg).target] = Credentials(f"fixture-{index}", "test-only-secret")
    ProfileStore(directory).save_profiles(profiles)
    monkeypatch.setattr(WindowsNetwork, "wifi_connections", lambda _: (native.current,))
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda *_: native.current)
    monkeypatch.setattr(pystray, "Icon", Mock())
    monkeypatch.setattr(desktop, "WinInetProxy", FakeSystem)
    monkeypatch.setattr(desktop, "ClashClient", lambda _: FakeClash())
    monkeypatch.setattr(CredentialVault, "get", lambda v: accounts[v.target])
    monkeypatch.setattr(CredentialVault, "saved_username", lambda v: accounts[v.target].username)

    async def online(*_, **kwargs):
        return ProbeBatch((ProbeResult(ProbeKind.ONLINE),) * 2)

    monkeypatch.setattr(Connectivity, "check", online)
    app = desktop.DesktopApp(directory)
    errors = []
    monkeypatch.setattr(app, "error", errors.append)

    def pump(condition):
        deadline = time.monotonic() + 8
        while not condition() and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert condition()

    def scan():
        # Toggling consent also requests a scan, possibly of the previous adapter.
        pump(lambda: not app._detecting and app._auto_future is None)
        app.refresh_networks()
        pump(lambda: not app._detecting and app._auto_future is None)

    def running(snap):
        return (app.config.ssid == snap.ssid and app.active_enabled and app.config is app.guard.config
                and app.last_guard_status and app.last_guard_status.state == State.ONLINE)

    try:
        # Real startup timer and hidden window: no UI refresh or manual rescan.
        assert app.root.state() == "withdrawn" and not app.auto_var.get()
        pump(lambda: running(first) and app._auto_future is None)
        assert app.auto_var.get() and app.saved_username == "fixture-0"
        assert app.guard.vault.target == profile_vault(app.config).target
        assert not app.store.load_profiles().others[0].auto_switch
        app.auto_switch.STABLE_SECONDS = 0  # drive the rest with explicit samples
        app.ui.auto_check._toggle()
        assert app.active_enabled and not app.store.load_profiles().current.auto_switch
        app.ui.auto_check._toggle()
        assert app.active_enabled and app.store.load_profiles().current.auto_switch
        app.pause()
        pump(lambda: app.guard.config is app.config)
        scan()
        scan()
        assert not app.active_enabled
        app.use_saved_network(profiles.binding)
        assert not app.auto_var.get() and app.ui.auto_check._enabled
        app.ui.auto_check._toggle()
        assert app.store.load_profiles().current.auto_switch
        app.ui.manage_button.invoke()
        assert all("自动守护" in row["subtitle"].cget("text") for row in app.ui.saved_rows)
        native.current = second
        app.auto_switch.STABLE_SECONDS = 10
        scan()
        assert app.ui.hero_toggle_btn.cget("text") == "本次暂不开启"
        app.ui.hero_toggle_btn.invoke()
        app.auto_switch.STABLE_SECONDS = 0
        scan()
        scan()
        assert not app.active_enabled and app.auto_var.get()
        app.ui.auto_check._toggle()
        app.ui.auto_check._toggle()
        scan()
        scan()
        pump(lambda: running(second))
        assert app.saved_username == "fixture-1" and app.guard.vault.target == profile_vault(app.config).target

        native.current = first
        scan()
        scan()
        pump(lambda: running(first))
        assert app.saved_username == "fixture-0" and app.auto_var.get()
        assert not any(cfg.enabled for item in app.profiles.others for cfg in item.configs.values())
        app.pause()
        app.password.set("unsaved-input")
        native.current = second
        scan()
        scan()
        assert not app.active_enabled and app.config.ssid == first.ssid and app.password.get() == "unsaved-input"
        app.password.set("")
        accounts.pop(profile_vault(profiles.config).target)
        before = app.store.path.read_bytes()
        scan()
        scan()
        assert "凭据" in app.auto_notice and not app.active_enabled and not errors
        app.icon.notify.assert_called_once()
        assert before == app.store.path.read_bytes() and b"test-only-secret" not in before
    finally:
        app.root.after(100, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()


def test_corrupt_config_does_not_skip_recovery_worker(tmp_path, monkeypatch):
    if isolated_ui_case("test_corrupt_config_does_not_skip_recovery_worker", tmp_path):
        return
    import pystray
    from internet_guard.app import DesktopApp
    directory = tmp_path / "broken-ui"
    directory.mkdir()
    (directory / "config.json").write_text("{broken", encoding="utf-8")
    class Icon:
        def __init__(self, *_args, **_kwargs):
            pass
        def run_detached(self):
            pass
        def stop(self):
            pass
    monkeypatch.setattr(pystray, "Icon", Icon)
    app = DesktopApp(directory)
    app.root.withdraw()
    assert not app.config.enabled
    assert app.guard.blocked == "invalid_saved_configuration"
    assert (directory / "config.json").read_text() == "{broken"
    app.root.after(200, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
    app.run()
    app.thread.join(timeout=5)
    assert not app.thread.is_alive()


def test_navigation_theme_toggle_and_timing_settings(tmp_path, monkeypatch):
    if isolated_ui_case("test_navigation_theme_toggle_and_timing_settings", tmp_path):
        return
    import pystray
    from internet_guard.app import DesktopApp
    from internet_guard.config import Config, ConfigStore
    from internet_guard.models import AuthCode, FormEvidence, GuardStatus, State
    from internet_guard.network import WindowsNetwork
    from conftest import FakeNetwork
    original = tkinter.Tk.__init__
    def hidden(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.withdraw()
    monkeypatch.setattr(tkinter.Tk, "__init__", hidden)
    class Icon:
        def __init__(self, *_args, **_kwargs):
            pass
        def run_detached(self):
            pass
        def stop(self):
            pass
        def notify(self, *_args):
            pass
    monkeypatch.setattr(pystray, "Icon", Icon)
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda self, cfg: FakeNetwork().snapshot(cfg))

    data_dir = tmp_path / "nav-ui"
    store = ConfigStore(data_dir)
    store.save(Config(interface_guid="test-guid", ssid="fixture-wifi", page_verified=True))

    app = DesktopApp(data_dir)
    app.reports.save(FormEvidence(True, AuthCode.READY, ({"trusted_frame": True, "frame_path": "/login"},)),
                     outcome="ready", duration=1.5)
    errors = []
    monkeypatch.setattr(app, "error", errors.append)
    try:
        for page in ("connect", "settings", "reports", "overview"):
            app.ui.switch_page(page)
            app.root.update_idletasks()
            assert app.ui.active_page == page
            if page == "reports":
                assert app.ui.selected_report_path is not None

        assert tuple(app.ui.nav_items) == ("overview", "connect", "settings", "reports")
        assert not app.ui.details_open
        assert "失败 0" not in app.ui.hero_meta_lbl.cget("text")
        app.ui.details_button.invoke()
        assert app.ui.details_open
        app.ui.details_button.invoke()
        for status in (GuardStatus(State.RESTORE_PENDING), GuardStatus(State.PROXY_FAULT),
                       GuardStatus(State.USER_ACTION, "physical_route_not_confirmed"),
                       GuardStatus(State.USER_ACTION, "manual_proxy_change_preserved")):
            app.ui.update_guard_status(GuardStatus(State.PAUSED))
            app.ui.update_guard_status(status)
            assert app.ui.details_open
            app.ui.details_button.invoke()
            app.ui.update_guard_status(status)
            assert not app.ui.details_open
        app.root.deiconify()
        for index, step in enumerate(app.ui.step_cards):
            step["link"].event_generate("<Button-1>")
            assert app.ui.active_page == "connect"
            assert app.ui.pages["connect"].canvas.yview()[0] > 0 or index == 0

        initial_dark = app.binder.palette.is_dark
        app.toggle_theme()
        app.root.update_idletasks()
        assert app.binder.palette.is_dark != initial_dark
        app.toggle_theme()
        assert app.binder.palette.is_dark == initial_dark

        app.interval_var.set("20")
        app.threshold_var.set("4")
        app.clash_path_var.set(str(tmp_path / "custom-clash.yaml"))
        app.save_settings()
        deadline = time.monotonic() + 5
        while app.settings_saving and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert not errors
        assert app.config.interval == 20.0
        assert app.config.failure_threshold == 4
        assert app.config.page_verified  # timing/clash changes keep page approval

        app.interval_var.set("1")  # below minimum 5s
        app.save_settings()
        assert errors == ["invalid_timing"]
    finally:
        app.root.after(100, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()
        app.thread.join(timeout=5)
    assert not app.thread.is_alive()


def test_wired_setup_switches_window_and_tray_to_the_same_guard(tmp_path, monkeypatch):
    if isolated_ui_case("test_wired_setup_switches_window_and_tray_to_the_same_guard", tmp_path):
        return
    import pystray
    from tkinter import messagebox
    from internet_guard import app as desktop
    from internet_guard.config import Config, ConfigStore
    from internet_guard.models import Credentials, ProbeBatch, ProbeKind, ProbeResult, State
    from internet_guard.network import WindowsNetwork
    from internet_guard.probes import Connectivity
    from internet_guard.recovery import RestoreResult
    from internet_guard.security import CredentialVault
    from internet_guard.srun import SessionStatus, SrunEvidence
    from internet_guard.network import BoundWiredNetwork
    from internet_guard.profiles import ProfileStore
    from conftest import FakeNetwork
    from test_srun_guard import NativeWired

    original = tkinter.Tk.__init__

    def hidden(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.withdraw()

    monkeypatch.setattr(tkinter.Tk, "__init__", hidden)

    class Icon:
        def __init__(self, *_args, menu, **_kwargs):
            self.menu = {item.text: item for item in menu}

        def run_detached(self):
            pass

        def stop(self):
            pass

        def notify(self, *_args):
            pass

    monkeypatch.setattr(pystray, "Icon", Icon)
    native = NativeWired()
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda *_: FakeNetwork().current)
    monkeypatch.setattr(WindowsNetwork, "ethernet", lambda _: native.ethernet())
    monkeypatch.setattr(WindowsNetwork, "route_index", lambda _, host, **kwargs: native.route_index(host, **kwargs))
    monkeypatch.setattr(WindowsNetwork, "gateway_fingerprint", lambda _, index, ip: native.gateway_fingerprint(index, ip))

    async def connected(*_args, **_kwargs):
        return ProbeBatch((ProbeResult(ProbeKind.ONLINE),))

    async def captured(*_args, **_kwargs):
        return SrunEvidence(SessionStatus.LOGIN_REQUIRED)

    monkeypatch.setattr(Connectivity, "check", connected)
    monkeypatch.setattr(desktop, "capture_page", captured)
    credentials = {}
    monkeypatch.setattr(CredentialVault, "set", lambda self, user, password: credentials.update(
        {self.target: (user, password)}))
    monkeypatch.setattr(CredentialVault, "get", lambda self: Credentials(*credentials[self.target]))
    monkeypatch.setattr(CredentialVault, "saved_username", lambda self: credentials[self.target][0])
    monkeypatch.setattr(messagebox, "askyesno", lambda *_args, **_kwargs: True)
    credentials[CredentialVault.target] = ("wifi-fixture", "wifi-secret")

    directory = tmp_path / "wired-ui"
    store = ConfigStore(directory)
    store.save(Config(enabled=True, interface_guid="test-guid", ssid="fixture-wifi",
                      page_verified=True, probes_verified=True))
    app = desktop.DesktopApp(directory)
    errors = []
    monkeypatch.setattr(app, "error", errors.append)

    def pump(condition):
        deadline = time.monotonic() + 8
        while not condition() and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert condition()

    def tray(label):
        app.icon.menu[label](app.icon)

    try:
        pump(lambda: app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        app.ui.switch_page("connect")
        assert app.ui.bind_button.cget("state") == "disabled"
        tray("暂停自动重连")
        pump(lambda: app.last_guard_status.state == State.PAUSED)

        app.ui.access_buttons["wired"].invoke()
        app.ui.auth_buttons["srun"].invoke()
        app.root.deiconify()
        app.ui.toggle_advanced()
        app.root.update_idletasks()
        assert app.ui.srun_entry_url.winfo_ismapped() and not app.ui.entry_url.winfo_ismapped()
        app.ui.toggle_advanced()
        app.ui.bind_button.invoke()
        pump(lambda: app.profiles.binding.ready("wired"))
        assert not app.config.enabled and app.profiles.access == "wired"
        assert not app.config.page_verified
        app.ui.verify_button.invoke()
        pump(lambda: not app.verify_running)
        assert list(app.reports.directory.glob("srun-inspection-*.json"))

        app.username.set("wired-fixture")
        app.password.set("wired-secret")
        app.ui.connection_toggle.invoke()
        pump(lambda: app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert isinstance(app.guard.network, BoundWiredNetwork)
        assert app.guard.vault.target != CredentialVault.target
        assert not store.load().enabled and ProfileStore(directory).load_profiles().config.enabled
        assert app.password.get() == "" and credentials[app.guard.vault.target] == ("wired-fixture", "wired-secret")
        account_text = app.ui.account_label.cget("text")
        assert "wired-fixture" in account_text and "密码已加密" in account_text and "wired-secret" not in account_text
        assert not app.ui.account_fields.winfo_manager()
        assert "wired-secret" not in store.path.read_text(encoding="utf-8")

        app.interval_var.set("31")
        app.threshold_var.set("6")
        app.auth_timeout_var.set("72")
        app.adjust_var.set(False)
        app.clash_path_var.set(str(tmp_path / "wired-clash.yaml"))
        restore = app.guard.coordinator.restore

        async def pending():
            return RestoreResult(False)

        monkeypatch.setattr(app.guard.coordinator, "restore", pending)
        saved = store.path.read_bytes()
        app.ui.settings_save.invoke()
        pump(lambda: not app.settings_saving)
        assert "还原临时代理设置" in app.settings_status.get()
        assert store.path.read_bytes() == saved
        monkeypatch.setattr(app.guard.coordinator, "restore", restore)
        app.refresh_status()
        app.ui.settings_save.invoke()
        pump(lambda: app.guard.config.interval == 31 and app.guard.coordinator.clash.config_path.name == "wired-clash.yaml")
        assert app.guard.config.auth_timeout == 72 and not app.guard.config.allow_proxy_adjustment
        assert app.guard.config.failure_threshold == 6 and app.guard.config.enabled

        app.root.tk.call(app.root.protocol("WM_DELETE_WINDOW"))
        assert app.root.state() == "withdrawn" and app.guard.config.enabled
        tray("暂停自动重连")
        pump(lambda: app.last_guard_status.state == State.PAUSED)
        assert not ProfileStore(directory).load_profiles().config.enabled
        tray("开启 / 恢复自动重连")
        pump(lambda: app.last_guard_status.state == State.ONLINE)
        assert ProfileStore(directory).load_profiles().config.enabled and app.profiles.access == "wired"

        tray("暂停自动重连")
        pump(lambda: app.last_guard_status.state == State.PAUSED)
        app.ui.account_switch.invoke()
        assert app.username.get() == "wired-fixture" and not app.password.get()
        assert app.ui.password_entry.entry.cget("show") == "●" and app.ui.account_fields.winfo_manager()
        app.ui.password_entry._toggle_visibility()
        assert not app.ui.password_entry.entry.cget("show")
        app.password.set("new-fixture-secret")
        app.ui.connection_toggle.invoke()
        pump(lambda: app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert credentials[app.guard.vault.target] == ("wired-fixture", "new-fixture-secret")
        assert not app.password.get() and not app.ui.account_fields.winfo_manager()

        app.pause()
        app.select_profile(access="wifi")
        app.select_profile(authentication="custom")
        app.resume()
        pump(lambda: app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert app.profiles.access == "wifi" and app.guard.network is app.network
        assert app.guard.config.interval == 31 and app.guard.config.failure_threshold == 6
        assert store.load().enabled and not ProfileStore(directory).load_profiles().configs["srun"].enabled
        assert not errors
    finally:
        app.quit()
        app.run()
        app.thread.join(timeout=5)
    assert not app.thread.is_alive() and not store.load().enabled


@pytest.mark.parametrize("restore", ["complete", "pending"])
def test_update_button_preserves_guard_settings_and_waits_for_restore(tmp_path, monkeypatch, restore):
    if isolated_ui_case(f"test_update_button_preserves_guard_settings_and_waits_for_restore[{restore}]", tmp_path):
        return
    from types import SimpleNamespace
    from unittest.mock import Mock

    import pystray
    from tkinter import messagebox

    from internet_guard import updates
    from internet_guard.app import DesktopApp
    from internet_guard.config import Config, ConfigStore
    from internet_guard.guard import Guard
    from internet_guard.network import WindowsNetwork
    from conftest import FakeNetwork

    actions = []
    data = tmp_path / "data"
    plan = tmp_path / "install.json"
    release = updates.ReleaseUpdate("9.0.0", 123, "a" * 64)

    async def check():
        return release

    async def prepare(selected, install, directory, progress):
        assert (selected, install, directory) == (release, tmp_path, data.resolve())
        progress("download", 100)
        return plan

    async def run_guard(guard):
        await guard.stop_event.wait()
        actions.append("restore")
        guard.final_restore = SimpleNamespace(complete=restore == "complete")

    monkeypatch.setattr(updates, "installed_program", lambda: tmp_path)
    monkeypatch.setattr(updates, "check_update", check)
    monkeypatch.setattr(updates, "prepare_update", prepare)
    monkeypatch.setattr(updates, "start_updater", lambda path: actions.append(("install", path)))
    monkeypatch.setattr(updates, "discard_plan", lambda path: actions.append(("discard", path)))
    monkeypatch.setattr(Guard, "run", run_guard)
    monkeypatch.setattr(WindowsNetwork, "snapshot", lambda *_: FakeNetwork().current)
    monkeypatch.setattr(pystray, "Icon", Mock())
    warning = Mock()
    monkeypatch.setattr(messagebox, "showwarning", warning)

    store = ConfigStore(data)
    store.save(Config(enabled=True, interface_guid="test-guid", ssid="fixture-wifi",
                      page_verified=True, probes_verified=True))
    saved = store.path.read_bytes()
    app = DesktopApp(data, show_window=True)
    try:
        app.ui.update_btn.invoke()
        deadline = time.monotonic() + 5
        while app.update_release is None and time.monotonic() < deadline:
            app.root.update()
            time.sleep(0.01)
        assert app.update_release == release
        assert app.ui.update_btn.cget("text") == "更新并重启"
        assert app.ui.update_notice is not None
        app.ui.update_btn.invoke()
        assert app.ui.update_notice is None
    finally:
        app.root.after(5000, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()

    assert store.path.read_bytes() == saved and store.load().enabled
    assert actions == ["restore", ("install" if restore == "complete" else "discard", plan)]
    assert warning.called == (restore == "pending")


def test_update_reminder_for_hidden_and_visible_windows(tmp_path, monkeypatch):
    if isolated_ui_case("test_update_reminder_for_hidden_and_visible_windows", tmp_path):
        return
    from concurrent.futures import Future
    from unittest.mock import Mock

    import pystray

    from internet_guard import updates
    from internet_guard.app import DesktopApp

    monkeypatch.setattr(updates, "installed_program", lambda: None)
    icon = Mock()
    monkeypatch.setattr(pystray, "Icon", lambda *args, **kwargs: icon)
    app = DesktopApp(tmp_path, show_window=True)
    app._install_directory = tmp_path

    def found(version):
        future = Future()
        future.set_result(updates.ReleaseUpdate(version, 123, "a" * 64))
        app._update_checked(False, future)

    try:
        app.root.withdraw()
        found("9.0.0")
        found("9.0.0")
        icon.notify.assert_called_once()
        assert "v9.0.0" in icon.notify.call_args.args[0]
        assert app.ui.update_notice is None

        app.events.put(("show", None))
        app.poll()
        app.root.update_idletasks()
        first = app.ui.update_notice
        assert first and first.winfo_ismapped()
        found("9.0.0")
        assert app.ui.update_notice is first
        app.ui.dismiss_update_notice()
        found("9.0.0")
        assert app.ui.update_notice is None
        assert app.ui.update_btn.cget("text") == "更新并重启"

        found("9.1.0")
        assert app.ui.update_notice is not None
        assert app.update_var.get() == "发现新版本 v9.1.0"
        icon.notify.assert_called_once()
    finally:
        app.root.after(100, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()
