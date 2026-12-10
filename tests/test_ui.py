import tkinter
import os
import subprocess
import sys
import time
import asyncio
import threading
import json

import pytest


def isolated_ui_case(name, tmp_path):
    # Production creates one Tk application per process. Repeated destroyed Tk
    # interpreters in the development runtime can retain stale resource state;
    # run each desktop lifecycle in a fresh process, matching production.
    if os.environ.get("INTERNET_GUARD_UI_CHILD"):
        return False
    env = {**os.environ, "INTERNET_GUARD_UI_CHILD": "1"}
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
    assert app.vars["ssid"].get() == ""
    assert app.vars["portal_origin"].get() == "http://portal.example"
    assert not app.probes_var.get()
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
        return ProbeBatch((ProbeResult(ProbeKind.CAPTIVE, portal_url="http://portal.example/portal/init?sessionId=PRIVATE-UI"),))
    async def discover(*_args, **_kwargs):
        return ProbeResult(ProbeKind.CAPTIVE, portal_url="http://portal.example/portal/init?sessionId=PRIVATE-UI")
    monkeypatch.setattr(Connectivity, "check", captive)
    monkeypatch.setattr(Connectivity, "discover_entry", discover)
    app = DesktopApp(tmp_path / "verification-ui")
    app.vars["interface_guid"].set("test-guid")
    app.vars["ssid"].set("fixture-wifi")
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
        async def controlled(_entry):
            calls.append(_entry)
            while not gate.is_set():
                await asyncio.sleep(0.01)
            return FormEvidence(False, AuthCode.PAGE_CHANGED, detail="navigation_away")
        monkeypatch.setattr(app.guard.auth, "inspect", controlled)
        app.page_var.set("页面未验证：page_changed")
        app.verify_page()
        held = app.verify_future
        app.verify_page()
        assert app.verify_future is held
        assert "正在检查" in app.page_var.get() and "page_changed" not in app.page_var.get()
        assert str(app.verify_button.cget("state")) == "disabled"
        pump(lambda: len(calls) == 1)
        assert calls[0] == "http://portal.example/portal/init?sessionId=PRIVATE-UI"
        assert calls[0] != app.config.entry_url
        assert not app.config.enabled and not app.config.page_verified
        gate.set()
        pump(lambda: not app.verify_running)
        assert "网页跳离" in app.page_var.get()
        assert "密码错误" in app.page_detail_var.get()
        assert "正在检查" not in app.detail_var.get()
        assert str(app.verify_button.cget("state")) == "normal"
        assert "检查报告已保存" in app.report_var.get()
        assert len(reports()) == 1 and last_report()["detail"] == "navigation_away"
        assert not last_report()["credentials_submitted"]
        assert last_report()["entry_source"] == "network_redirect"
        assert "PRIVATE-UI" not in reports()[-1].read_text(encoding="utf-8")

        opened = []
        monkeypatch.setattr(os, "startfile", opened.append)
        app.report_button.invoke()
        assert opened == [str(app.reports.directory)]

        for evidence, expected in ((FormEvidence(True, AuthCode.READY), "登录控件已验证"),
                                   (FormEvidence(False, AuthCode.PAGE_CHANGED), "未找到"),
                                   (FormEvidence(False, AuthCode.CAPTCHA), "验证码"),
                                   (FormEvidence(False, AuthCode.UNREACHABLE), "无法打开")):
            async def result(_entry, evidence=evidence):
                return evidence
            monkeypatch.setattr(app.guard.auth, "inspect", result)
            app.verify_page()
            assert not app.config.page_verified
            pump(lambda: not app.verify_running)
            assert expected in app.page_var.get()
            assert app.config.page_verified == evidence.ready
            assert not app.config.enabled
            assert last_report()["outcome"] == evidence.code.value

        gate.clear()
        async def success_later(_entry):
            while not gate.is_set():
                await asyncio.sleep(0.01)
            return FormEvidence(True, AuthCode.READY)
        monkeypatch.setattr(app.guard.auth, "inspect", success_later)
        app.verify_page()
        app.vars["entry_url"].set("http://portal.example/portal/changed")
        gate.set()
        pump(lambda: not app.verify_running)
        assert "已丢弃" in app.page_var.get() and not app.config.page_verified
        assert last_report()["outcome"] == "settings_changed" and not last_report()["ready"]
        app.vars["entry_url"].set(app.config.entry_url)

        app.VERIFY_TIMEOUT = 0.05
        async def slow(_entry):
            await asyncio.sleep(10)
        monkeypatch.setattr(app.guard.auth, "inspect", slow)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "检查超时" in app.page_var.get()
        assert str(app.verify_button.cget("state")) == "normal"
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
        async def broken(_entry):
            raise RuntimeError("not-for-ui")
        monkeypatch.setattr(app.guard.auth, "inspect", broken)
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
        assert "恢复待处理" in app.page_var.get()
        assert last_report()["outcome"] == "restore_pending"
        monkeypatch.setattr(app.guard.coordinator, "restore", original_restore)

        original_save = app.reports.save
        def save_failed(*_args, **_kwargs):
            raise OSError("PRIVATE-STORAGE-ERROR")
        monkeypatch.setattr(app.reports, "save", save_failed)
        async def page_ready(_entry):
            return FormEvidence(True, AuthCode.READY)
        monkeypatch.setattr(app.guard.auth, "inspect", page_ready)
        report_count = len(reports())
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "登录控件已验证" in app.page_var.get()
        assert "保存失败" in app.report_var.get() and "PRIVATE-STORAGE-ERROR" not in app.report_var.get()
        assert len(reports()) == report_count
        assert str(app.verify_button.cget("state")) == "normal" and not app.config.enabled
        monkeypatch.setattr(app.reports, "save", original_save)

        async def online(*_args, **_kwargs):
            return ProbeBatch((ProbeResult(ProbeKind.ONLINE),))
        monkeypatch.setattr(app.guard.probes, "check", online)
        app.verify_page()
        pump(lambda: not app.verify_running)
        assert "当前已经联网" in app.page_var.get()
        assert last_report()["detail"] == "already_online"
        assert not app.config.page_verified and not app.config.enabled
        monkeypatch.setattr(app.guard.probes, "check", captive)
        report_count = len(reports())

        app.vars["auth_path"].set("portal.example/portal/")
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
    from internet_guard.models import AuthCode, FormEvidence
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
        for page in ("portal", "security", "reports", "overview"):
            app.ui.switch_page(page)
            app.root.update_idletasks()
            assert app.ui.active_page == page
            if page == "reports":
                assert app.ui.selected_report_path is not None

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
    from internet_guard.security import CredentialVault
    from internet_guard.srun import SessionStatus, SrunEvidence
    from internet_guard.srun_guard import BoundWiredNetwork, SrunBinding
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
    monkeypatch.setattr(WindowsNetwork, "route_index", lambda _, host: native.route_index(host))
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
        app.ui.switch_page("wired")
        assert app.ui.wired_start_btn.cget("state") == "disabled"
        app.ui.wired_bind_btn.invoke()
        pump(lambda: app.wired_binding is not None)
        assert app.config.enabled and app.active_mode == "wifi"
        assert list(app.reports.directory.glob("srun-inspection-*.json"))

        app.wired_username.set("wired-fixture")
        app.wired_password.set("wired-secret")
        app.ui.wired_start_btn.invoke()
        pump(lambda: not app._switching and app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert app.active_mode == "wired"
        assert isinstance(app.guard.network, BoundWiredNetwork)
        assert app.guard.vault.target != CredentialVault.target
        assert not store.load().enabled and SrunBinding.load(directory).enabled
        assert app.wired_password.get() == "" and credentials[app.guard.vault.target] == ("wired-fixture", "wired-secret")
        account_text = app.ui.wired_account_label.cget("text")
        assert "wired-fixture" in account_text and "密码已保存" in account_text and "wired-secret" not in account_text
        assert not app.ui.wired_inputs.winfo_manager()
        assert "wired-secret" not in (directory / "srun-binding.json").read_text(encoding="utf-8")

        app.root.tk.call(app.root.protocol("WM_DELETE_WINDOW"))
        assert app.root.state() == "withdrawn" and app.guard.config.enabled
        tray("暂停守护")
        pump(lambda: app.last_guard_status.state == State.PAUSED)
        assert not SrunBinding.load(directory).enabled and SrunBinding.load(directory).selected
        tray("恢复守护 / 清除人工处理状态")
        pump(lambda: app.last_guard_status.state == State.ONLINE)
        assert SrunBinding.load(directory).enabled and app.active_mode == "wired"

        app.ui.wired_account_picker.set("更换账号或密码")
        app.ui._select_wired_account(None)
        pump(lambda: app.last_guard_status.state == State.PAUSED)
        assert app.wired_username.get() == "wired-fixture" and not app.wired_password.get()
        assert app.ui.wired_password_entry.cget("show") == "●" and app.ui.wired_inputs.winfo_manager()
        app.wired_password.set("new-fixture-secret")
        app.ui.wired_start_btn.invoke()
        pump(lambda: not app._switching and app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert credentials[app.guard.vault.target] == ("wired-fixture", "new-fixture-secret")
        assert not app.wired_password.get() and not app.ui.wired_inputs.winfo_manager()

        app.resume_wifi()
        pump(lambda: not app._switching and app.last_guard_status and app.last_guard_status.state == State.ONLINE)
        assert app.active_mode == "wifi" and app.guard.network is app.network
        persisted = SrunBinding.load(directory)
        assert store.load().enabled and not persisted.enabled and not persisted.selected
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
        app.ui.update_btn.invoke()
    finally:
        app.root.after(5000, lambda: app.loop.call_soon_threadsafe(app.guard.stop))
        app.run()

    assert store.path.read_bytes() == saved and store.load().enabled
    assert actions == ["restore", ("install" if restore == "complete" else "discard", plan)]
    assert warning.called == (restore == "pending")
