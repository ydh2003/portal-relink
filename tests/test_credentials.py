import os
import sys
import uuid
from types import SimpleNamespace

import pytest

from internet_guard import app as desktop
from internet_guard.app import DesktopApp
from internet_guard.profiles import NetworkBinding, Profiles
from internet_guard.config import Config
from internet_guard.models import Credentials
from internet_guard.security import CredentialVault, credential_error_code
from internet_guard.smoke import MockCredentialStore


class WindowsFailure(Exception):
    def __init__(self, code):
        self.winerror = code
        super().__init__("PRIVATE-ACCOUNT PRIVATE-PASSWORD")


class Variable:
    def __init__(self, value=""):
        self.value = value

    def get(self):
        return self.value

    def set(self, value):
        self.value = value


@pytest.mark.parametrize("password", ["fake-password", "虚构密码-é-😀", "  spaces are significant  "])
def test_vault_writes_text_reads_utf16_and_preserves_password(password):
    api = MockCredentialStore()
    vault = CredentialVault(backend=api)
    vault.set("  fake-user  ", password)
    assert api.text_received
    assert api.data[vault.target]["UserName"] == "fake-user"
    assert api.data[vault.target]["Persist"] == api.CRED_PERSIST_LOCAL_MACHINE
    assert isinstance(api.data[vault.target]["CredentialBlob"], bytes)
    assert vault.saved_username() == "fake-user"
    credentials = vault.get()
    assert credentials == Credentials("fake-user", password)
    assert password not in repr(credentials)
    vault.delete()
    assert not api.data


@pytest.mark.parametrize("username,password", [("", "fake"), ("   ", "fake"), ("fake", "")])
def test_empty_input_never_calls_vault(username, password):
    api = MockCredentialStore()
    with pytest.raises(ValueError, match="empty_credentials"):
        CredentialVault(backend=api).set(username, password)
    assert not api.text_received and not api.data


def test_length_checks_utf16_bytes_not_characters():
    api = MockCredentialStore()
    api.CRED_MAX_CREDENTIAL_BLOB_SIZE = 8
    vault = CredentialVault(backend=api)
    vault.set("fake", "😀😀")  # four UTF-16 code units = eight bytes
    assert vault.get().password == "😀😀"
    with pytest.raises(ValueError, match="credential_too_long"):
        vault.set("fake", "😀😀😀")
    assert vault.get().password == "😀😀"  # original was not overwritten


def test_vault_accepts_unicode_readback_and_rejects_invalid_data():
    api = MockCredentialStore()
    vault = CredentialVault(backend=api)
    api.data[vault.target] = {"UserName": "fake", "CredentialBlob": "fake-pass"}
    assert vault.get() == Credentials("fake", "fake-pass")
    api.data[vault.target]["CredentialBlob"] = 42
    with pytest.raises(TypeError):
        vault.get()
    api.data[vault.target]["CredentialBlob"] = b"\x00"
    with pytest.raises(UnicodeDecodeError):
        vault.get()


@pytest.mark.parametrize("exc,code", [
    (ValueError("empty_credentials"), "empty_credentials"),
    (ValueError("credential_too_long"), "credential_too_long"),
    (TypeError("PRIVATE-PASSWORD"), "credential_format_error"),
    (ImportError("PRIVATE-PASSWORD"), "credential_component_missing"),
    (ModuleNotFoundError("PRIVATE-PASSWORD", name="win32timezone"), "credential_timezone_missing"),
    (WindowsFailure(5), "credential_access_denied"),
    (WindowsFailure(1312), "credential_session_unavailable"),
    (WindowsFailure(1168), "credential_not_saved"),
    (WindowsFailure(87), "credential_parameter_error"),
    (WindowsFailure(999), "credential_vault_unavailable"),
    (ValueError("PRIVATE-PASSWORD"), "credential_vault_unavailable"),
])
def test_error_codes_never_expose_exception_text(exc, code):
    assert credential_error_code(exc) == code
    assert "PRIVATE" not in credential_error_code(exc)


def connection_app(config, *, username="", password=""):
    app = DesktopApp.__new__(DesktopApp)
    app.config = config
    app.profiles = Profiles()
    if config.interface_guid and config.ssid:
        app.profiles = app.profiles.with_binding(NetworkBinding(config.interface_guid, "WLAN", config.ssid))
    app._binding_running = app.verify_running = app._stopping = app.changing_credentials = False
    app.username, app.password = Variable(username), Variable(password)
    app.ui = SimpleNamespace(update_guard_status=lambda _: None)
    app.last_guard_status = None
    app._reset_page_result = lambda: None
    app._refresh_account = lambda: None
    return app


def test_save_credentials_success_clears_input_without_enabling_auth(monkeypatch):
    errors, writes = [], []
    vault = CredentialVault(backend=MockCredentialStore())
    monkeypatch.setattr(desktop, "profile_vault", lambda cfg: vault)
    app = connection_app(Config(), username="fake", password="fake-password")
    app.candidate = lambda: app.config
    app.error = errors.append
    app._commit_profiles = lambda profiles, **_kwargs: writes.append(profiles.config)
    app.save_connection()
    assert not errors and app.password.get() == ""
    assert vault.get() == Credentials("fake", "fake-password")
    assert len(writes) == 1 and not writes[0].enabled


def test_save_credentials_failure_clears_input_and_reports_safe_reason(monkeypatch):
    errors = []
    def fail(*_args):
        raise TypeError("PRIVATE-PASSWORD")
    monkeypatch.setattr(desktop, "profile_vault", lambda cfg: SimpleNamespace(set=fail))
    app = connection_app(Config(), username="fake", password="PRIVATE-PASSWORD")
    app.candidate = lambda: app.config
    app.error = errors.append
    app._commit_profiles = lambda *_args, **_kwargs: pytest.fail("a failed save cannot change the profile")
    app.save_connection()
    assert app.password.get() == "" and errors == ["credential_format_error"]


def test_enable_checks_newly_written_credentials_before_starting(monkeypatch):
    cfg = Config(interface_guid="test-guid", ssid="wifi").with_observation(login_form=False)
    app = connection_app(cfg, username="user", password="test-password")
    app.candidate = lambda: cfg
    errors = []
    app.error = errors.append
    app._commit_profiles = lambda *_args, **_kwargs: pytest.fail("bad readback must not enable guard")
    vault = SimpleNamespace(set=lambda *_: None, get=lambda: Credentials("user", "not-the-saved-password"))
    monkeypatch.setattr(desktop, "profile_vault", lambda _: vault)
    app.save_connection(enable=True)
    assert not app.password.get() and errors == ["credential_vault_unavailable"]


def test_dialog_displays_chinese_reason_not_raw_exception(monkeypatch):
    from tkinter import messagebox
    dialogs = []
    monkeypatch.setattr(messagebox, "showerror", lambda *args, **kwargs: dialogs.append(args))
    DesktopApp.error(SimpleNamespace(root=None), "credential_vault_unavailable")
    assert "Windows 凭据保存或读取失败" in dialogs[0][1]
    assert "credential_vault_unavailable" not in dialogs[0][1]


def test_missing_saved_credentials_cannot_enable_guard(monkeypatch):
    cfg = Config(interface_guid="test-guid", ssid="wifi", page_verified=True, probes_verified=True)
    errors = []
    def missing():
        raise WindowsFailure(1168)
    monkeypatch.setattr(desktop, "profile_vault", lambda cfg: SimpleNamespace(get=missing))
    app = connection_app(cfg)
    app.error = errors.append
    app._commit_profiles = lambda *_args, **_kwargs: pytest.fail("guard must not be enabled")
    app.resume()
    assert errors == ["credential_not_saved"]


@pytest.mark.skipif(sys.platform != "win32" or os.environ.get("INTERNET_GUARD_TEST_NATIVE_VAULT") != "1",
                    reason="explicit opt-in required for isolated native credential roundtrip")
@pytest.mark.parametrize("password", ["fictional-native-password", "  虚构-é-😀  "])
def test_native_windows_unicode_roundtrip_isolated_target(password):
    # Never read, overwrite or delete InternetGuard/portal or other user entries.
    vault = CredentialVault()
    vault.target = "InternetGuard/selftest/" + uuid.uuid4().hex
    assert vault.target != CredentialVault.target
    try:
        vault.set("fictional-test-user", password)
        assert vault.get() == Credentials("fictional-test-user", password)
    finally:
        vault.delete()
