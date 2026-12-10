"""The one-off capture is separate from the released guardian."""
import importlib.util
import json
from pathlib import Path

import pytest

from internet_guard.config import Config, ProbeSpec
from internet_guard.models import ProbeBatch, ProbeKind, ProbeResult
from internet_guard.smoke import MockNetwork, MockPortal, MockSystem


@pytest.fixture
def capture(monkeypatch):
    path = Path(__file__).resolve().parents[1] / "scripts" / "capture_navigation.py"
    spec = importlib.util.spec_from_file_location("one_off_capture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    system = MockSystem()
    def state(_cfg):
        return {"system_proxy_active": system.read().active, "clash_available": True, "tun_enabled": False}
    monkeypatch.setattr(module, "local_state", state)
    monkeypatch.setattr(module.WindowsNetwork, "snapshot", lambda *_: MockNetwork().snapshot(None))
    # Never send probes to the real Internet in this test.
    async def probes(*_args, **_kwargs):
        return ProbeBatch((ProbeResult(ProbeKind.CAPTIVE, "trusted_portal_redirect"),))
    monkeypatch.setattr(module.Connectivity, "check", probes)
    module.test_system = system
    return module


def config(portal, path="/login"):
    return Config(interface_guid="offline-fixture", ssid="offline-fixture", portal_origin=portal.origin,
                  entry_url=portal.origin + path, auth_path="/login")


def test_trace_address_never_keeps_sessions_or_phone_subdomains(capture):
    item = capture.address("http://PRIVATE-USER:PRIVATE-PASSWORD@12345678901.example.test/login;execution=PRIVATE-TOKEN?ticket=PRIVATE-TICKET#PRIVATE-FRAGMENT")
    encoded = json.dumps(item)
    assert "PRIVATE" not in encoded and "12345678901" not in encoded
    assert item["path"] == "/login"
    assert item["host"] == "[omitted].example.test"


async def test_offline_capture_records_fresh_form_and_does_not_login(capture, tmp_path):
    with MockPortal() as portal:
        cfg = config(portal)
        result = await capture.collect(cfg, tmp_path / "private-profiles")
        assert result["inspection"]["ready"]
        assert result["navigation_trace"]
        assert result["starting_entry"]["path"] == "/login"
        assert result["network"]["target_network_matches"]
        assert not result["direct_probes"]["all_online"]
        assert result["direct_probes"]["results"][0]["kind"] == "captive"
        assert result["local_state_before"] == result["local_state_after"]
        assert portal.submissions == 0 and not portal.online
        assert capture.test_system.writes == []
        encoded = json.dumps(result)
        assert "test-password" not in encoded and "test-account" not in encoded
        assert "execution" not in encoded


async def test_offline_capture_retains_blocked_destination(capture, tmp_path):
    with MockPortal() as portal:
        result = await capture.collect(config(portal, "/leave"), tmp_path / "private-profiles")
        assert result["inspection"]["detail"] == "navigation_away"
        assert any(item["host"] == "127.0.0.1" and item["port"] == 65533 and not item["trusted"]
                   for item in result["navigation_trace"])
        assert portal.submissions == 0
        assert result["local_state_before"] == result["local_state_after"]


async def test_capture_skips_different_network(capture, tmp_path):
    with MockPortal() as portal:
        cfg = config(portal)
        cfg.ssid = "another-network"
        result = await capture.collect(cfg, tmp_path / "private-profiles")
        assert result["outcome"] == "network_identity_not_confirmed"
        assert "navigation_trace" not in result
        assert not (tmp_path / "private-profiles").exists()
        assert portal.submissions == 0


def test_double_click_capture_saves_separate_before_login_report(capture, tmp_path, monkeypatch):
    with MockPortal() as portal:
        cfg = config(portal)
        class Store:
            def __init__(self, _directory):
                pass
            def load(self):
                return cfg
        monkeypatch.setattr(capture, "ConfigStore", Store)
        directory = tmp_path / "capture-data"
        assert capture.main(["--save", "--before-login", "--data-dir", str(directory)]) == 0
        paths = list((directory / "reports").glob("navigation-*.json"))
        assert len(paths) == 1
        report = json.loads(paths[0].read_text(encoding="utf-8"))
        assert report["user_declared_before_login"]
        assert report["outcome"] == "ready"
        assert not report["credentials_submitted"] and not report["model_required"]
        assert not report["proxy_settings_modified_by_tool"]
        assert portal.submissions == 0 and capture.test_system.writes == []
        assert not (directory / "config.json").exists()  # configuration is never rewritten


def test_capture_storage_failure_is_explicit(capture, tmp_path, monkeypatch, capsys):
    class Store:
        def __init__(self, _directory):
            pass
        def load(self):
            return Config(enabled=True)
    monkeypatch.setattr(capture, "ConfigStore", Store)
    def fail(*_args):
        raise OSError("PRIVATE-FAILURE")
    monkeypatch.setattr(capture, "atomic_write", fail)
    assert capture.main(["--save", "--data-dir", str(tmp_path / "failure")]) == 1
    output = capsys.readouterr().out
    assert "报告保存失败" in output and "PRIVATE-FAILURE" not in output
    assert "采集报告已保存" not in output
