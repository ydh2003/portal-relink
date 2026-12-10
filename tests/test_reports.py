import json
import os
import time

import pytest

from internet_guard.models import AuthCode, FormEvidence
from internet_guard import __version__
from internet_guard.reports import MAX_REPORT_BYTES, ReportStore, make_report, safe_identifier, safe_label, safe_path


def test_strict_attribute_and_route_allowlists():
    assert safe_identifier("txtUserName") == "txtUserName"
    assert safe_identifier("password-input") == "password-input"
    assert safe_identifier("account_12345678901") == "[omitted]"
    assert safe_identifier("randomSecretValue") == "[omitted]"
    assert safe_label("请输入密码") == "请输入密码"
    assert safe_label("账号 private-account") == "[omitted]"
    assert safe_label("立即登录 private-session") == "[omitted]"
    assert safe_path("http://example.test/portal/entry/pc/authenticate;sessionid=PRIVATE?password=PRIVATE#PRIVATE") == "/portal/entry/pc/authenticate"
    assert safe_path("/cas-sso/login/PRIVATE;token=PRIVATE") == "/cas-sso/login/[omitted]"


def test_report_drops_values_unknown_keys_and_untrusted_frames():
    private = "PRIVATE-SENTINEL"
    evidence = FormEvidence(True, AuthCode.READY, (
        {"trusted_frame": False, "frame_path": private},
        {"trusted_frame": True, "frame_path": "/login;execution=" + private + "?password=" + private,
         "cookies": private, "html": private, "visible_inputs": [{"tag": "input", "type": "password",
             "name": "password", "id": private, "placeholder": private, "value": private, "enabled": True}],
         "visible_buttons": [{"tag": "button", "type": "submit", "label": "立即登录", "value": private}],
         "rule_matches": {"username": {"total": 1, "visible": 1, "usable": 1, "raw_selector": private}}},
    ), detail=private, entry_source=private)
    report = make_report(evidence, duration=1.234)
    encoded = json.dumps(report)
    assert private not in encoded
    assert "cookies" not in report["structure"][0]
    assert "value" not in report["structure"][0]["visible_inputs"][0]
    assert len(report["structure"]) == 1
    assert report["ready"] and report["duration_seconds"] == 1.23
    assert not report["credentials_submitted"] and not report["model_required"]
    assert report["structure"][0]["frame_path"] == "/login"
    assert report["structure"][0]["visible_buttons"][0]["label"] == "立即登录"


@pytest.mark.parametrize("outcome", ["timeout", "inspection_error", "restore_pending", "settings_changed"])
def test_report_records_checks_without_a_form(outcome):
    report = make_report(outcome=outcome, duration=float("inf"))
    assert report["outcome"] == outcome
    assert report["structure"] == [] and not report["ready"]
    assert report["duration_seconds"] == 0


def test_report_save_is_local_unique_private_and_bounded(tmp_path):
    store = ReportStore(tmp_path / "reports")
    controls = [{"tag": "input", "type": "text", "name": "username", "id": "username-input",
                 "placeholder": "请输入用户名", "enabled": True, "editable": True}] * 100
    evidence = FormEvidence(True, AuthCode.READY, tuple({"trusted_frame": True, "frame_path": "/login",
                                                      "visible_inputs": controls} for _ in range(100)))
    first = store.save(evidence)
    second = store.save(evidence)
    assert first != second and first.exists() and second.exists()
    assert first.stat().st_size <= MAX_REPORT_BYTES
    report = json.loads(first.read_text(encoding="utf-8"))
    assert len(report["structure"]) <= 10
    assert all(len(frame["visible_inputs"]) <= 20 for frame in report["structure"])
    assert report["app_version"] == __version__
    assert not list(store.directory.glob(".guard-*"))


def test_report_retention_preserves_other_files(tmp_path, monkeypatch):
    store = ReportStore(tmp_path / "reports")
    old = store.save(outcome="timeout")
    stale = time.time() - 8 * 86400
    os.utime(old, (stale, stale))
    # Ordinary config-like files must never be touched by report retention.
    other = store.directory / "notes.json"
    other.touch()
    os.utime(other, (stale, stale))
    current = store.save(outcome="timeout")
    assert not old.exists() and current.exists() and other.exists()
    for _ in range(51):
        store.save(outcome="timeout")
    assert len(list(store.directory.glob("inspection-*.json"))) == 50


def test_failed_atomic_save_never_claims_success(tmp_path, monkeypatch):
    import internet_guard.reports as reports
    def fail(*_args):
        raise OSError("PRIVATE-ERROR")
    monkeypatch.setattr(reports, "atomic_write", fail)
    store = ReportStore(tmp_path / "reports")
    with pytest.raises(OSError):
        store.save(outcome="timeout")
    assert not list(store.directory.glob("inspection-*.json"))
