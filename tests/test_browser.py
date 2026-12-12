import pytest
import json

from internet_guard.auth import BrowserAuthenticator, browser_path
from internet_guard.config import Config
from internet_guard.models import AuthCode, Credentials
from internet_guard.smoke import MockPortal, smoke
from internet_guard.reports import ReportStore


@pytest.mark.skipif(not bool(list(browser_path().glob('chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe'))), reason="bundled browser not downloaded")
async def test_dynamic_bootstrap_initializes_browser_cookies_without_submitting(tmp_path):
    from internet_guard.entry import inspect_current_login
    from internet_guard.probes import Connectivity
    from internet_guard.config import ProbeSpec
    from internet_guard.smoke import MockNetwork
    with MockPortal(require_bootstrap=True) as portal:
        cfg = Config(interface_guid="offline-fixture", ssid="offline-fixture", portal_origin=portal.origin,
                     entry_url=portal.origin + "/login", auth_path="/login",
                     probes=[ProbeSpec(portal.origin + "/internet", body="ONLINE")])
        auth = BrowserAuthenticator(cfg, tmp_path / "fresh-profile")
        # The copied final address fails in a clean browser, like the real report.
        direct = await auth.inspect()
        assert direct.detail == "navigation_away" and not direct.ready
        probes = Connectivity(cfg, bootstrap_url=portal.origin + "/bootstrap")
        result = await inspect_current_login(cfg, MockNetwork(), probes, auth)
        assert result.ready and result.entry_source == "network_redirect"
        assert portal.initializations == 1 and portal.submissions == 0
        report = json.dumps(__import__('internet_guard.reports', fromlist=['make_report']).make_report(result))
        assert "flowSessionId" not in report and "portal_session" not in report

def ready():
    return bool(list(browser_path().glob('chromium-*/chrome-win*/chrome.exe')) and
                list(browser_path().glob('chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe')))


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_browser_offline_end_to_end(tmp_path):
    result = await smoke(tmp_path)
    assert result["ok"], result
    assert result["external_network_calls"] == 0
    assert not result["real_proxy_changed"]
    assert result["cases"]["windows_native_filetime_conversion"]
    assert result["cases"]["online_precheck"] and result["cases"]["first_form_verified"]


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_desktop_simulation_uses_only_loopback_and_temporary_data(tmp_path, monkeypatch):
    import tempfile
    from internet_guard import smoke as offline
    from internet_guard.probes import Connectivity

    def forbidden(*args, **kwargs):
        pytest.fail("simulation must not access the Windows vault or save production reports")

    async def loopback_only(_self, hostname):
        assert hostname == "127.0.0.1"
        return (hostname,)

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(offline, "CredentialVault", forbidden)
    monkeypatch.setattr(offline, "ReportStore", forbidden)
    monkeypatch.setattr(Connectivity, "_resolve", loopback_only)
    phases = []
    assert await offline.simulate_reconnect(phases.append)
    assert len(phases) == 3 and not list(tmp_path.glob("portal-relink-demo-*"))


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_password_failure_and_untrusted_entry(tmp_path):
    with MockPortal() as portal:
        cfg = Config(portal_origin=portal.origin, entry_url=portal.origin + "/login", auth_path="/login")
        auth = BrowserAuthenticator(cfg, tmp_path / "profile")
        assert (await auth.inspect("http://evil.example/login")).code == AuthCode.PAGE_CHANGED
        outcome = await auth.authenticate(Credentials("test-account", "wrong-password"))
        assert outcome == AuthCode.CREDENTIAL_ERROR
        assert portal.submissions == 1 and not portal.online


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_same_origin_non_cas_form_never_receives_credentials(tmp_path):
    with MockPortal() as portal:
        cfg = Config(portal_origin=portal.origin, entry_url=portal.origin + "/login")
        auth = BrowserAuthenticator(cfg, tmp_path / "profile")
        async with auth._context() as context:
            page = await context.new_page()
            await auth._navigate(page, cfg.entry_url)
            assert await auth._fields(page) is None
            assert (await auth._structure(page))[0]["visible_inputs"]
        assert portal.submissions == 0


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_readonly_inspection_explains_blocked_navigation(tmp_path):
    with MockPortal() as portal:
        cfg = Config(portal_origin=portal.origin, entry_url=portal.origin + "/leave")
        auth = BrowserAuthenticator(cfg, tmp_path / "profile")
        result = await auth.inspect()
        assert not result.ready
        assert result.detail == "navigation_away"
        assert result.code == AuthCode.PAGE_CHANGED
        assert portal.submissions == 0


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_report_captures_buttons_not_values_sessions_or_hidden_inputs(tmp_path):
    with MockPortal() as portal:
        cfg = Config(portal_origin=portal.origin, entry_url=portal.origin + "/login", auth_path="/login")
        auth = BrowserAuthenticator(cfg, tmp_path / "profile")
        async with auth._context() as context:
            page = context.pages[0]
            await auth._navigate(page, cfg.entry_url)
            await page.evaluate("""() => {
                document.querySelector('[name=username]').value = 'PRIVATE-ACCOUNT';
                document.querySelector('[name=password]').value = 'PRIVATE-PASSWORD';
                document.querySelector('[name=username]').id = 'PRIVATE-ID';
                document.querySelector('[name=password]').placeholder = 'PRIVATE-PROMPT';
                history.replaceState(null, '', '/login;sessionid=PRIVATE-SESSION?ticket=PRIVATE-TICKET');
            }""")
            structure = await auth._structure(page)
        from internet_guard.models import FormEvidence
        evidence = FormEvidence(False, AuthCode.PAGE_CHANGED, structure)
        path = ReportStore(tmp_path / "reports").save(evidence)
        encoded = path.read_text(encoding="utf-8")
        assert "PRIVATE-" not in encoded
        assert "execution" not in encoded  # no hidden token field or value
        frame = json.loads(encoded)["structure"][0]
        assert frame["frame_path"] == "/login"
        assert frame["visible_buttons"][0]["label"] == "立即登录"
        assert frame["visible_buttons"][0]["form_auth_path_matches"]
        assert frame["rule_matches"]["username"]["visible"] == 1
        assert frame["rule_matches"]["password"]["usable"] == 1
        assert portal.submissions == 0


@pytest.mark.skipif(not ready(), reason="bundled browser not downloaded")
async def test_captcha_inspection_keeps_safe_structure(tmp_path):
    with MockPortal() as portal:
        cfg = Config(portal_origin=portal.origin, entry_url=portal.origin + "/login?captcha=1", auth_path="/login")
        result = await BrowserAuthenticator(cfg, tmp_path / "profile").inspect()
        assert result.code == AuthCode.CAPTCHA
        assert result.structure[0]["visible_buttons"]
        assert any(item["name"] == "captcha_code" for item in result.structure[0]["visible_inputs"])
        assert portal.submissions == 0
