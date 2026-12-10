import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from internet_guard.auth import browser_path
from internet_guard.network import EthernetAdapter, EthernetDiagnostics
from internet_guard.reports import ReportStore
from internet_guard.srun import capture_page, inspect_session


class WiredRoute:
    def route_index(self, _host):
        return 12

    def ethernet(self):
        return EthernetDiagnostics((EthernetAdapter("test-guid", "Ethernet", 12, "link_ready", "192.0.2.10", "192.0.2.1"),))


@pytest.mark.parametrize("entry", [
    "http://user@127.0.0.1/srun_portal_pc?ac_id=1",
    "http://127.0.0.1/srun_portal_pc?ac_id=1&ticket=sample",
    "http://127.0.0.1/srun_portal_pc?ac_id=1&ac_id=2",
    "http://127.0.0.1/srun_portal_pc?ac_id=1#fragment",
    "http://127.0.0.1/srun_portal_success?ac_id=1",
    "http://campus.example/srun_portal_pc?ac_id=1",
])
async def test_rejects_non_static_srun_entries(entry):
    assert await inspect_session(entry, network=object()) == "invalid_srun_entry"


async def test_requires_a_ready_wired_route():
    entry = "http://127.0.0.1/srun_portal_pc?ac_id=1"
    wifi = SimpleNamespace(route_index=lambda _: 15, ethernet=WiredRoute().ethernet)
    assert await inspect_session(entry, network=wifi) == "wired_route_not_confirmed"


@pytest.mark.skipif(
    not list(browser_path().glob("chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe")),
    reason="bundled browser not downloaded",
)
@pytest.mark.parametrize(("portal_mode", "expected"), [
    ("active", "authenticated"),
    ("expired", "login_required"),
    ("captcha", "captcha_required"),
    ("redirect", "portal_unavailable"),
])
async def test_srun_portal_check_never_reaches_session_change_endpoints(portal_mode, expected, tmp_path):
    requests = []

    class Portal(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_html(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def do_GET(self):
            path = urlsplit(self.path).path
            requests.append(("GET", path))
            if path == "/srun_portal_success":
                self.send_html('<button id="logout">注销</button><p>fixture account</p>')
            elif portal_mode == "redirect":
                self.send_response(302)
                self.send_header("Location", "/cgi-bin/srun_portal?action=logout")
                self.end_headers()
            elif portal_mode == "active":
                self.send_html("""<script>
                    fetch('/cgi-bin/srun_portal?action=logout').catch(() => {});
                    fetch('/srun_portal_pc', {method: 'POST'}).catch(() => {});
                    location.href = '/srun_portal_success?ac_id=1';
                </script>""")
            else:
                hidden = "" if portal_mode == "captcha" else " hidden"
                self.send_html('<input id="username" value="PRIVATE-ACCOUNT">'
                               '<input id="password" type="password" value="PRIVATE-PASSWORD">'
                               '<input type="hidden" value="PRIVATE-SESSION">'
                               f'<input id="captcha"{hidden}><button>校园网登录</button><button>电信登录</button>')

        def do_POST(self):
            requests.append(("POST", self.path))
            self.send_error(405)

    with ThreadingHTTPServer(("127.0.0.1", 0), Portal) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            entry = f"http://127.0.0.1:{server.server_port}/srun_portal_pc?ac_id=1&theme=pro"
            evidence = await capture_page(entry, network=WiredRoute())
        finally:
            server.shutdown()
            thread.join()

    report_path = ReportStore(tmp_path).save_srun(evidence)
    encoded = report_path.read_text(encoding="utf-8")
    report = json.loads(encoded)
    assert report_path.name.startswith("srun-inspection-")
    assert report["status"] == expected
    assert not report["credentials_submitted"]
    assert all(value not in encoded for value in ("PRIVATE-", "fixture account", "127.0.0.1", "ac_id"))
    if portal_mode in {"expired", "captcha"}:
        frame, = report["structure"]
        assert frame["frame_path"] == "/srun_portal_pc"
        assert [item["label"] for item in frame["visible_buttons"]] == ["校园网登录", "电信登录"]
        assert frame["rule_matches"]["submit"]["usable"] == 1
    assert requests == ([("GET", "/srun_portal_pc"), ("GET", "/srun_portal_success")]
                        if portal_mode == "active" else [("GET", "/srun_portal_pc")])
