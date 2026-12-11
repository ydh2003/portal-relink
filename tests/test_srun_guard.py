import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest

from internet_guard.auth import browser_path
from internet_guard.guard import Guard
from internet_guard.models import Credentials, ProbeBatch, ProbeKind, ProbeResult, State
from internet_guard.network import EthernetAdapter, EthernetDiagnostics
from internet_guard.srun import STATUS_CALLBACK, SrunAuthenticator
from internet_guard.srun_guard import BoundWiredNetwork, SrunConnectivity, current_binding


class NativeWired:
    fingerprint = "a" * 64
    active_index = 12
    status = "link_ready"
    guid = "9a2c4378-db88-4e02-a504-0a8a448b782b"
    ipv4 = "192.0.2.10"

    def route_index(self, _host, *, bound_index=0):
        return self.active_index

    def ethernet(self):
        return EthernetDiagnostics((EthernetAdapter(self.guid, "Ethernet", 12, self.status,
                                                    self.ipv4, "192.0.2.1"),))

    def gateway_fingerprint(self, _index, _gateway):
        return self.fingerprint


class CountingVault:
    reads = 0

    def get(self):
        self.reads += 1
        return Credentials("fixture-account", "fixture-secret")


@pytest.mark.skipif(
    not list(browser_path().glob("chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe")),
    reason="bundled browser not downloaded",
)
@pytest.mark.parametrize(("mode", "state", "reads"), [
    ("expired", State.ONLINE, 1),
    ("status_only", State.ONLINE, 1),
    ("active", State.BACKOFF, 0),
    ("captcha", State.USER_ACTION, 0),
    ("different_gateway", State.WRONG_NETWORK, 0),
    ("unplugged", State.WAIT_NETWORK, 0),
    ("route_changed", State.WAIT_NETWORK, 1),
])
async def test_wired_guard_submits_once_only_for_a_confirmed_campus_session(mode, state, reads, tmp_path, recovery):
    native = NativeWired()
    native.ipv4 = "127.0.0.1"
    logged_in = mode == "active"
    transmitted = []
    confirmed = []

    class Portal(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_html(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))

        def do_GET(self):
            nonlocal logged_in
            requested = urlsplit(self.path)
            if requested.path == "/srun_portal_pc":
                if logged_in:
                    self.send_html("<script>location.href='/srun_portal_success'</script>")
                    return
                captcha = '<input id="captcha" placeholder="验证码">' if mode == "captcha" else ""
                navigate = "" if mode == "status_only" else "location.href='/srun_portal_success';"
                self.send_html(f"""<input id="username"><input id="password" type="password">{captcha}
                    <button id="campus">校园网登录</button><button id="carrier">电信登录</button>
                    <script>
                    document.querySelector('#carrier').onclick = () => fetch('/carrier-login');
                    document.querySelector('#campus').onclick = async () => {{
                        await fetch('/cgi-bin/get_challenge');
                        const secret = document.querySelector('#password').value;
                        const user = document.querySelector('#username').value;
                        const base = '/cgi-bin/srun_portal?username=' + user + '&password=' + secret;
                        await fetch(base + '&action=logout&ac_id=1').catch(() => {{}});
                        await fetch(base + '&action=login&ac_id=2').catch(() => {{}});
                        await Promise.allSettled([
                            fetch(base + '&action=login&ac_id=1'),
                            fetch(base + '&action=login&ac_id=1&duplicate=1')
                        ]);
                        if (!(await (await fetch('/cgi-bin/rad_user_info')).text()).includes('active')) return;
                        {navigate}
                    }};
                    </script>""")
            elif requested.path == "/srun_portal_success":
                self.send_html('<button id="logout">注销</button>')
            elif requested.path == "/cgi-bin/get_challenge":
                transmitted.append("challenge")
                if mode == "route_changed":
                    native.active_index = 15
                self.send_html("fixture-challenge")
            elif requested.path == "/cgi-bin/rad_user_info":
                if parse_qs(requested.query).get("callback") == [STATUS_CALLBACK]:
                    status = {"error": "not_online"}
                    if logged_in:
                        confirmed.append(True)
                        status = {"error": "ok", "user_name": "fixture-account", "online_ip": native.ipv4}
                    self.send_html(f"{STATUS_CALLBACK}({json.dumps(status)});")
                else:
                    self.send_html("active" if logged_in else "offline")
            elif requested.path == "/cgi-bin/srun_portal":
                query = parse_qs(requested.query)
                transmitted.append((query["action"], query["ac_id"], query["username"], query["password"]))
                logged_in = True
                self.send_html("ok")
            else:
                transmitted.append(requested.path)
                self.send_error(404)

    class LocalConnectivity(SrunConnectivity):
        async def check(self, snapshot, proxy=None):
            kind = ProbeKind.ONLINE if logged_in and mode != "active" else ProbeKind.FAILURE
            return ProbeBatch((ProbeResult(kind),))

    with ThreadingHTTPServer(("127.0.0.1", 0), Portal) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            entry = f"http://127.0.0.1:{server.server_port}/srun_portal_pc?ac_id=1"
            binding = current_binding(entry, native)
            cfg = binding.config()
            cfg.failure_threshold = 1
            cfg.verify_delay = 0
            if mode == "different_gateway":
                native.fingerprint = "b" * 64
            elif mode == "unplugged":
                native.status = "disconnected"
            vault = CountingVault()
            network = BoundWiredNetwork("127.0.0.1", native)
            browser = SrunAuthenticator(cfg, tmp_path / "profile", network)
            guard = Guard(cfg, network, LocalConnectivity(cfg), browser, recovery, vault)
            await guard.tick()
        finally:
            server.shutdown()
            thread.join()

    assert guard.status.state == state
    assert vault.reads == reads
    if mode in {"expired", "status_only"}:
        assert transmitted == ["challenge", (["login"], ["1"], ["fixture-account"], ["fixture-secret"])]
    elif mode == "route_changed":
        assert transmitted == ["challenge"]
    else:
        assert transmitted == []
    if mode == "status_only":
        assert confirmed
    assert not recovery.system.writes and not recovery.clash.writes
