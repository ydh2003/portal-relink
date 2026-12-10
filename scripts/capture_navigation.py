"""One-off read-only navigation diagnosis; not part of the delivered program."""
import asyncio
import argparse
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from internet_guard.auth import BrowserAuthenticator, browser_path
from internet_guard.clash import ClashClient
from internet_guard.config import ConfigStore, atomic_write, default_data_dir
from internet_guard.network import WindowsNetwork
from internet_guard.probes import Connectivity
from internet_guard.reports import make_report, safe_path
from internet_guard.security import protect_directory
from internet_guard.system_proxy import WinInetProxy


def address(url):
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        try:
            ipaddress.ip_address(host)
        except ValueError:
            host = ".".join("[omitted]" if re.search(r"\d{7,}|[a-f0-9]{20,}", part, re.I) or len(part) > 48 else part
                            for part in host.split("."))
        return {"scheme": parts.scheme if parts.scheme in ("http", "https", "about") else "other",
                "host": host, "port": parts.port,
                "path": safe_path(url)}
    except Exception:
        return {"invalid_address": True}


def local_state(cfg):
    clash = ClashClient(cfg.clash_config_path).read()
    try:
        proxy = WinInetProxy().read()
        active = proxy.active
    except Exception:
        active = "unavailable"
    return {"system_proxy_active": active, "clash_available": clash.available,
            "tun_enabled": clash.tun_enabled}


class Traced(BrowserAuthenticator):
    def __init__(self, config, profile):
        super().__init__(config, profile)
        self.trace = []
        self.online_checks = []
        self.static_redirect_logic = []
        self.resource_requests = []
        self.api_results = []
        self.started = time.monotonic()
        self.pages = {}
        self.requests = {}

    def request_index(self, request):
        if request not in self.requests:
            self.requests[request] = len(self.requests)
        return self.requests[request]

    def page_index(self, page):
        if page not in self.pages:
            self.pages[page] = len(self.pages)
        return self.pages[page]

    @asynccontextmanager
    async def _context(self, visible=False):
        async with super()._context(visible) as context:
            def record(request, event, **extra):
                try:
                    if not request.is_navigation_request() or len(self.trace) >= 30:
                        return
                    self.trace.append({"event": event, "main_frame": request.frame.parent_frame is None,
                        "request_index": self.request_index(request),
                        "page_index": self.page_index(request.frame.page),
                        "seconds": round(time.monotonic() - self.started, 2),
                        "trusted": self.config.trusted(request.url), **address(request.url), **extra})
                except Exception:
                    pass
            context.on("request", lambda request: record(request, "navigation_request"))
            context.on("response", lambda response: record(response.request, "navigation_response", status=response.status))
            def failed(request):
                match = re.search(r"net::ERR_[A-Z0-9_]+", request.failure or "")
                record(request, "navigation_failed", error_code=match[0][:60] if match else "unclassified")
            context.on("requestfailed", failed)
            def attach_page(page):
                self.page_index(page)
                def moved(frame):
                    if len(self.trace) < 30:
                        self.trace.append({"event": "frame_url_changed", "main_frame": frame.parent_frame is None,
                            "page_index": self.page_index(page), "seconds": round(time.monotonic() - self.started, 2),
                            "trusted": self.config.trusted(frame.url), **address(frame.url)})
                page.on("framenavigated", moved)
            for page in context.pages:
                attach_page(page)
            context.on("page", attach_page)
            def resource(request):
                if len(self.resource_requests) < 60 and request.resource_type in ("script", "xhr", "fetch", "document"):
                    self.resource_requests.append({"type": request.resource_type, "method": request.method,
                        "request_index": self.request_index(request), "seconds": round(time.monotonic() - self.started, 2),
                        "trusted": self.config.trusted(request.url), **address(request.url)})
            context.on("request", resource)
            pending = []
            async def examine(response):
                try:
                    if not self.config.trusted(response.url):
                        return
                    path = urlsplit(response.url).path.lower()
                    if response.request.resource_type in ("xhr", "fetch"):
                        info = {"status": response.status, "path": safe_path(response.url),
                            "request_index": self.request_index(response.request), "seconds": round(time.monotonic() - self.started, 2),
                            "online_related_path": "online" in path, "boolean_online_fields": [], "result_codes": []}
                        if len(self.api_results) >= 60:
                            return
                        self.api_results.append(info)
                        text = await response.text()
                        info["body_contains_189"] = "www.189.cn" in text
                        info["has_online_message"] = any(term in text for term in ("已在线", "已经在线", "已登录", "已经登录"))
                        if "json" not in response.headers.get("content-type", "").lower():
                            return
                        body = await response.json()
                        if isinstance(body, dict):
                            info["data_boolean"] = body.get("data") if type(body.get("data")) is bool else None
                            data = body.get("data")
                            info["data_has_online_user_info"] = isinstance(data, dict) and bool(data.get("portalOnlineUserInfo"))
                        flags = []
                        def booleans(item, depth=0):
                            if not isinstance(item, dict) or depth > 5:
                                return
                            for key, value in item.items():
                                if key.lower() in ("online", "useronline", "isonline") and type(value) is bool:
                                    flags.append({"field": key, "value": value})
                                if key.lower() in ("code", "resultcode", "result") and type(value) is int and -999 <= value <= 999:
                                    info["result_codes"].append({"field": key, "value": value})
                                if key.lower() in ("redirecturl", "jumpurl", "location", "redirect") and isinstance(value, str):
                                    if urlsplit(value).hostname == "www.189.cn":
                                        info["redirect_is_189"] = True
                                if isinstance(value, dict):
                                    booleans(value, depth + 1)
                        booleans(body)
                        info["boolean_online_fields"] = flags
                        if "useronline" in path:
                            self.online_checks.append({"status": response.status, "online_flags": flags})
                    elif response.request.resource_type == "script":
                        # Static code only; never response bodies from account APIs.
                        code = await response.text()
                        needle = "www.189.cn"
                        start = code.find(needle)
                        if start >= 0 and len(self.static_redirect_logic) < 3:
                            snippet = code[max(0, start - 200):start + 200]
                            # Output only whether fixed structural phrases occur;
                            # no arbitrary source text, runtime tokens or URLs.
                            self.static_redirect_logic.append({"contains_189_destination": True,
                                "nearby_user_online_branch": "userOnline" in snippet,
                                "nearby_online_term": "online" in snippet.lower(),
                                "nearby_location_assignment": "location" in snippet,
                                "nearby_terminal_load_route": "terminalLoad" in snippet})
                except Exception:
                    pass
            def examine_bounded(response):
                if len(pending) < 80:
                    pending.append(asyncio.create_task(examine(response)))
            context.on("response", examine_bounded)
            try:
                yield context
            finally:
                if pending:
                    try:
                        await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), 5)
                    except TimeoutError:
                        pass


async def collect(cfg, temporary_base):
    import httpx
    before = await asyncio.to_thread(local_state, cfg)
    snapshot = await asyncio.to_thread(WindowsNetwork().snapshot, cfg)
    network = {"connected": snapshot.connected, "ip_present": bool(snapshot.ipv4),
        "target_network_matches": cfg.target(snapshot), "identity_read_failed": bool(snapshot.error),
        "physical_route_matches": bool(snapshot.index and snapshot.route_index == snapshot.index)}
    probes = {}
    if cfg.target(snapshot) and snapshot.connected and snapshot.ipv4:
        try:
            batch = await asyncio.wait_for(Connectivity(cfg).check(snapshot), 8)
            probes = {"all_online": batch.online, "results": [{"kind": item.kind.value, "reason": item.reason}
                                                              for item in batch.results]}
        except Exception:
            probes = {"check_failed": True}
    else:
        # Do not query authentication on a different Wi-Fi or unidentified link.
        return {"outcome": "network_identity_not_confirmed", "network": network, "local_state_before": before}
    response_info = {}
    try:
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=5) as client:
            response = await client.get(cfg.entry_url)
            html = response.text
            response_info = {"status": response.status_code,
                "location": address(urljoin(cfg.entry_url, response.headers["location"])) if "location" in response.headers else None,
                "has_script_tags": "<script" in html.lower(),
                "contains_189_destination": "www.189.cn" in html,
                "contains_online_message": any(term in html for term in ("已在线", "已经在线", "已登录", "已经登录", "您已成功连接")),
                "contains_meta_refresh": bool(re.search(r"http-equiv\s*=\s*['\"]?refresh", html, re.I)),
                "contains_location_redirect": bool(re.search(r"(?:window\.)?location(?:\.href)?\s*=\s*['\"]https?://www\.189\.cn", html)),
                "contains_app_root": 'id="app"' in html or "id='app'" in html}
    except Exception as exc:
        response_info = {"error_type": type(exc).__name__}
    protect_directory(temporary_base)
    profile = Path(tempfile.mkdtemp(prefix="navigation-fresh-", dir=temporary_base))
    auth = Traced(cfg, profile)
    try:
        try:
            evidence = await asyncio.wait_for(auth.inspect(), 60)
            result = make_report(evidence)
        except TimeoutError:
            result = make_report(outcome="timeout")
        except Exception:
            result = make_report(outcome="inspection_error")
        return {"outcome": result["outcome"], "isolated_profile": True, "credentials_used": False,
            "starting_entry": address(cfg.entry_url), "network": network, "direct_probes": probes,
            "local_state_before": before, "direct_http_entry": response_info,
            "navigation_trace": auth.trace, "online_checks": auth.online_checks,
            "resource_requests": auth.resource_requests, "api_results": auth.api_results,
            "static_redirect_logic": auth.static_redirect_logic, "inspection": result,
            "local_state_after": await asyncio.to_thread(local_state, cfg)}
    finally:
        # Delete only the unique disposable profile we created, never the app's
        # browser-profile or any ordinary Edge/Chrome profile.
        target, parent = profile.resolve(), temporary_base.resolve()
        if target.is_relative_to(parent) and target != parent and target.name.startswith("navigation-fresh-"):
            try:
                shutil.rmtree(target)
            except OSError:
                pass


def check_runtime():
    import httpx
    import playwright.async_api
    root = browser_path()
    ready = bool(list(root.glob("chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe")))
    if sys.platform != "win32" or sys.version_info[:2] != (3, 12) or not ready:
        raise RuntimeError("runtime_incomplete")
    return {"python_312": True, "httpx_available": True, "playwright_available": True,
            "local_browser_available": True, "model_required": False, "download_required": False}


def save_capture(directory, report):
    protect_directory(directory)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = directory / f"navigation-{stamp}-{uuid.uuid4().hex[:12]}.json"
    encoded = json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")
    if len(encoded) > 131072:
        report = {"schema": 1, "outcome": "report_size_limit", "credentials_used": False,
                  "model_required": False, "credentials_submitted": False}
        encoded = json.dumps(report).encode("utf-8")
    atomic_write(path, encoded)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--before-login", action="store_true")
    parser.add_argument("--check-runtime", action="store_true")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir())
    args = parser.parse_args(argv)
    if args.check_runtime:
        try:
            print(json.dumps(check_runtime(), indent=2))
            return 0
        except Exception:
            print("本地运行文件不完整；请恢复文件后再采集，不要在断网时下载依赖。")
            return 1
    started = time.monotonic()
    print("正在采集。不会填写或提交密码，不会调整系统代理或 TUN。通常一分钟内完成，含清理最长约两分钟。", flush=True)
    report = {"schema": 1, "tool": "one_off_navigation_capture", "created_utc": datetime.now(timezone.utc).isoformat(),
        "user_declared_before_login": args.before_login, "credentials_used": False,
        "credentials_submitted": False, "model_required": False,
        "proxy_settings_modified_by_tool": False,
        "privacy": "No credentials, input values, cookies, request bodies, headers, screenshots, page HTML or session parameters. Paths use a strict static allowlist."}
    try:
        check_runtime()
        cfg = ConfigStore(args.data_dir).load()
        if cfg.enabled:
            report["outcome"] = "pause_guard_before_capture"
        elif (args.data_dir / "proxy-recovery.dpapi").exists():
            report["outcome"] = "proxy_recovery_pending"
        else:
            report.update(asyncio.run(asyncio.wait_for(collect(cfg, args.data_dir / "diagnostic-temp"), 90)))
    except TimeoutError:
        report["outcome"] = "capture_timeout"
    except Exception:
        # No exception text or traceback: browser failures can embed session URLs.
        report["outcome"] = "capture_error"
    report["duration_seconds"] = round(time.monotonic() - started, 2)
    if args.save:
        try:
            path = save_capture(args.data_dir / "reports", report)
            print("采集报告已保存：\n" + str(path), flush=True)
            print("请用平常的浏览器手动登录，恢复网络后把这份 navigation- 开头的 JSON 文件发给我。", flush=True)
        except Exception:
            print("报告保存失败：请检查目录权限或磁盘空间。本次不能当成已保存。", flush=True)
            return 1
    else:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    if report["outcome"] == "pause_guard_before_capture":
        print("请先在守护程序中点击“暂停”，再运行本采集入口。")
    elif report["outcome"] == "proxy_recovery_pending":
        print("存在待恢复的代理记录，请先处理恢复；本次没有打开认证页面。")
    elif report["outcome"] == "network_identity_not_confirmed":
        print("没有确认当前是已绑定的目标 Wi-Fi；本次只保存了本地状态。请检查 Wi-Fi 和绑定设置。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
