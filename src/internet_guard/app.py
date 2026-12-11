import asyncio
import dataclasses
import os
import queue
import threading
import time
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__

from .clash import ClashClient
from .config import Config, ProbeSpec, shared_settings
from .entry import inspect_current_login
from .guard import Guard
from .models import AuthCode, LABELS, REASONS, State
from .network import WindowsNetwork
from .profiles import (NetworkBinding, Profiles, ProfileStore, profile_components,
                       profile_network, profile_vault)
from .recovery import JournalStore, ProxyCoordinator
from .reports import ReportStore
from .security import credential_error_code, protect_directory, setup_logging
from .srun import SessionStatus, capture_page, portal_config
from .system_proxy import WinInetProxy
from . import updates
from .ui_theme import (
    IconLibrary,
    THEMES,
    apply_dwm_titlebar,
    detect_windows_dark_mode,
    draw_app_emblem,
    enable_dpi_awareness,
)
from .ui_views import PortalRelinkUI, report_conclusion, report_explanation
from .ui_widgets import ThemeBinder


class DesktopApp:
    VERIFY_TIMEOUT = 60
    UPDATE_INTERVAL_MS = 6 * 60 * 60 * 1000

    def __init__(self, directory: Path, *, show_window=False):
        enable_dpi_awareness()
        import tkinter as tk
        from tkinter import ttk
        import pystray
        from PIL import Image, ImageDraw, ImageTk

        self.tk = tk
        protect_directory(directory)
        setup_logging(directory / "logs")
        self.directory = directory
        self.reports = ReportStore(directory / "reports")
        self.store = ProfileStore(directory)
        try:
            self.profiles = self.store.load_profiles()
            self.invalid_config = False
        except (ValueError, TypeError, OSError, KeyError, AttributeError):
            self.profiles = Profiles()
            self.invalid_config = True
        self.config = self.profiles.config
        self._profile_revision = 0
        self._worker_revision = 0
        self._profile_lock = threading.Lock()
        self.settings_saving = False
        self._binding_running = False
        self.events = queue.Queue()
        self.root = tk.Tk()
        self.root.title("Internet Guard 网络守护 " + __version__)

        try:
            scale = min(2.5, max(1.0, float(self.root.winfo_fpixels("1i")) / 96.0))
        except Exception:
            scale = 1.0
        try:
            sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
            win_w = min(int(980 * scale), max(760, sw - 60))
            win_h = min(int(720 * scale), max(600, sh - 80))
            min_w = min(int(820 * scale), win_w)
            min_h = min(int(600 * scale), win_h)
            pos_x = max(0, (sw - win_w) // 2)
            pos_y = max(0, (sh - win_h) // 2)
            self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
            self.root.minsize(min_w, min_h)
        except Exception:
            self.root.geometry("960x700")
            self.root.minsize(820, 600)

        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)

        self.Image, self.ImageDraw = Image, ImageDraw
        try:
            self._window_icon = ImageTk.PhotoImage(draw_app_emblem(32))
            self.root.iconphoto(True, self._window_icon)
        except Exception:
            self._window_icon = None

        self.status_var = tk.StringVar(value="正在读取网络状态…")
        self.detail_var = tk.StringVar()
        self.page_var = tk.StringVar()
        self.page_detail_var = tk.StringVar()
        self.report_var = tk.StringVar()
        self.settings_status = tk.StringVar()
        self.binding_status = tk.StringVar()
        self.connection_message = ""
        self.probes_var = tk.BooleanVar()
        self.adjust_var = tk.BooleanVar(value=self.config.allow_proxy_adjustment)
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.saved_username = ""
        self.changing_credentials = False
        self.vars = {
            key: tk.StringVar() for key in (
                "entry_url", "portal_origin", "username_selector", "password_selector", "submit_selector", "auth_path",
            )
        }
        self.probe_rows = [tuple(tk.StringVar() for _ in range(3)) for _ in range(5)]
        self._load_connection_form()
        for row in self.probe_rows:
            for variable in row:
                variable.trace_add("write", self.probe_rules_edited)
        self.vars["entry_url"].trace_add("write", self.srun_entry_edited)
        self.update_var = tk.StringVar()
        self.update_release = None
        self.update_future = None
        self.update_plan = None
        self.update_notified = ""
        self.update_prompted = ""
        self._install_directory = updates.installed_program()

        self.clash_path_var = tk.StringVar(value=self.config.clash_config_path)
        self.interval_var = tk.StringVar(value=str(int(self.config.interval) if float(self.config.interval).is_integer() else self.config.interval))
        self.threshold_var = tk.StringVar(value=str(self.config.failure_threshold))
        self.auth_timeout_var = tk.StringVar(value=str(int(self.config.auth_timeout) if float(self.config.auth_timeout).is_integer() else self.config.auth_timeout))

        self.verify_running = False
        self.verify_future = None
        self.verify_started = 0
        self.verify_phase = ""
        self.verify_timer = None
        self.manual_future = None
        self.last_guard_status = None
        self.history: list[tuple[float, State, str]] = []
        self._telemetry_inflight = False
        self._stopping = False
        self._last_telemetry_at = 0.0

        self.ttk_style = ttk.Style(self.root)
        try:
            self.ttk_style.theme_use("clam")
        except Exception:
            pass

        initial_theme = "dark" if detect_windows_dark_mode() else "light"
        palette = THEMES[initial_theme]
        self.icons = IconLibrary(scale=scale)
        self.binder = ThemeBinder(palette, self.icons, scale=scale)
        self._apply_ttk_scrollbar_theme(palette)

        self.ui = PortalRelinkUI(self, self.binder)
        self._bind_mousewheel()
        apply_dwm_titlebar(self.root, palette)

        self.loop = asyncio.new_event_loop()
        self.network = WindowsNetwork()
        self.journal = JournalStore(directory / "proxy-recovery.dpapi")
        coordinator = ProxyCoordinator(WinInetProxy(), ClashClient(self.config.clash_config_path), self.journal)
        components = profile_components(self.profiles.access, self.config, self.network, directory)
        self.guard = Guard(self.config, *components, coordinator, profile_vault(self.config),
                           lambda value: self.events.put(("status", (self._worker_revision, value))))
        if self.invalid_config:
            self.guard.blocked = "invalid_saved_configuration"
        self.thread = threading.Thread(target=self.worker, daemon=False, name="local-network-guard")
        self.thread.start()

        self.icon = pystray.Icon(
            "InternetGuard",
            self.draw_icon("#64748b"),
            "Internet Guard",
            menu=pystray.Menu(
                pystray.MenuItem("状态与设置", lambda *_: self.events.put(("show", None)), default=True),
                pystray.MenuItem("暂停自动重连", lambda *_: self.events.put(("pause", None))),
                pystray.MenuItem("开启 / 恢复自动重连", lambda *_: self.events.put(("resume", None))),
                pystray.MenuItem("手动打开登录页", lambda *_: self.events.put(("manual", None))),
                pystray.MenuItem("打开日志目录", lambda *_: self.events.put(("logs", None))),
                pystray.MenuItem("打开诊断报告目录", lambda *_: self.events.put(("reports", None))),
                pystray.MenuItem("检查更新", lambda *_: self.events.put(("update_check", None))),
                pystray.MenuItem("退出程序（自动还原代理）", lambda *_: self.events.put(("quit", None))),
            ),
        )
        self.icon.run_detached()
        self.root.bind("<Map>", self._on_window_mapped, add="+")
        self.root.after(100, self.poll)
        self.root.after(300, self._auto_telemetry_tick)
        if self._install_directory is not None:
            self.root.after(1800, self._auto_update_tick)
        if not show_window and (self.active_enabled or (not self.invalid_config and self.store.path.exists())):
            self.root.withdraw()

    def _apply_ttk_scrollbar_theme(self, p):
        try:
            self.ttk_style.configure(
                "Vertical.TScrollbar",
                background=p.scrollbar_thumb,
                troughcolor=p.scrollbar_trough,
                bordercolor=p.scrollbar_trough,
                darkcolor=p.scrollbar_thumb,
                lightcolor=p.scrollbar_thumb,
                arrowcolor=p.text_muted,
                relief="flat",
                borderwidth=0,
                width=self.binder.px(10),
            )
            self.ttk_style.map("Vertical.TScrollbar", background=[("active", p.border_strong)])
        except Exception:
            pass

    def toggle_theme(self):
        next_name = "light" if self.binder.palette.is_dark else "dark"
        palette = THEMES[next_name]
        self._apply_ttk_scrollbar_theme(palette)
        self.binder.apply(palette)
        apply_dwm_titlebar(self.root, palette)

    def _bind_mousewheel(self):
        def on_wheel(event):
            scroller = self.ui.active_scroller()
            if scroller is not None:
                try:
                    scroller.scroll_by(event.delta)
                except Exception:
                    pass
        try:
            self.root.bind_all("<MouseWheel>", on_wheel)
        except Exception:
            pass

    def draw_icon(self, color):
        accent = "#38bdf8" if color == "#2563eb" else color
        return draw_app_emblem(64, color=color, accent=accent)

    def worker(self):
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self.guard.run())
        finally:
            pending = asyncio.all_tasks(self.loop)
            for task in pending:
                task.cancel()
            if pending:
                self.loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self.loop.run_until_complete(self.loop.shutdown_asyncgens())
            self.loop.close()
            self.events.put(("stopped", None))

    @property
    def active_enabled(self):
        return self.config.enabled

    @property
    def connection_busy(self):
        return self.verify_running or self._binding_running or self._stopping

    def _commit_profiles(self, profiles, *, clear=False):
        with self._profile_lock:
            profiles = profiles.with_settings(**shared_settings(self.config))
            config = profiles.config
            config.validate()
            self.store.save_profiles(profiles)
            previous_access, previous = self.profiles.access, self.config
            self.profiles, self.config = profiles, config
            self.invalid_config = False
            swap = previous_access != profiles.access or previous.signature(page=True) != config.signature(page=True)
            if swap:
                self._profile_revision += 1
            revision = self._profile_revision
        if swap:
            self.last_guard_status = None
            if self.manual_future and not self.manual_future.done():
                self.manual_future.cancel()

        async def update():
            if revision != self._profile_revision:
                return
            if not config.enabled and self.guard.config.enabled:
                self.guard.update(dataclasses.replace(self.guard.config, enabled=False))
            async with self.guard.busy:
                with self._profile_lock:
                    if revision != self._profile_revision or self._stopping:
                        return
                    active, access = self.config, self.profiles.access
                    if revision != self._worker_revision:
                        components = profile_components(access, active, self.network, self.directory)
                        self._worker_revision = revision
                        self.guard.use_profile(active, *components, profile_vault(active))
                    else:
                        self.guard.update(active, clear and active.enabled)

        asyncio.run_coroutine_threadsafe(update(), self.loop)
        self.ui.update_guard_status(self.last_guard_status)

    def _load_connection_form(self):
        self._loading_form = True
        cfg = self.config
        for key, variable in self.vars.items():
            variable.set(getattr(cfg, key))
        entry = urlsplit(cfg.entry_url)
        if f"{entry.scheme}://{entry.netloc}" == cfg.portal_origin:
            self.vars["portal_origin"].set("")
        if cfg.entry_url == Config.entry_url:
            self.vars["entry_url"].set("")
        for index, row in enumerate(self.probe_rows):
            probe = cfg.probes[index] if index < len(cfg.probes) else None
            values = (probe.url, str(probe.status), probe.body or "") if probe else ("", "", "")
            for variable, value in zip(row, values):
                variable.set(value)
        self.probes_var.set(cfg.probes_verified)
        self.binding_status.set("")
        self.connection_message = ""
        self._reset_page_result()
        self._refresh_account()
        self._loading_form = False

    def _reset_page_result(self):
        self.page_var.set("登录页已验证" if self.config.page_verified else "登录页待检查")
        self.page_detail_var.set("检查会在后台打开登录页和识别表单。")
        self.report_var.set("")

    def _refresh_account(self, *, keep_input=False):
        try:
            cfg = self.config
            if cfg.authentication == "srun":
                cfg = portal_config(self.vars["entry_url"].get().strip())
                cfg.authentication = "srun"
            self.saved_username = profile_vault(cfg).saved_username()
        except Exception:
            self.saved_username = ""
        if not keep_input:
            self.username.set("")
            self.password.set("")
            self.changing_credentials = False

    def select_profile(self, **selection):
        if self.connection_busy or self.active_enabled or all(
                getattr(self.profiles, key) == value for key, value in selection.items()):
            return
        try:
            self._commit_profiles(self.profiles.select(**selection))
        except OSError:
            self.error("configuration_save_failed")
            return
        self._load_connection_form()
        self.ui.refresh_connection()
        self.request_telemetry_refresh()

    def change_credentials(self, editing):
        if self.connection_busy or self.active_enabled:
            return
        self.changing_credentials = editing
        self.username.set(self.saved_username if editing else "")
        self.password.set("")
        self.ui.refresh_connection()

    def candidate(self):
        saved = self.config
        entry = self.vars["entry_url"].get().strip()
        if saved.authentication == "srun":
            preset = portal_config(entry)
            cfg = dataclasses.replace(saved, **{key: getattr(preset, key) for key in self.vars})
        else:
            fields = {key: var.get().strip() for key, var in self.vars.items()}
            if not fields["entry_url"]:
                fields["entry_url"] = Config.entry_url
            address = urlsplit(fields["entry_url"])
            if not fields["portal_origin"] and address.netloc:
                fields["portal_origin"] = f"{address.scheme}://{address.netloc}"
            cfg = dataclasses.replace(saved, **fields, probes=self._candidate_probes())
        cfg.enabled = False
        cfg.page_verified &= cfg.signature(page=True) == saved.signature(page=True)
        cfg.probes_verified = saved.authentication == "srun" or self.probes_var.get()
        cfg.validate()
        return cfg

    def _candidate_probes(self):
        probes = []
        for row in self.probe_rows:
            url, expected = (variable.get().strip() for variable in row[:2])
            if url:
                status = int(expected or "200")
                if not 100 <= status <= 599:
                    raise ValueError("invalid_probes")
                body = row[2].get()
                matches_empty_body = any(p.url == url and p.status == status and p.body == "" for p in self.config.probes)
                probes.append(ProbeSpec(url, status=status, body=body if body or matches_empty_body else None))
        return probes

    def probe_rules_edited(self, *_):
        if self._loading_form:
            return
        try:
            changed = self._candidate_probes() != self.config.probes
        except ValueError:
            changed = True
        if changed:
            self.probes_var.set(False)

    def srun_entry_edited(self, *_):
        if not self._loading_form and self.profiles.authentication == "srun":
            self.page_var.set("登录地址已修改，请重新检查。")
            self._refresh_account()
            self.ui.refresh_connection()

    def bind_network(self):
        if self.connection_busy or self.active_enabled:
            return
        access = self.profiles.access
        self._binding_running = True
        self.binding_status.set("正在读取当前网络…")
        self.ui.refresh_connection()

        def inspect():
            if access == "wifi":
                snapshot = self.network.snapshot(Config(interface_alias="", portal_origin=""))
                if snapshot.error or not snapshot.connected or not snapshot.ssid:
                    raise ValueError(snapshot.error or "wlan_not_connected")
                return NetworkBinding(snapshot.guid, snapshot.alias, snapshot.ssid)
            result = self.network.ethernet()
            ready = [item for item in result.adapters if item.status == "link_ready"]
            if result.error or len(ready) != 1:
                raise ValueError(result.error or ("multiple_wired_adapters" if ready else "wired_adapter_not_ready"))
            adapter = ready[0]
            fingerprint = self.network.gateway_fingerprint(adapter.index, adapter.gateway)
            if not fingerprint:
                raise ValueError("wired_gateway_not_confirmed")
            return NetworkBinding(adapter.guid, adapter.alias, gateway_fingerprint=fingerprint)

        future = asyncio.run_coroutine_threadsafe(asyncio.to_thread(inspect), self.loop)
        future.add_done_callback(lambda f: self.events.put(("network_bound", f)))

    def _finish_binding(self, future):
        self._binding_running = False
        if self._stopping:
            return
        self.binding_status.set("")
        try:
            binding = future.result()
            if binding != self.profiles.binding:
                self._commit_profiles(self.profiles.with_binding(binding))
                self.probes_var.set(self.config.probes_verified)
                self._reset_page_result()
            self.binding_status.set("已保存网络绑定。")
            self.request_telemetry_refresh()
        except ValueError as exc:
            self.error(str(exc))
        except Exception:
            self.error("configuration_save_failed")
        self.ui.refresh_connection()

    def save_settings(self):
        if self.settings_saving or self._stopping:
            return
        try:
            settings = dict(
                interval=float(self.interval_var.get().strip()), failure_threshold=int(self.threshold_var.get().strip()),
                auth_timeout=float(self.auth_timeout_var.get().strip()), allow_proxy_adjustment=self.adjust_var.get(),
                clash_config_path=self.clash_path_var.get().strip(),
            )
            dataclasses.replace(self.config, **settings).validate()
        except (TypeError, ValueError) as exc:
            self.configuration_error(exc)
            return
        self.settings_saving = True
        self.ui.settings_save.configure(state="disabled")
        self.settings_status.set("正在应用设置…")

        async def apply():
            async with self.guard.busy:
                if self._stopping:
                    return "stopped"
                coordinator = self.guard.coordinator
                controller = ClashClient(settings["clash_config_path"])
                if coordinator.clash.config_path != controller.config_path:
                    # Keep the saved controller usable across restart until its journal is cleared.
                    restored = await coordinator.restore()
                    if restored.conflict:
                        self.guard.blocked = "manual_proxy_change_preserved"
                    if not restored.complete:
                        return "restore_pending"
                with self._profile_lock:
                    profiles = self.profiles.with_settings(**settings)
                    config = profiles.config
                    self.store.save_profiles(profiles)
                    self.profiles, self.config = profiles, config
                    self.invalid_config = False
                    coordinator.clash = controller
                    if self._worker_revision == self._profile_revision:
                        self.guard.update(config)
                return "saved"

        future = asyncio.run_coroutine_threadsafe(apply(), self.loop)
        future.add_done_callback(lambda result: self.events.put(("settings_applied", result)))

    def error(self, code):
        from tkinter import messagebox
        messages = {
            "setup_not_verified": "请依次绑定网络、检查登录页并确认连通性检测，然后保存账号密码。",
            "portal_url_required": "请填写实际使用的登录页网址。",
            "invalid_srun_entry": "请填写有效的深澜入口网址，保留 srun_portal_pc 与 ac_id 参数。",
            "wired_adapter_not_ready": "没有找到已就绪的有线网口。请连接网线并等待系统获取 IP 和网关。",
            "multiple_wired_adapters": "检测到多个已就绪的有线网口。请暂时断开其他网线后重试。",
            "wired_gateway_not_confirmed": "暂时无法确认有线网关。请等待网络就绪后重试。",
            "ethernet_inspection_unavailable": "无法读取有线网卡状态，请检查 Windows 网络设置。",
            "invalid_probes": "请保留 1–5 条有效的连通性检查规则。",
            "invalid_probe_url": "请填写有效的 HTTP 或 HTTPS 检查网址。",
            "http_probe_requires_expected_body": "HTTP 检查规则需要填写预期响应内容。",
            "https_probe_required": "请至少保留一条 HTTPS 连通性检查规则。",
            "invalid_auth_path": "认证流程路径只填写 / 开头的路径，例如 /cas-sso/login；不要填写域名或完整网址。",
            "invalid_portal_configuration": "认证参考地址需要填写完整网址，且协议、主机和端口须与可信认证站点一致。",
            "persisted_entry_contains_transient_credentials": "认证入口中包含旧会话参数或凭据，请使用新鲜流程的稳定入口。",
            "invalid_timing": "检测间隔（5-300 秒）、失败阈值（1-10）或认证超时（10-120 秒）超出允许范围。",
            "invalid_configuration": "设置格式无效，请检查认证入口、认证流程路径、探测设置和检测参数。",
            "report_folder_unavailable": "无法打开检查报告文件夹，请检查本地目录权限或存储空间。",
            "manual_browser_failed": "无法打开登录页。请确认当前已连接绑定的网络，检查登录网址和代理状态。",
            "wlan_not_connected": "当前未连接 Wi-Fi，请先连接需要守护的无线网络后再读取绑定。",
            "wlan_access_denied": "无法读取 Wi-Fi 身份（权限受限），请检查 Windows Wi-Fi / 位置权限。",
            "wlan_identity_unavailable": "无法获取当前 Wi-Fi 名称，请检查系统位置权限或重新连接无线网络。",
            "target_adapter_not_unique": "未找到唯一匹配的物理 Wi-Fi 网卡，请确认无线网卡已启用并连接。",
            "empty_credentials": "请同时填写账号和密码。保存成功后密码框会清空，空白不代表已保存的密码被删除。",
            "credential_too_long": "密码超过 Windows 凭据管理器的存储长度限制，未保存本次输入。",
            "credential_format_error": "凭据数据格式不兼容。请确认运行的是完整的 0.1.5 或更新版本；不要因此更改真实密码。",
            "credential_timezone_missing": "程序包缺少读取凭据时使用的时间转换依赖。请更新至完整的 0.1.5 或更新版本；已成功保存的密码不用重新填写。",
            "credential_component_missing": "Windows 凭据组件未能加载，请使用完整运行文件夹，不要只复制 EXE。",
            "credential_access_denied": "Windows 拒绝保存或读取凭据（错误 5）。请检查系统策略；不需要先尝试管理员运行。",
            "credential_session_unavailable": "当前 Windows 登录会话无法访问凭据管理器（错误 1312）。请在正常登录后的桌面会话运行程序。",
            "credential_not_saved": "还没有找到本程序保存的凭据。请在本地填写账号密码并保存设置。",
            "credential_parameter_error": "Windows 拒绝了凭据保存参数（错误 87）。请保持暂停并反馈这条提示，不要反复改密码。",
            "credential_vault_unavailable": "Windows 凭据保存或读取失败，未确认成功。请保持暂停并反馈此提示；不会改用明文文件保存密码。",
            "configuration_save_failed": "无法保存本地设置。自动认证尚未启用，请检查配置目录权限或存储空间。",
        }
        messagebox.showerror("网络守护", messages.get(code, messages["invalid_configuration"]), parent=self.root)

    def configuration_error(self, exc):
        codes = {"invalid_auth_path", "invalid_portal_configuration", "invalid_srun_entry", "portal_url_required",
                 "persisted_entry_contains_transient_credentials", "invalid_timing", "setup_not_verified",
                 "invalid_probes", "invalid_probe_url", "http_probe_requires_expected_body", "https_probe_required"}
        self.error(str(exc) if isinstance(exc, ValueError) and str(exc) in codes else "invalid_configuration")

    def verify_page(self):
        if self.connection_busy or self.active_enabled:
            return
        try:
            cfg = self.candidate()
            if not self.profiles.binding.ready(self.profiles.access):
                raise ValueError("setup_not_verified")
            if urlsplit(cfg.entry_url).hostname == "portal.example":
                raise ValueError("portal_url_required")
            cfg.page_verified = False
            self._commit_profiles(self.profiles.with_config(cfg))
        except (ValueError, TypeError) as exc:
            self.configuration_error(exc)
            return
        except OSError:
            self.error("configuration_save_failed")
            return

        self.verify_running = True
        self.verify_started = time.monotonic()
        self.verify_phase = "等待当前任务结束"
        self.page_detail_var.set("正在后台检查登录页，密码不会填写或提交。")
        self.report_var.set("")
        self.ui.verify_progress.start()
        self.ui.refresh_connection()
        access = self.profiles.access

        async def verify():
            async with self.guard.busy:
                result = await self.guard.coordinator.restore()
                if not result.complete:
                    return None
                network, probes, auth = profile_components(access, cfg, self.network, self.directory)
                if cfg.authentication == "srun":
                    self.events.put(("verify_phase", "检查深澜入口和登录页"))
                    return await capture_page(cfg.entry_url, network, binding=cfg)
                return await inspect_current_login(cfg, network, probes, auth,
                    lambda phase: self.events.put(("verify_phase", phase)))

        operation = asyncio.wait_for(verify(), self.VERIFY_TIMEOUT)
        self.verify_future = asyncio.run_coroutine_threadsafe(operation, self.loop)
        self.verify_future.add_done_callback(lambda f: self.events.put(("verified", (f, cfg))))
        self.verification_tick()

    def verification_tick(self):
        self.verify_timer = None
        if self.verify_running:
            elapsed = int(time.monotonic() - self.verify_started)
            self.page_var.set(f"正在检查：{self.verify_phase}（{elapsed} 秒）")
            self.verify_timer = self.root.after(500, self.verification_tick)

    def verified_result(self, future, checked):
        if self._stopping:
            return
        outcome, evidence, srun_evidence = None, None, None
        ready = False
        try:
            result = future.result()
            if result is None:
                outcome = "restore_pending"
            elif checked.authentication == "srun":
                srun_evidence = result
                # Existing wired users keep their recognized session workflow. A new
                # Wi-Fi binding must first expose the recognized login form.
                ready = result.status == SessionStatus.LOGIN_REQUIRED or (
                    self.profiles.access == "wired" and result.status == SessionStatus.AUTHENTICATED)
            else:
                evidence = result
                ready = evidence.ready
        except TimeoutError:
            outcome = "timeout"
        except Exception:
            outcome = "inspection_error"
        try:
            unchanged = checked.signature(page=True) == self.candidate().signature(page=True)
        except (TypeError, ValueError):
            unchanged = False
        if not unchanged:
            outcome, ready = "settings_changed", False
            srun_evidence = None
        if ready:
            try:
                cfg = dataclasses.replace(self.config, page_verified=True)
                self._commit_profiles(self.profiles.with_config(cfg))
            except (OSError, ValueError):
                outcome, ready = "configuration_save_failed", False
                srun_evidence = None

        if srun_evidence is not None:
            code = srun_evidence.status.value
            detail = ("页面结构已确认，可以继续保存账号。" if ready else
                      "当前已在线。下次出现深澜登录表单时请再检查。"
                      if code == "authenticated" else report_explanation(code))
        else:
            code = outcome or evidence.code.value
            detail = report_explanation(outcome or evidence.detail or code)
            if evidence is not None and not outcome and evidence.detail in {"already_online", "navigation_away"}:
                code = evidence.detail
        self.page_var.set(report_conclusion(code)[0])
        self.page_detail_var.set(detail)
        try:
            duration = time.monotonic() - self.verify_started
            if srun_evidence is not None:
                self.reports.save_srun(srun_evidence, duration=duration)
            else:
                self.reports.save(evidence, outcome=outcome, duration=duration)
            self.report_var.set("检查报告已保存。")
        except Exception:
            self.report_var.set("检查报告保存失败，请查看本机存储空间或目录权限。")
        if self.verify_timer is not None:
            self.root.after_cancel(self.verify_timer)
            self.verify_timer = None
        self.verify_running = False
        self.verify_future = None
        self.ui.verify_progress.stop()
        self.ui.refresh_connection()
        if self.ui.active_page == "reports":
            self.ui.refresh_reports_list()

    def save_connection(self, *, enable=False, use_form=True):
        if self.connection_busy or (self.active_enabled and use_form):
            return
        try:
            cfg = self.candidate() if use_form else self.config
            cfg = dataclasses.replace(cfg, enabled=enable)
            if enable and not self.profiles.binding.ready(self.profiles.access):
                raise ValueError("setup_not_verified")
            cfg.validate()
        except (ValueError, TypeError) as exc:
            self.configuration_error(exc)
            return

        username, password = self.username.get().strip(), self.password.get()
        editing = use_form and (self.changing_credentials or username or password)
        try:
            if editing:
                profile_vault(cfg).set(username, password)
                self.username.set("")
                self.password.set("")
            elif enable:
                profile_vault(cfg).get()
        except Exception as exc:
            self.password.set("")
            self.error(credential_error_code(exc))
            return
        finally:
            del password

        try:
            self._commit_profiles(self.profiles.with_config(cfg), clear=enable)
        except OSError:
            self.error("configuration_save_failed")
            return
        self._refresh_account()
        self._reset_page_result()
        self.connection_message = "已开启自动重连。" if enable else "已保存设置，自动重连已暂停。"
        self.ui.refresh_connection()

    def resume(self):
        if self.connection_busy:
            return
        try:
            dataclasses.replace(self.config, enabled=True).validate()
            if not self.profiles.binding.ready(self.profiles.access):
                raise ValueError("setup_not_verified")
        except ValueError:
            self.ui.open_connection_step(0 if not self.profiles.binding.ready(self.profiles.access)
                                         else 1 if not self.config.page_verified or not self.config.probes_verified else 2)
            self.error("setup_not_verified")
            return
        self.save_connection(enable=True, use_form=False)

    def pause(self):
        if not self.active_enabled:
            return True
        try:
            self._commit_profiles(self.profiles.with_config(dataclasses.replace(self.config, enabled=False)))
        except OSError:
            self.error("configuration_save_failed")
            return False
        return True

    def manual(self):
        if self._stopping or (self.manual_future and not self.manual_future.done()):
            return
        if self.verify_running:
            self.page_detail_var.set("正在检查登录页，请等检查完成后再手动登录。")
            return
        if self._binding_running or not self.pause():
            return

        async def action():
            async with self.guard.busy:
                result = await self.guard.coordinator.restore()
                if not result.complete:
                    raise RuntimeError("restore_pending")
                snapshot = await self.guard._network()
                config = self.guard.config
                if not snapshot.index or snapshot.route_index != snapshot.index:
                    raise RuntimeError("physical_route_not_confirmed")
                fresh = await self.guard.probes.discover_entry(snapshot)
                if not fresh.portal_url or not config.trusted(fresh.portal_url):
                    raise RuntimeError("fresh_entry_unavailable")
                current = await self.guard._network()
                if current.identity != snapshot.identity or not config.target(current):
                    raise RuntimeError("network_changed")
                await self.guard.auth.manual(self.guard.stop_event, entry=fresh.portal_url)

        future = asyncio.run_coroutine_threadsafe(action(), self.loop)
        self.manual_future = future
        future.add_done_callback(lambda f: self.events.put(("manual_done", f)))
        self.detail_var.set("自动重连已暂停。请在打开的窗口中登录或完成验证码，窗口最多保留 5 分钟。")

    def open_logs(self):
        try:
            os.startfile(str(self.directory / "logs"))
        except OSError:
            self.error("report_folder_unavailable")

    def open_reports(self):
        try:
            self.reports.ensure_directory()
            os.startfile(str(self.reports.directory))
        except Exception:
            self.error("report_folder_unavailable")

    def open_data_dir(self):
        try:
            os.startfile(str(self.directory))
        except Exception:
            self.error("report_folder_unavailable")

    def _auto_update_tick(self):
        if self._stopping:
            return
        self.check_updates(manual=False)
        self.root.after(self.UPDATE_INTERVAL_MS, self._auto_update_tick)

    def _show_update(self, detail, button="检查更新", busy=False):
        self.update_var.set(detail)
        self.ui.update_btn.configure(text=button, state="disabled" if busy else "normal")

    def check_updates(self, manual=True):
        if self._stopping or self.update_future is not None:
            return
        if manual:
            self._show_update("正在检查 GitHub Releases…", busy=True)
        future = asyncio.run_coroutine_threadsafe(updates.check_update(), self.loop)
        self.update_future = future
        future.add_done_callback(lambda result: self.events.put(("update_checked", (manual, result))))

    def _update_checked(self, manual, future):
        self.update_future = None
        if self._stopping:
            return
        try:
            self.update_release = future.result()
        except Exception:
            if not manual:
                return
            self.update_release = None
            self.ui.dismiss_update_notice()
            self._show_update("暂时无法检查更新，请稍后重试。")
            return
        if not self.update_release:
            self.ui.dismiss_update_notice()
            self._show_update("当前已是最新版本。" if manual else "")
            return
        version = self.update_release.version
        button = "更新并重启" if self._install_directory else "打开发布页"
        self._show_update(f"发现新版本 v{version}", button)
        self._offer_update()

    def _offer_update(self):
        if self._stopping or self.update_future is not None or not self.update_release:
            return
        version = self.update_release.version
        if self.root.state() in ("withdrawn", "iconic"):
            if version != self.update_notified and version != self.update_prompted:
                self.update_notified = version
                self.icon.notify(f"发现新版本 v{version}。打开 Portal Relink 查看更新。", "Portal Relink")
        elif version != self.update_prompted:
            self.update_prompted = version
            self.ui.show_update_notice(version, can_install=self._install_directory is not None)

    def _on_window_mapped(self, event):
        if event.widget is self.root:
            self._offer_update()

    def update_action(self):
        if self._stopping or self.update_future is not None:
            return
        if not self.update_release:
            self.check_updates()
            return
        self.ui.dismiss_update_notice()
        if self._install_directory is None:
            webbrowser.open(updates.RELEASES)
            return
        self._show_update("正在下载更新。", "下载中…", busy=True)

        def progress(phase, percent):
            self.events.put(("update_progress", (phase, percent)))

        operation = updates.prepare_update(
            self.update_release, self._install_directory, self.directory.resolve(), progress,
        )
        future = asyncio.run_coroutine_threadsafe(operation, self.loop)
        self.update_future = future
        future.add_done_callback(lambda result: self.events.put(("update_prepared", result)))

    def _update_prepared(self, future):
        self.update_future = None
        try:
            plan = future.result()
        except Exception:
            if not self._stopping:
                self._show_update("下载或校验失败，点击重试。", "更新并重启")
            return
        if self._stopping:
            updates.discard_plan(plan)
            return
        self.update_plan = plan
        self._stopping = True
        self._show_update("正在停止守护并恢复代理，安装后会重启。", "安装中…", busy=True)
        if self.manual_future:
            self.manual_future.cancel()
        # Unlike a tray quit, an update must keep the persisted enabled state.
        self.loop.call_soon_threadsafe(self.guard.stop)

    def quit(self):
        if self._stopping:
            return
        from tkinter import messagebox
        if messagebox.askyesno("退出", "退出前会还原临时代理并暂停自动重连。下次启动时也会保持暂停。", parent=self.root):
            if not self.pause():
                return
            self._stopping = True
            if self.manual_future:
                self.manual_future.cancel()
            self.loop.call_soon_threadsafe(self.guard.stop)
            self.detail_var.set("正在停止并恢复代理，请稍候…")

    def _auto_telemetry_tick(self):
        if self._stopping:
            return
        try:
            visible = self.root.state() != "withdrawn"
        except Exception:
            visible = False
        if visible and time.monotonic() - self._last_telemetry_at >= 4.0:
            self.request_telemetry_refresh()
        self.root.after(4000, self._auto_telemetry_tick)

    def refresh_status(self):
        self.loop.call_soon_threadsafe(self.guard.wake.set)
        self.request_telemetry_refresh()

    def request_telemetry_refresh(self):
        if not hasattr(self, "loop") or self._stopping or self._telemetry_inflight or self.loop.is_closed():
            return
        self._telemetry_inflight = True
        self._last_telemetry_at = time.monotonic()
        revision, cfg, access = self._profile_revision, self.config, self.profiles.access

        async def gather_telemetry():
            network = profile_network(access, cfg, self.network)
            snap = await asyncio.to_thread(network.snapshot, cfg)
            try:
                sys_proxy = await asyncio.to_thread(WinInetProxy().read)
            except OSError:
                sys_proxy = None
            clash_state = await asyncio.to_thread(self.guard.coordinator.clash.read)
            try:
                pending = await asyncio.to_thread(self.guard.coordinator.pending)
            except Exception:
                pending = True
            return revision, cfg, snap, sys_proxy, clash_state, pending

        fut = asyncio.run_coroutine_threadsafe(gather_telemetry(), self.loop)
        fut.add_done_callback(lambda f: self.events.put(("telemetry", f)))

    def poll(self):
        from tkinter import messagebox
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "status":
                    revision, value = value
                    if revision != self._profile_revision:
                        continue
                    previous, self.last_guard_status = self.last_guard_status, value
                    label = LABELS[value.state]
                    reason = REASONS.get(value.reason, "请查看诊断与日志。" if value.reason else "")
                    changed = previous is None or (previous.state, previous.reason) != (value.state, value.reason)
                    if changed:
                        self.history = [*self.history[-49:], (value.updated_at or time.time(), value.state, reason)]
                    self.ui.update_guard_status(value)
                    profile_label = "有线" if self.profiles.access == "wired" else "Wi-Fi"
                    self.icon.title = f"Portal Relink · {profile_label} · {label}"
                    alert = value.state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT)
                    color = ("#16a34a" if value.state == State.ONLINE else "#dc2626" if alert
                             else "#64748b" if value.state == State.PAUSED else "#d97706")
                    if changed:
                        self.icon.icon = self.draw_icon(color)
                    if alert and changed:
                        self.icon.notify(f"{label}。{reason}", "Internet Guard")
                elif kind == "telemetry":
                    self._telemetry_inflight = False
                    try:
                        revision, cfg, snap, sys_proxy, clash_state, pending = value.result()
                        if revision == self._profile_revision:
                            self.ui.update_telemetry(cfg, snap, sys_proxy, clash_state, pending)
                    except Exception:
                        pass
                elif kind == "show":
                    self.root.deiconify()
                    self.root.lift()
                    apply_dwm_titlebar(self.root, self.binder.palette)
                    self.request_telemetry_refresh()
                    self._offer_update()
                elif kind == "update_check":
                    self.events.put(("show", None))
                    self.check_updates()
                elif kind == "update_checked":
                    self._update_checked(*value)
                elif kind == "update_progress" and not self._stopping:
                    phase, percent = value
                    detail = f"已下载 {percent}%" if phase == "download" else "正在校验并准备安装包…"
                    self._show_update(detail, "下载中…" if phase == "download" else "校验中…", busy=True)
                elif kind == "update_prepared":
                    self._update_prepared(value)
                elif kind in ("pause", "resume", "manual", "logs", "reports", "quit"):
                    {"pause": self.pause, "resume": self.resume, "manual": self.manual,
                     "logs": self.open_logs, "reports": self.open_reports, "quit": self.quit}[kind]()
                elif kind == "verified":
                    self.verified_result(*value)
                elif kind == "network_bound":
                    self._finish_binding(value)
                elif kind == "verify_phase" and self.verify_running:
                    self.verify_phase = value
                elif kind == "settings_applied":
                    self.settings_saving = False
                    self.ui.settings_save.configure(state="normal")
                    try:
                        result = value.result()
                        if result == "saved":
                            self.settings_status.set("已保存并应用设置。")
                            self.request_telemetry_refresh()
                        elif result == "restore_pending":
                            self.settings_status.set("请先还原临时代理设置，再保存新的 Clash 配置路径。")
                    except Exception:
                        self.settings_status.set("设置保存失败。")
                        self.error("configuration_save_failed")
                elif kind == "manual_done":
                    if not value.cancelled() and value.exception():
                        self.error("manual_browser_failed")
                elif kind == "stopped":
                    self._stopping = True
                    pending = self.guard.final_restore is None or not self.guard.final_restore.complete
                    if pending:
                        messagebox.showwarning("代理恢复未完成", "已保留加密恢复记录。请检查 Clash；下次启动会优先恢复。", parent=self.root)
                    if self.update_plan:
                        try:
                            if not pending:
                                updates.start_updater(self.update_plan)
                            else:
                                updates.discard_plan(self.update_plan)
                        except Exception:
                            messagebox.showerror("更新未完成", "请重新启动 Portal Relink 后再试。", parent=self.root)
                    self.icon.stop()
                    self.root.destroy()
                    return
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def run(self):
        try:
            self.root.mainloop()
        finally:
            self._stopping = True
            if self.thread.is_alive() and not self.loop.is_closed():
                self.loop.call_soon_threadsafe(self.guard.stop)
                self.thread.join(timeout=90)
