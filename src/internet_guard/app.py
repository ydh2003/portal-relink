import asyncio
import dataclasses
import os
import queue
import threading
import time
import webbrowser
from pathlib import Path

from . import __version__

from .auth import BrowserAuthenticator
from .clash import ClashClient
from .config import Config, ConfigStore
from .entry import inspect_current_login
from .guard import Guard
from .models import AuthCode, LABELS, REASONS, State
from .network import WindowsNetwork
from .probes import Connectivity
from .recovery import JournalStore, ProxyCoordinator
from .reports import ReportStore
from .security import CredentialVault, credential_error_code, protect_directory, setup_logging
from .srun import SessionStatus, capture_page
from .srun_guard import QINGSHUIHE_ENTRY, SrunBinding, current_binding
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
from .ui_views import PortalRelinkUI
from .ui_widgets import ThemeBinder, tone_colors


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
        self.store = ConfigStore(directory)
        invalid_config = False
        try:
            self.config = self.store.load()
        except Exception:
            # Recovery must still run even if the ordinary configuration is
            # damaged. Do not overwrite it or enable authentication implicitly.
            self.config = Config()
            invalid_config = True
        self.vault = CredentialVault()
        try:
            self.wired_binding = SrunBinding.load(directory)
            wired_message = "已绑定本机有线网卡和校园网网关。"
        except FileNotFoundError:
            self.wired_binding = None
            wired_message = "接入校园网网线后，点击“检查并绑定”。"
        except (ValueError, TypeError, OSError, AttributeError):
            self.wired_binding = None
            wired_message = "保存的有线绑定无效，请重新检查并绑定。"
        prefer_wired = self.wired_binding and (
            self.wired_binding.enabled or (
                not self.config.enabled and (self.wired_binding.selected or not self.store.path.exists())
            )
        )
        self.active_mode = "wired" if prefer_wired else "wifi"
        self._worker_mode = self.active_mode
        self._switching = False
        self._wired_checking = False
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

        self.status_var = tk.StringVar(value="正在启动本地守护…")
        self.detail_var = tk.StringVar(value="首次使用保持自动认证关闭；所有恢复逻辑均在本机运行。")
        self.page_var = tk.StringVar(value="页面规则已验证" if self.config.page_verified else "页面规则尚未验证")
        self.page_detail_var = tk.StringVar(value="检查在后台运行，不会弹出浏览器窗口，也不会填写或提交密码。")
        self.report_var = tk.StringVar(value="每次检查会在本机保存脱敏报告，断网时也能保存；不包含账号、密码或截图。")
        self.cred_status_var = tk.StringVar(value="凭证仅保存至 Windows 凭据管理器，不读入界面。")
        self.probes_var = tk.BooleanVar(value=self.config.probes_verified)
        self.adjust_var = tk.BooleanVar(value=self.config.allow_proxy_adjustment)
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.wired_username = tk.StringVar()
        self.wired_password = tk.StringVar()
        self.wired_saved_username = self._read_wired_username()
        self.wired_changing_credentials = False
        self.wired_check_var = tk.StringVar(value=wired_message)
        self.wired_state_var = tk.StringVar(value="等待启动" if self.active_mode == "wired" else "有线守护未启用")
        self.update_var = tk.StringVar()
        self.update_release = None
        self.update_future = None
        self.update_plan = None
        self.update_notified = ""
        self._install_directory = updates.installed_program()

        self.vars = {
            key: tk.StringVar(value=getattr(self.config, key))
            for key in (
                "ssid", "interface_guid", "portal_origin", "entry_url",
                "username_selector", "password_selector", "submit_selector", "auth_path",
            )
        }
        self.clash_path_var = tk.StringVar(value=self.config.clash_config_path)
        self.interval_var = tk.StringVar(value=str(int(self.config.interval) if float(self.config.interval).is_integer() else self.config.interval))
        self.threshold_var = tk.StringVar(value=str(self.config.failure_threshold))
        self.auth_timeout_var = tk.StringVar(value=str(int(self.config.auth_timeout) if float(self.config.auth_timeout).is_integer() else self.config.auth_timeout))

        self.verify_running = False
        self.verify_future = None
        self.verify_started = 0
        self.verify_phase = ""
        self.verify_timer = None
        self.verify_id = 0
        self.verify_evidence = None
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
        components, vault = self._profile_components(self.active_mode)
        self.guard = Guard(*components, coordinator, vault,
                           lambda value: self.events.put(("status", (self._worker_mode, value))))
        if invalid_config and self.active_mode == "wifi":
            self.guard.blocked = "invalid_saved_configuration"
            self.detail_var.set("配置文件损坏，自动认证已关闭；仍会优先尝试恢复临时代理。请检查 config.json。")

        self.thread = threading.Thread(target=self.worker, daemon=False, name="local-network-guard")
        self.thread.start()

        self.icon = pystray.Icon(
            "InternetGuard",
            self.draw_icon("#64748b"),
            "Internet Guard",
            menu=pystray.Menu(
                pystray.MenuItem("状态与设置", lambda *_: self.events.put(("show", None)), default=True),
                pystray.MenuItem("暂停守护", lambda *_: self.events.put(("pause", None))),
                pystray.MenuItem("恢复守护 / 清除人工处理状态", lambda *_: self.events.put(("resume", None))),
                pystray.MenuItem("人工登录", lambda *_: self.events.put(("manual", None))),
                pystray.MenuItem("打开日志", lambda *_: self.events.put(("logs", None))),
                pystray.MenuItem("打开检查报告文件夹", lambda *_: self.events.put(("reports", None))),
                pystray.MenuItem("检查更新", lambda *_: self.events.put(("update_check", None))),
                pystray.MenuItem("退出（先恢复临时代理）", lambda *_: self.events.put(("quit", None))),
            ),
        )
        self.icon.run_detached()
        self.root.after(100, self.poll)
        self.root.after(300, self._auto_telemetry_tick)
        if self._install_directory is not None:
            self.root.after(1800, self._auto_update_tick)
        if self.active_mode == "wired":
            self.ui.switch_page("wired", refresh=False)
        if not show_window and (
            self.guard.config.enabled or (self.active_mode == "wifi" and not invalid_config and self.store.path.exists())
        ):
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

    def dispatch_config(self, cfg, clear=False):
        self.config = cfg

        def apply():
            if self._worker_mode == "wifi":
                self.guard.update(cfg, clear)
            controller = ClashClient(cfg.clash_config_path)
            if self.guard.coordinator.clash.config_path != controller.config_path:
                self.guard.coordinator.clash = controller

        self.loop.call_soon_threadsafe(apply)

    @property
    def wired_enabled(self):
        return self.active_mode == "wired" and bool(self.wired_binding and self.wired_binding.enabled)

    def _read_wired_username(self):
        if self.wired_binding:
            try:
                return self.wired_binding.credential_vault().saved_username()
            except Exception:
                pass
        return ""

    def change_wired_credentials(self, changing):
        if self._switching or self._wired_checking or self._stopping:
            return
        if changing == self.wired_changing_credentials:
            return
        if changing and self.wired_enabled and not self._pause_wired():
            self.ui.refresh_wired_controls()
            return
        self.wired_changing_credentials = changing
        self.wired_username.set(self.wired_saved_username if changing else "")
        self.wired_password.set("")
        self.ui.refresh_wired_controls()

    @property
    def active_enabled(self):
        return self.wired_enabled if self.active_mode == "wired" else self.config.enabled

    def _profile_components(self, mode):
        if mode == "wired":
            binding = self.wired_binding
            return (binding.guard_components(self.network, self.directory / "wired-browser-profile",
                                             enabled=binding.enabled), binding.credential_vault())
        cfg = self.config
        return (cfg, self.network, Connectivity(cfg),
                BrowserAuthenticator(cfg, self.directory / "browser-profile")), self.vault

    def _switch_profile(self, mode):
        self._switching = True
        self.active_mode = mode
        self.last_guard_status = None
        self.status_var.set("正在切换守护场景…")
        self.detail_var.set("等待当前任务结束。")
        self.wired_state_var.set("正在启动有线守护…" if mode == "wired" else "有线守护未启用")
        self.ui.update_guard_status(None)
        if self.manual_future and not self.manual_future.done():
            self.manual_future.cancel()

        async def switch():
            self.guard.update(dataclasses.replace(self.guard.config, enabled=False))
            async with self.guard.busy:
                if self.guard.stop_event.is_set():
                    return
                components, vault = self._profile_components(mode)
                self.guard.coordinator.clash = ClashClient(self.config.clash_config_path)
                self._worker_mode = mode
                self.guard.use_profile(*components, vault)
                self.events.put(("profile_ready", None))

        asyncio.run_coroutine_threadsafe(switch(), self.loop)

    def check_wired(self):
        if self._wired_checking or self._switching or self._stopping or self.wired_enabled:
            return
        previous = self.wired_binding
        entry = previous.entry if previous else QINGSHUIHE_ENTRY
        self._wired_checking = True
        self.wired_check_var.set("正在检查有线路由、网关和校园网门户…")
        self.ui.refresh_wired_controls()

        async def check():
            binding = await asyncio.to_thread(current_binding, entry, self.network)
            evidence = await capture_page(entry, self.network)
            await asyncio.to_thread(self.reports.save_srun, evidence)
            if await asyncio.to_thread(current_binding, entry, self.network) != binding:
                raise ValueError("network_changed")
            return binding, evidence.status

        future = asyncio.run_coroutine_threadsafe(check(), self.loop)
        future.add_done_callback(lambda result: self.events.put(("wired_checked", (previous, result))))

    def _finish_wired_check(self, previous, future):
        self._wired_checking = False
        try:
            if self._stopping or self.wired_binding != previous:
                return
            binding, status = future.result()
            if status in (SessionStatus.AUTHENTICATED, SessionStatus.LOGIN_REQUIRED):
                binding = dataclasses.replace(binding, selected=self.active_mode == "wired")
                binding.save(self.directory)
                self.wired_binding = binding
                self.wired_saved_username = self._read_wired_username()
                self.wired_changing_credentials = False
                self.wired_username.set("")
                self.wired_password.set("")
                if self.active_mode == "wired":
                    self.loop.call_soon_threadsafe(self.guard.update, binding.config(enabled=False))
                detail = "门户会话有效" if status == SessionStatus.AUTHENTICATED else "已识别校园网登录按钮"
                self.wired_check_var.set(f"已绑定有线网卡和网关。{detail}，检查报告已保存。")
            else:
                self.wired_check_var.set({
                    SessionStatus.CAPTCHA_REQUIRED: "门户要求验证码。请手动完成认证后再检查。",
                    SessionStatus.NETWORK_CHANGED: "检查期间网络发生变化，请重试。",
                }.get(status, "未能确认校园网门户，请检查网线、代理和门户页面。"))
            if self.ui.active_page == "reports":
                self.ui.refresh_reports_list()
        except ValueError as exc:
            self.wired_check_var.set({
                "wired_route_not_confirmed": "未确认有线直连路由。请接入校园网网线并确认门户可达。",
                "wired_gateway_not_confirmed": "暂时无法识别有线网关。请打开校园网门户后再检查。",
                "network_changed": "检查期间网络发生变化，请重试。",
            }.get(str(exc), "有线绑定失败，请检查校园网连接。"))
        except Exception:
            self.wired_check_var.set("有线检查或报告保存失败，请查看本机数据目录。")
        finally:
            self.ui.refresh_wired_controls()

    def resume_wired(self):
        if self._wired_checking or self.verify_running or self._switching or self._stopping:
            return
        if not self.wired_binding:
            self.ui.switch_page("wired")
            return
        binding = dataclasses.replace(self.wired_binding, enabled=True, selected=True)
        vault = binding.credential_vault()
        editing = self.wired_changing_credentials or not self.wired_saved_username
        try:
            if editing:
                username = self.wired_username.get().strip()
                vault.set(username, self.wired_password.get())
                self.wired_saved_username = username
                self.wired_changing_credentials = False
                self.wired_username.set("")
                self.wired_password.set("")
            else:
                vault.get()
        except Exception as exc:
            if not editing:
                self.wired_saved_username = self._read_wired_username()
                self.ui.refresh_wired_controls()
            self.error(credential_error_code(exc))
            return
        self.ui.refresh_wired_controls()
        try:
            if self.config.enabled:
                paused = dataclasses.replace(self.config, enabled=False)
                self.store.save(paused)
                self.dispatch_config(paused)
            binding.save(self.directory)
            self.wired_binding = binding
        except OSError:
            self.error("configuration_save_failed")
            return
        if self.active_mode == "wired" and not editing:
            self.loop.call_soon_threadsafe(self.guard.update, binding.config(), True)
        else:
            self._switch_profile("wired")
        self.ui.update_guard_status(self.last_guard_status)

    def candidate(self):
        cfg = dataclasses.replace(self.config, enabled=False)
        for key, variable in self.vars.items():
            value = variable.get().strip()
            if value != getattr(cfg, key):
                cfg.page_verified = False
                if key in ("ssid", "interface_guid"):
                    cfg.probes_verified = False
            setattr(cfg, key, value)
        if hasattr(self, "clash_path_var"):
            cfg.clash_config_path = self.clash_path_var.get().strip()
        if hasattr(self, "interval_var"):
            cfg.interval = float(self.interval_var.get().strip())
        if hasattr(self, "threshold_var"):
            cfg.failure_threshold = int(self.threshold_var.get().strip())
        if hasattr(self, "auth_timeout_var"):
            cfg.auth_timeout = float(self.auth_timeout_var.get().strip())
        network_changed = any(getattr(cfg, k) != getattr(self.config, k) for k in ("ssid", "interface_guid"))
        cfg.probes_verified = False if network_changed else self.probes_var.get()
        cfg.allow_proxy_adjustment = self.adjust_var.get()
        cfg.validate()
        return cfg

    def error(self, code):
        from tkinter import messagebox
        messages = {
            "invalid_auth_path": "认证流程路径只填写 / 开头的路径，例如 /cas-sso/login；不要填写域名或完整网址。",
            "invalid_portal_configuration": "认证参考地址需要填写完整网址，且协议、主机和端口须与可信认证站点一致。",
            "persisted_entry_contains_transient_credentials": "认证入口中包含旧会话参数或凭据，请使用新鲜流程的稳定入口。",
            "invalid_timing": "检测间隔（5-300 秒）、失败阈值（1-10）或认证超时（10-120 秒）超出允许范围。",
            "invalid_configuration": "设置格式无效，请检查认证入口、认证流程路径、探测设置和检测参数。",
            "report_folder_unavailable": "无法打开检查报告文件夹，请检查本地目录权限或存储空间。",
            "manual_browser_failed": "无法打开专属人工登录浏览器，请检查认证入口、本地运行文件或代理恢复状态。",
            "wlan_not_connected": "当前未连接 Wi-Fi，请先连接需要守护的无线网络后再读取绑定。",
            "wlan_access_denied": "无法读取 Wi-Fi 身份（权限受限），请检查 Windows Wi-Fi / 位置权限；不会静默提权。",
            "wlan_identity_unavailable": "无法获取当前 Wi-Fi 名称，请检查系统位置权限或重新连接无线网络。",
            "target_adapter_not_unique": "未找到唯一匹配的物理 Wi-Fi 网卡，请确认无线网卡已启用并连接。",
            "empty_credentials": "请同时填写账号和密码。保存成功后密码框会清空，空白不代表已保存的密码被删除。",
            "credential_too_long": "密码超过 Windows 凭据管理器的存储长度限制，未保存本次输入。",
            "credential_format_error": "凭据数据格式不兼容。请确认运行的是完整的 0.1.5 或更新版本；不要因此更改真实密码。",
            "credential_timezone_missing": "程序包缺少读取凭据时使用的时间转换依赖。请更新至完整的 0.1.5 或更新版本；已成功保存的密码不用重新填写。",
            "credential_component_missing": "Windows 凭据组件未能加载，请使用完整运行文件夹，不要只复制 EXE。",
            "credential_access_denied": "Windows 拒绝保存或读取凭据（错误 5）。请检查系统策略；不需要先尝试管理员运行。",
            "credential_session_unavailable": "当前 Windows 登录会话无法访问凭据管理器（错误 1312）。请在正常登录后的桌面会话运行程序。",
            "credential_not_saved": "还没有找到本程序保存的凭据。请在本地填写账号密码并点击“保存凭据”。",
            "credential_parameter_error": "Windows 拒绝了凭据保存参数（错误 87）。请保持暂停并反馈这条提示，不要反复改密码。",
            "credential_vault_unavailable": "Windows 凭据保存或读取失败，未确认成功。请保持暂停并反馈此提示；不会改用明文文件保存密码。",
            "configuration_save_failed": "无法保存本地设置。自动认证尚未启用，请检查配置目录权限或存储空间。",
        }
        messagebox.showerror("网络守护", "操作未完成：" + messages.get(code, code)
                             + "\n不会自动提交密码或静默提权。", parent=self.root)

    def configuration_error(self, exc):
        codes = {
            "invalid_auth_path",
            "invalid_portal_configuration",
            "persisted_entry_contains_transient_credentials",
            "invalid_timing",
        }
        self.error(str(exc) if isinstance(exc, ValueError) and str(exc) in codes else "invalid_configuration")

    def bind_network(self):
        from tkinter import messagebox
        snapshot = self.network.snapshot(dataclasses.replace(self.config, interface_guid=""))
        if snapshot.error or not snapshot.connected or not snapshot.ssid:
            self.error(snapshot.error or "wlan_not_connected")
            return
        if messagebox.askyesno("绑定目标网络", f"绑定当前网卡 {snapshot.alias} 和 Wi-Fi {snapshot.ssid}？", parent=self.root):
            self.vars["interface_guid"].set(snapshot.guid)
            self.vars["ssid"].set(snapshot.ssid)
            self.probes_var.set(False)
            self.page_var.set("网络绑定已变更，请重新验证")
            if hasattr(self, "ui"):
                self.ui._refresh_step_cards()
                self.request_telemetry_refresh()

    def save_settings(self):
        try:
            cfg = self.candidate()
            self.store.save(cfg)
            self.dispatch_config(cfg)
            self.probes_var.set(cfg.probes_verified)
            self.page_var.set("页面规则已验证" if cfg.page_verified else "页面规则尚未验证")
            self.detail_var.set("设置已保存，自动认证仍关闭。")
            if hasattr(self, "ui"):
                self.ui.render_probes_list()
                self.ui._refresh_step_cards()
                self.ui._refresh_hero_tone(self.last_guard_status)
                self._set_page_summary_tone("success" if cfg.page_verified else "neutral")
                self.request_telemetry_refresh()
        except Exception as exc:
            self.configuration_error(exc)

    def _set_page_summary_tone(self, tone: str):
        if not hasattr(self, "ui"):
            return
        p = self.binder.palette
        if tone == "neutral":
            fg = p.text
        else:
            fg, _, _, _ = tone_colors(p, tone)
        self.ui.page_summary_lbl.configure(fg=fg)

    def verify_page(self):
        if self.verify_running or self._switching or self._stopping:
            return  # includes programmatic/repeated clicks; never queue another browser
        try:
            cfg = self.candidate()
            cfg.page_verified = False  # a new check must not retain a stale approval
            self.store.save(cfg)
            self.dispatch_config(cfg)
        except Exception as exc:
            self.configuration_error(exc)
            return
        self.verify_running = True
        self.verify_id += 1
        check_id = self.verify_id
        self.verify_started = time.monotonic()
        self.verify_evidence = None
        self.verify_phase = "等待本地守护释放当前任务"
        self.verify_button.configure(state="disabled", text="正在检查（不提交）")
        self.verify_progress.start(12)
        self._set_page_summary_tone("accent")
        self.page_detail_var.set("本次检查在后台运行，不会弹出浏览器窗口，不会填写或提交密码。")
        self.report_var.set("本次检查完成后会自动保存新的本地报告，不会覆盖之前的检查报告。")
        if hasattr(self, "ui"):
            self.ui._refresh_step_cards()

        async def verify():
            async with self.guard.busy:
                self.events.put(("verify_phase", (check_id, "检查代理恢复状态")))
                result = await self.guard.coordinator.restore()
                if not result.complete:
                    return None
                if self._worker_mode == "wifi":
                    probes, auth = self.guard.probes, self.guard.auth
                else:
                    probes = Connectivity(cfg)
                    auth = BrowserAuthenticator(cfg, self.directory / "browser-profile")
                return await inspect_current_login(
                    cfg,
                    self.network,
                    probes,
                    auth,
                    lambda text: self.events.put(("verify_phase", (check_id, text))),
                )

        async def bounded():
            return await asyncio.wait_for(verify(), self.VERIFY_TIMEOUT)

        operation = bounded()
        try:
            self.verify_future = asyncio.run_coroutine_threadsafe(operation, self.loop)
            self.verify_future.add_done_callback(lambda f: self.events.put(("verified", (check_id, f, cfg))))
            self.verification_tick()
        except Exception:
            operation.close()
            self.finish_verification("检查失败：本地检查线程不可用", "请从托盘退出程序后重新启动；自动认证保持关闭。", tone="danger")

    def verification_tick(self):
        self.verify_timer = None
        if not self.verify_running:
            return
        elapsed = max(0, time.monotonic() - self.verify_started)
        remaining = max(0, self.VERIFY_TIMEOUT - elapsed)
        if remaining:
            text = f"正在检查：{self.verify_phase}（已用 {int(elapsed)} 秒，剩余约 {int(remaining) + 1} 秒）"
        else:
            text = "检查已到超时上限，正在结束本次检查并关闭专属浏览器…"
        self.page_var.set(text)
        self.detail_var.set(text)
        self.verify_timer = self.root.after(500, self.verification_tick)

    def finish_verification(self, summary, detail, *, outcome=None, tone="warning"):
        if self.verify_timer is not None:
            self.root.after_cancel(self.verify_timer)
            self.verify_timer = None
        self.verify_running = False
        self.verify_future = None
        self.verify_progress.stop()
        self.verify_button.configure(state="normal", text="验证登录页面（不提交）")
        self.page_var.set(summary)
        self.page_detail_var.set(detail)
        self.detail_var.set(summary)
        self._set_page_summary_tone(tone)
        try:
            path = self.reports.save(
                self.verify_evidence,
                outcome=outcome,
                duration=time.monotonic() - self.verify_started,
            )
            self.report_var.set("检查报告已保存：" + path.name + "。点击“打开检查报告文件夹”查看。")
        except Exception:
            # The inspection result and controls remain usable even if storage
            # fails. Never leak a raw exception or claim the report was saved.
            self.report_var.set("检查报告保存失败：请检查本地存储空间或目录权限。本次检查结果仍显示在上方。")
        if hasattr(self, "ui"):
            self.ui._refresh_step_cards()
            if self.ui.active_page == "reports":
                self.ui.refresh_reports_list()

    def verified_result(self, check_id, future, checked):
        if check_id != self.verify_id or not self.verify_running:
            return
        try:
            result = future.result()
            self.verify_evidence = result
        except TimeoutError:
            self.finish_verification(
                "检查超时：未能在时限内完成",
                "已停止本次检查；可能在等待其他任务或页面加载。未提交密码，自动认证保持关闭。",
                outcome="timeout",
                tone="danger",
            )
            return
        except Exception:
            self.finish_verification(
                "检查失败：本地浏览器检查异常",
                "本次没有提交密码。请保持暂停，检查运行目录的 _internal 是否完整。",
                tone="danger",
            )
            return
        try:
            same_settings = (
                checked.signature(page=True) == self.config.signature(page=True)
                and checked.signature(page=True) == self.candidate().signature(page=True)
            )
        except Exception:
            same_settings = False
        if not same_settings:
            self.finish_verification(
                "检查结果已丢弃：设置发生变化",
                "请先保存当前设置，再重新检查；旧结果不会批准新的入口或定位规则。",
                outcome="settings_changed",
                tone="warning",
            )
            return
        if result is None:
            self.finish_verification(
                "检查停止：代理恢复待处理",
                "请先处理尚未恢复的代理状态；本次没有打开登录流程或提交密码。",
                outcome="restore_pending",
                tone="danger",
            )
            return
        if result.ready:
            try:
                cfg = dataclasses.replace(self.config, enabled=False, page_verified=True)
                self.store.save(cfg)
                self.dispatch_config(cfg)
            except Exception:
                self.finish_verification(
                    "检查完成，但验证结果未能保存",
                    "自动认证保持关闭。请检查配置目录权限后重试。",
                    outcome="configuration_save_failed",
                    tone="danger",
                )
                return
            self.finish_verification(
                "检查完成：登录控件已验证（未提交密码）",
                "找到唯一可用的账号框、密码框和登录按钮。自动认证仍关闭，还需确认认证前后的探测表现。",
                tone="success",
            )
        elif result.detail in {
            "already_online", "network_identity_not_confirmed", "physical_route_not_confirmed",
            "fresh_entry_unavailable", "untrusted_entry", "network_changed",
        }:
            outcomes = {
                "already_online": ("检查完成：当前已经联网", "联网时通常不会出现登录表单；本次未批准页面规则。等下次需要网页认证时再检查，不用现在主动断网。"),
                "network_identity_not_confirmed": ("检查停止：目标网络未确认", "请确认连接的是已绑定的 Wi-Fi，且网卡已有 IP；必要时点击“读取并绑定当前 WLAN”。未打开认证页面。"),
                "physical_route_not_confirmed": ("检查停止：直连物理网卡未确认", "VPN / TUN 可能影响认证路由。本次没有调整代理或 TUN，也没有提交密码。"),
                "fresh_entry_unavailable": ("检查完成：未获取到本次认证入口", "直连请求未取得可信认证跳转；没有用保存的末端地址猜测登录流程。可能是 DNS、代理通路或普通网络故障，请保持暂停。"),
                "untrusted_entry": ("检查停止：入口跳转到非可信站点", "本次未跟随该跳转，也没有填写密码。请核对设置中填写的可信认证站点。"),
                "network_changed": ("检查已取消：网络发生变化", "本次流程和结果已丢弃；请在目标 Wi-Fi 与 IP 稳定后重新检查。"),
            }
            self.finish_verification(*outcomes[result.detail], tone="warning")
        elif result.detail == "navigation_away":
            self.finish_verification(
                "检查完成：网页跳离了认证站点",
                "可能已经联网，门户转到了其他页面。程序已阻止在其他站点填写凭据；这不代表账号或密码错误。",
                tone="warning",
            )
        else:
            outcomes = {
                AuthCode.PAGE_CHANGED: ("检查完成：未找到符合规则的登录表单", "可能已经联网后页面跳转，也可能入口或定位规则不匹配。未提交密码，请不要凭此更改密码或关闭 Clash。"),
                AuthCode.UNREACHABLE: ("检查完成：无法打开或检查认证页面", "可能是入口不可达、浏览器启动失败或页面加载异常。未提交密码，自动认证保持关闭。"),
                AuthCode.CAPTCHA: ("检查完成：页面要求验证码", "需要人工处理。本次检查没有填写或提交凭据。"),
                AuthCode.CREDENTIAL_ERROR: ("检查完成：页面显示账号或密码错误提示", "这是网页已有提示，本次检查没有提交密码。请保持暂停并检查实际登录页面。"),
                AuthCode.ACCOUNT_RESTRICTED: ("检查完成：页面显示账号限制提示", "需要人工处理；本次检查没有提交凭据。"),
            }
            self.finish_verification(*outcomes.get(result.code, ("检查完成：页面规则尚未验证", "本次没有填写或提交密码。请保持暂停。")), tone="warning")

    def save_credentials(self):
        try:
            self.vault.set(self.username.get(), self.password.get())
            self.password.set("")
            self.detail_var.set("凭据已保存。密码不会写入配置、日志或发送给模型。")
            if hasattr(self, "cred_status_var"):
                self.cred_status_var.set("凭据已保存至 Windows 凭据管理器（密码框已安全清空）。")
            if hasattr(self, "ui"):
                self.ui._refresh_step_cards()
        except Exception as exc:
            self.password.set("")
            code = credential_error_code(exc)
            if hasattr(self, "cred_status_var"):
                self.cred_status_var.set("凭据保存未完成，请参考弹窗提示。")
            self.error(code)

    def resume(self):
        if self.active_mode == "wired":
            self.resume_wired()
        else:
            self.resume_wifi()

    def resume_wifi(self):
        if self._switching or self.verify_running or self._stopping:
            return
        try:
            cfg = self.candidate()
            cfg.enabled = True
            cfg.validate()
        except Exception:
            self.error("请先绑定网卡、验证页面与探测地址，并保存凭据")
            return
        try:
            self.vault.get()
            if hasattr(self, "cred_status_var"):
                self.cred_status_var.set("已确认 Windows 凭据可读。")
        except Exception as exc:
            code = credential_error_code(exc)
            if hasattr(self, "cred_status_var"):
                self.cred_status_var.set("未检测到可用凭据，请先在此保存。")
            self.error(code)
            return
        try:
            if self.wired_binding and (self.wired_binding.enabled or self.wired_binding.selected) and not self._pause_wired(deselect=True):
                return
            self.store.save(cfg)
            if self.active_mode == "wifi":
                self.dispatch_config(cfg, True)
            else:
                self.config = cfg
                self._switch_profile("wifi")
            if hasattr(self, "ui"):
                self.ui.render_probes_list()
                self.ui._refresh_step_cards()
                self.ui._refresh_hero_tone(getattr(self, "last_guard_status", None))
        except Exception:
            self.error("configuration_save_failed")

    def _pause_wired(self, *, deselect=False):
        binding = dataclasses.replace(self.wired_binding, enabled=False,
                                      selected=self.wired_binding.selected and not deselect)
        try:
            binding.save(self.directory)
        except OSError:
            self.error("configuration_save_failed")
            return False
        self.wired_binding = binding

        def apply():
            if self._worker_mode == "wired":
                self.guard.update(binding.config(enabled=False))

        self.loop.call_soon_threadsafe(apply)
        self.ui.update_guard_status(self.last_guard_status)
        return True

    def pause(self):
        if self._stopping:
            return False
        if self.active_mode == "wired":
            return self._pause_wired()
        cfg = dataclasses.replace(self.config, enabled=False)
        try:
            self.store.save(cfg)
        except OSError:
            self.error("configuration_save_failed")
            return False
        self.dispatch_config(cfg)
        if hasattr(self, "ui"):
            self.ui._refresh_hero_tone(self.last_guard_status)
        return True

    def manual(self):
        if self._switching or self._stopping or (self.manual_future and not self.manual_future.done()):
            return
        if self.verify_running:
            self.page_detail_var.set("页面检查仍在进行，请等待检查完成后再打开人工登录窗口。")
            return
        if not self.pause():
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
        self.detail_var.set("守护已暂停。人工浏览器会绕过自身代理；最多打开 5 分钟。")

    def open_logs(self):
        os.startfile(str(self.directory / "logs"))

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
            self._show_update("暂时无法检查更新，请稍后重试。")
            return
        if not self.update_release:
            self._show_update("当前已是最新版本。" if manual else "")
            return
        version = self.update_release.version
        button = "更新并重启" if self._install_directory else "打开发布页"
        self._show_update(f"发现新版本 v{version}", button)
        if self.root.state() == "withdrawn" and self.update_notified != version:
            self.update_notified = version
            self.icon.notify(f"可更新至 v{version}", "Portal Relink")

    def update_action(self):
        if self._stopping or self.update_future is not None:
            return
        if not self.update_release:
            self.check_updates()
            return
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
        if messagebox.askyesno("退出", "退出前会恢复临时代理并暂停守护。下次登录后也保持暂停。", parent=self.root):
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

    def request_telemetry_refresh(self):
        if not hasattr(self, "loop") or self._stopping or self._switching or self._telemetry_inflight or self.loop.is_closed():
            return
        self._telemetry_inflight = True
        self._last_telemetry_at = time.monotonic()
        cfg = self.config

        async def gather_telemetry():
            mode, active_cfg, network = self._worker_mode, self.guard.config, self.guard.network
            snap = await asyncio.to_thread(network.snapshot, active_cfg)
            eth = await asyncio.to_thread(self.network.ethernet)
            try:
                sys_proxy = await asyncio.to_thread(WinInetProxy().read)
            except Exception:
                sys_proxy = None
            clash_state = await asyncio.to_thread(ClashClient(cfg.clash_config_path).read)
            try:
                pending = await asyncio.to_thread(self.guard.coordinator.pending)
            except Exception:
                pending = True
            return mode, active_cfg, snap, eth, sys_proxy, clash_state, pending

        try:
            fut = asyncio.run_coroutine_threadsafe(gather_telemetry(), self.loop)
            fut.add_done_callback(lambda f: self.events.put(("telemetry", f)))
        except Exception:
            self._telemetry_inflight = False

    def poll(self):
        from tkinter import messagebox
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "status":
                    mode, value = value
                    if mode != self.active_mode:
                        continue
                    self.last_guard_status = value
                    label = LABELS[value.state]
                    self.status_var.set(label)
                    reason = REASONS.get(value.reason, value.reason)
                    if mode == "wired":
                        self.wired_state_var.set(f"{label} · {reason}" if reason else label)
                    if not self.verify_running:
                        self.detail_var.set(reason or (REASONS.get(self.guard.blocked) if self.guard.blocked == "invalid_saved_configuration"
                            else "自动认证已关闭；可以进行不提交密码的页面检查。" if value.state == State.PAUSED
                            else "本机自动运行，无需模型连接。"))
                    self.history.append((value.updated_at or time.time(), value.state, reason))
                    if len(self.history) > 50:
                        self.history = self.history[-50:]
                    if hasattr(self, "ui"):
                        self.ui.update_guard_status(value)
                    profile_label = "有线校园网" if mode == "wired" else "Wi-Fi"
                    self.icon.title = f"Portal Relink · {profile_label} · {label}"
                    color = "#16a34a" if value.state == State.ONLINE else (
                        "#dc2626" if value.state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT)
                        else "#64748b" if value.state == State.PAUSED else "#d97706")
                    self.icon.icon = self.draw_icon(color)
                    if value.state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT):
                        self.icon.notify(label + "：" + reason, "Internet Guard")
                elif kind == "telemetry":
                    self._telemetry_inflight = False
                    try:
                        mode, cfg, snap, eth, sys_proxy, clash_state, pending = value.result()
                        if mode == self.active_mode:
                            self.ui.update_telemetry(cfg, snap, eth, sys_proxy, clash_state, pending)
                    except Exception:
                        pass
                elif kind == "show":
                    self.root.deiconify()
                    self.root.lift()
                    apply_dwm_titlebar(self.root, self.binder.palette)
                    self.request_telemetry_refresh()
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
                elif kind == "wired_checked":
                    self._finish_wired_check(*value)
                elif kind == "profile_ready":
                    self._switching = False
                    self.ui.update_guard_status(self.last_guard_status)
                    self.request_telemetry_refresh()
                elif kind == "verify_phase":
                    check_id, phase = value
                    if self.verify_running and check_id == self.verify_id:
                        self.verify_phase = phase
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
