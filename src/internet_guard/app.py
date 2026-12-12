import asyncio
import dataclasses
import os
import queue
import threading
import time
import webbrowser
from concurrent.futures import CancelledError
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__

from .clash import ClashClient
from .config import Config, ProbeSpec, shared_settings
from .discovery import AutoSwitch, Discovery, discover_networks
from .entry import inspect_current_login
from .guard import Guard
from .models import AuthCode, LABELS, REASONS, State
from .network import WindowsNetwork
from .probes import WINDOWS_REDIRECT
from .profiles import (Profiles, ProfileStore, profile_components,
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
from .ui_views import PortalRelinkUI, inspection_code, report_conclusion, report_explanation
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
        self.discovery = None
        self._detecting = False
        self.auto_switch = AutoSwitch()
        self._auto_future = None
        self.auto_notice = ""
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
        self.simulation_status = tk.StringVar(value="使用本机模拟门户和测试账号，不会断网，也不改动真实代理设置。")
        self.simulation_future = None
        self.settings_status = tk.StringVar()
        self.binding_status = tk.StringVar()
        self.auto_var = tk.BooleanVar()
        self.connection_message = ""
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
                variable.trace_add("write", lambda *_: self.connection_edited("probes"))
        for key, variable in self.vars.items():
            variable.trace_add("write", lambda *_, field=key: self.connection_edited(field))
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
                           lambda value: self.events.put(("status", (self._worker_revision, value))),
                           on_setup_verified=lambda cfg: self.events.put(("setup_verified", cfg)))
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
        if not show_window and (self.active_enabled or (self.config.setup_ready and self.saved_username)):
            self.root.withdraw()
        else:
            self.root.after(150, self.refresh_networks)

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

    def _persist_profiles(self, profiles):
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
        return revision

    def _sync_guard(self, revision, clear=False):
        # Called only by the worker under guard.busy, after the old tick has restored its proxy.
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

    def _commit_profiles(self, profiles, *, clear=False):
        revision = self._persist_profiles(profiles)
        config = self.config

        async def update():
            if revision != self._profile_revision:
                return
            if not config.enabled and self.guard.config.enabled:
                self.guard.update(dataclasses.replace(self.guard.config, enabled=False))
            async with self.guard.busy:
                self._sync_guard(revision, clear)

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
        self.binding_status.set("")
        self.connection_message = ""
        self._reset_page_result()
        self._refresh_account()
        self._loading_form = False

    def _reset_page_result(self):
        self._form_dirty = False
        cfg = self.config
        if cfg.prechecked and cfg.page_verified:
            title, detail = "已识别登录页", "联网后将自动复查外网，无需手动确认。"
        elif cfg.prechecked:
            title = "已确认校园网会话" if cfg.authentication == "srun" else "在线预检已通过"
            detail = "首次需要登录时会先核对站点和表单，匹配后才会提交密码。"
        elif cfg.setup_ready:
            title, detail = "连接设置已就绪", "已识别登录页。每次自动登录前仍会重新核对网络和表单。"
        else:
            title, detail = "待检查连接", "已联网也可以检查，无需断网或退出账号。检查不会填写或提交密码。"
        self.page_var.set(title)
        self.page_detail_var.set(detail)
        self.report_var.set("")

    def _refresh_account(self, *, from_form=False):
        try:
            cfg = self.candidate() if from_form else self.config
            vault = profile_vault(cfg)
        except Exception:
            vault = None
        target = vault.target if vault else None
        if from_form and target == self._displayed_vault:
            return
        self._displayed_vault = target
        try:
            self.saved_username = vault.saved_username() if vault else ""
        except Exception:
            self.saved_username = ""
        self.username.set("")
        self.password.set("")
        self.changing_credentials = False

    def select_profile(self, **selection):
        if self.connection_busy or self.active_enabled or all(
                getattr(self.profiles, key) == value for key, value in selection.items()):
            return
        self._switch_to(self.profiles.select(**selection))

    def _has_draft(self):
        try:
            draft = self.candidate()
            edited = (draft.signature(page=True) != self.config.signature(page=True)
                      or draft.signature() != self.config.signature())
        except (TypeError, ValueError):
            edited = True
        return bool(edited or self.password.get() or self.username.get())

    def _confirm_discard(self):
        from tkinter import messagebox
        if not self._has_draft():
            return True
        return messagebox.askyesno("尚有未保存的修改", "继续会放弃当前未保存的设置和账号输入。继续吗？\n"
                                   "选择“否”可返回当前页面保留输入。", default="no", parent=self.root)

    def _switch_to(self, profiles, *, keep_form=False, confirmed=False):
        if self.active_enabled or self.connection_busy:
            return False
        if not keep_form and not confirmed and not self._confirm_discard():
            return False
        try:
            self._commit_profiles(profiles)
        except OSError:
            self.error("configuration_save_failed")
            return False
        self._hold_automatic()
        if keep_form:
            self._reset_page_result()
        else:
            self._load_connection_form()
        self.ui.update_guard_status(self.last_guard_status)
        self.request_telemetry_refresh()
        return True

    def use_saved_network(self, binding):
        item = self.profiles.find(binding)
        if item and item is not self.profiles.current:
            if self._switch_to(self.profiles.with_binding(item.binding, access=item.access)):
                self.binding_status.set("已切换方案，自动重连保持暂停。")

    def rename_network(self, binding):
        from tkinter import simpledialog
        item = self.profiles.find(binding)
        if not item or self.active_enabled or self.connection_busy:
            return
        name = simpledialog.askstring("重命名网络", "最多 32 个字符，留空恢复默认名称。",
                                      initialvalue=item.name or item.title, parent=self.root)
        if name is None:
            return
        try:
            self._commit_profiles(self.profiles.rename(binding, name))
        except ValueError as exc:
            self.error(str(exc))
        except OSError:
            self.error("configuration_save_failed")

    def forget_network(self, binding):
        from tkinter import messagebox
        item = self.profiles.find(binding)
        if not item or self.active_enabled or self.connection_busy:
            return
        question = (f"移除“{item.title}”的认证设置和验证状态？\n"
                    "不会断开网络，也不会删除 Windows 凭据和浏览器数据。重新添加需要再次配置。")
        if not messagebox.askyesno("移除网络方案", question, default="no", parent=self.root):
            return
        remaining = self.profiles.forget(binding)
        if item is self.profiles.current:
            self._switch_to(remaining)
        else:
            try:
                self._commit_profiles(remaining)
            except OSError:
                self.error("configuration_save_failed")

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
        cfg.probes_verified &= cfg.signature() == saved.signature()
        if not cfg.prechecked:
            cfg.precheck_signature = ""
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

    @property
    def form_ready(self):
        try:
            return self.config.setup_ready and self.candidate().setup_ready
        except (ValueError, TypeError):
            return False

    def connection_edited(self, field):
        if self._loading_form:
            return
        # Do not redraw every control while the user types a URL or a selector.
        account = self.saved_username, self.changing_credentials
        self.connection_message = ""
        self.report_var.set("")
        if field in ("entry_url", "portal_origin") or self._displayed_vault is None:
            self._refresh_account(from_form=True)
        if self.form_ready:
            self._reset_page_result()
        else:
            self.page_var.set("设置已修改，请检查连接")
            self.page_detail_var.set("无需断网。检查不会填写或提交密码。")
            if self._form_dirty and account == (self.saved_username, self.changing_credentials):
                return
            self._form_dirty = True
        self.ui.refresh_connection()

    @property
    def watches_networks(self):
        return any(item.auto_switch for item in self.profiles.saved)

    def _hold_automatic(self, *, pause_current=False):
        self.auto_notice = ""
        current = self.profiles.binding if pause_current and self.profiles.current.bound else None
        self.auto_switch.hold(self.discovery, current)

    def toggle_auto_switch(self):
        enabled = self.auto_var.get()
        try:
            if self.connection_busy or self.settings_saving or self.invalid_config:
                return
            if enabled:
                if not self.form_ready or self.changing_credentials or self._has_draft():
                    return
                try:
                    profile_vault(self.config).get()  # confirm readability, never retain credentials
                except Exception as exc:
                    self.error(credential_error_code(exc))
                    return
            self._commit_profiles(self.profiles.with_auto_switch(enabled))
            self.auto_notice = ""
            self.auto_switch.release(self.profiles.binding)
            if enabled:
                self.refresh_networks()
        except OSError:
            self.error("configuration_save_failed")
        finally:
            self.ui.update_guard_status(self.last_guard_status)

    def _automatic_allowed(self):
        return not (self.connection_busy or self.settings_saving or self.invalid_config or
                    not self.guard.automatic_switch_allowed or
                    self.changing_credentials or self.root.tk.call("grab", "current", self.root) or
                    (self.manual_future and not self.manual_future.done()) or self._has_draft())

    def _observe_networks(self, result):
        if not self.watches_networks:
            self.auto_switch.pending = None
            return
        choice = self.auto_switch.observe(self.profiles, result, allowed=self._automatic_allowed())
        if choice and self._auto_future is None:
            original = self.profiles
            task = self._prepare_automatic(original, choice)
            self._auto_future = asyncio.run_coroutine_threadsafe(task, self.loop)
            self._auto_future.add_done_callback(lambda f: self.events.put(("auto_done", (original, choice, f))))

    async def _prepare_automatic(self, original, choice):
        # Wait for any login (including its finally/restore) before re-reading the network.
        # Keep busy until Tk accepts or declines: no old tick may start in the handoff gap.
        async with self.guard.busy:
            guard = self.guard
            if (self._stopping or self.profiles is not original or guard.config is not self.config
                    or not guard.automatic_switch_allowed):
                return
            restored = await guard.coordinator.restore()
            if not restored.complete:
                guard.emit(State.RESTORE_PENDING, "proxy_restore_failed")
                return
            if restored.conflict:
                guard.blocked = "manual_proxy_change_preserved"
                guard.emit(State.USER_ACTION, guard.blocked)
                return
            started = time.monotonic()
            fresh = await asyncio.to_thread(discover_networks, self.network)
            if fresh.automatic(original) != choice or self.profiles is not original or self._stopping:
                return
            target = original.with_binding(choice.binding, access=choice.access)
            cfg = dataclasses.replace(target.config, enabled=True)
            cfg.validate()
            try:
                await asyncio.to_thread(profile_vault(cfg).get)
            except Exception:
                return "未能读取已保存的账号，请检查 Windows 凭据后手动开启。"
            decision = self.loop.create_future()
            self.events.put(("auto_ready", (original, target.with_config(cfg), fresh, decision, started)))
            # Also release busy if Tk has been closed without processing its event queue.
            while not decision.done() and not self._stopping:
                await asyncio.wait((decision,), timeout=1)
            if decision.done() and decision.result() is not None:
                self._sync_guard(decision.result())

    def _finish_automatic(self, original, target, fresh, decision, started):
        revision = None
        try:
            now = time.monotonic()
            if (self.profiles is not original or not self._automatic_allowed() or now - started > 2
                    or not self.auto_switch.confirmed(fresh.automatic(original), now)):
                return
            try:
                revision = self._persist_profiles(target)
            except (ValueError, OSError):
                self._automatic_failed(target.binding, "未能保存设置，请检查目录权限后手动开启。")
                return
            self.discovery = fresh
            self.auto_notice = ""
            self.auto_switch.release(target.binding)
            self._load_connection_form()
            self.binding_status.set("已自动选用此方案并开启守护。")
            self.ui.update_guard_status(self.last_guard_status)
            self.request_telemetry_refresh()
        finally:
            if not self._stopping:
                self.loop.call_soon_threadsafe(decision.set_result, revision)

    def _automatic_failed(self, binding, message):
        self.auto_switch.hold(self.discovery)
        self.auto_notice = f"{self.profiles.find(binding).title} 未自动开启：{message}"
        self.ui.refresh_networks()
        if self.root.state() == "withdrawn":
            self.icon.notify(message, "Portal Relink · 未自动开启守护")

    def refresh_networks(self):
        if self._detecting or self._stopping or not hasattr(self, "loop") or self.loop.is_closed():
            return
        self._detecting = True
        future = asyncio.run_coroutine_threadsafe(asyncio.to_thread(discover_networks, self.network), self.loop)
        future.add_done_callback(lambda f: self.events.put(("detected", f)))

    def bind_network(self, choice=None):
        if self.connection_busy or self.active_enabled:
            return
        access = choice.access if choice else self.profiles.access
        keep_form = (not self.profiles.current.bound and access == self.profiles.access
                     and not (choice and self.profiles.find(choice.binding)))
        if not keep_form and not self._confirm_discard():
            return
        self._binding_running = True
        self.binding_status.set("正在确认网络…")
        self.ui.refresh_connection()

        def inspect():
            # Never persist a stale SSID or gateway after an asynchronous scan.
            result = discover_networks(self.network)
            matches = [item for item in result.choices if item.access == access]
            if choice:
                matches = [item for item in matches if item.binding.key == choice.binding.key]
                if not matches:
                    raise ValueError("detected_network_changed")
            if len(matches) > 1:
                raise ValueError("multiple_networks")
            if not matches:
                raise ValueError("wlan_not_connected" if access == "wifi" else "wired_adapter_not_ready")
            return matches[0], keep_form, result

        future = asyncio.run_coroutine_threadsafe(asyncio.to_thread(inspect), self.loop)
        future.add_done_callback(lambda f: self.events.put(("network_bound", f)))

    def _finish_binding(self, future):
        self._binding_running = False
        if self._stopping:
            return
        self.binding_status.set("")
        try:
            choice, keep_form, self.discovery = future.result()
        except ValueError as exc:
            self.refresh_networks()
            self.error(str(exc))
        except Exception:
            self.error("network_inspection_unavailable")
        else:
            known = self.profiles.find(choice.binding)
            if known and keep_form and not self._confirm_discard():
                return
            next_profiles = self.profiles.with_binding(choice.binding, access=choice.access)
            if self._switch_to(next_profiles, keep_form=keep_form and not known, confirmed=True):
                self.binding_status.set("已载入该网络的设置。" if known else "已保存新网络，请选择认证方式。")
                if self.ui.active_page in ("overview", "connect"):
                    self.ui.open_connection_step(2 if self.form_ready else 1)
        finally:
            self.ui.update_guard_status(self.last_guard_status)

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
            "setup_not_verified": REASONS["setup_not_verified"],
            "missing_login_controls": "请在高级设置中补全账号框、密码框和登录按钮的定位规则。",
            "portal_url_required": "请填写实际的官方登录页网址，不要使用微软的联网检测地址。",
            "invalid_srun_entry": "请填写有效的深澜入口网址，保留 srun_portal_pc 与 ac_id 参数。",
            "wired_adapter_not_ready": "没有找到已就绪的有线网口。请连接网线并等待系统获取 IP 和网关。",
            "multiple_networks": "发现多个可用网络，请在上方列表中选择具体的网络。",
            "detected_network_changed": "网络已变化，未绑定之前的网络。请在刷新后的列表里重新选择。",
            "invalid_network_name": "网络名称最多 32 个可见字符。",
            "duplicate_network_name": "这个名称已经用过了，请换一个名字。",
            "network_inspection_unavailable": "未能读取当前网络，请刷新后重试。",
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
                 "missing_login_controls",
                 "persisted_entry_contains_transient_credentials", "invalid_timing", "setup_not_verified",
                 "invalid_probes", "invalid_probe_url", "http_probe_requires_expected_body", "https_probe_required"}
        self.error(str(exc) if isinstance(exc, ValueError) and str(exc) in codes else "invalid_configuration")

    def verify_page(self):
        if self.connection_busy:
            return
        try:
            # A running guard can be inspected without pausing or editing its profile.
            cfg = self.config if self.active_enabled else self.candidate()
            if not self.profiles.binding.ready(self.profiles.access):
                raise ValueError("setup_not_verified")
            if urlsplit(cfg.entry_url).hostname in ("portal.example", urlsplit(WINDOWS_REDIRECT).hostname):
                raise ValueError("portal_url_required")
            if not all((cfg.username_selector, cfg.password_selector, cfg.submit_selector)):
                raise ValueError("missing_login_controls")
            keep_authorization = self.profiles.with_config(cfg).current.auto_switch
            if not cfg.enabled:
                # Revoke first; merge earlier evidence only after a successful, unchanged check.
                pending = dataclasses.replace(cfg, page_verified=False, precheck_signature="")
                self._commit_profiles(self.profiles.with_config(pending))
        except (ValueError, TypeError) as exc:
            self.configuration_error(exc)
            return
        except OSError:
            self.error("configuration_save_failed")
            return

        self.verify_running = True
        self._form_dirty = False
        self.verify_started = time.monotonic()
        self.verify_phase = "等待当前任务结束"
        self.page_detail_var.set("正在检查连接，不会填写或提交密码。")
        self.connection_message = ""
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
        self.verify_future.add_done_callback(lambda f: self.events.put(("verified", (f, cfg, keep_authorization))))
        self.verification_tick()

    def verification_tick(self):
        self.verify_timer = None
        if self.verify_running:
            elapsed = int(time.monotonic() - self.verify_started)
            self.page_var.set(f"正在检查：{self.verify_phase}（{elapsed} 秒）")
            self.verify_timer = self.root.after(500, self.verification_tick)

    def cancel_verification(self):
        if self.verify_future is not None:
            self.verify_future.cancel()

    def verified_result(self, future, checked, keep_authorization=False):
        if self._stopping:
            return
        outcome, evidence, srun_evidence = None, None, None
        login_form = None
        try:
            result = future.result()
            if result is None:
                outcome = "restore_pending"
            elif checked.authentication == "srun":
                srun_evidence = result
                if result.status in (SessionStatus.LOGIN_REQUIRED, SessionStatus.AUTHENTICATED):
                    login_form = result.status == SessionStatus.LOGIN_REQUIRED
            else:
                evidence = result
                if evidence.code == AuthCode.ONLINE_CHECKED:
                    login_form = False
                elif evidence.ready and evidence.code == AuthCode.READY and evidence.entry_source == "network_redirect":
                    login_form = True
        except CancelledError:
            outcome = "cancelled"
        except TimeoutError:
            outcome = "timeout"
        except Exception:
            outcome = "inspection_error"
        try:
            current = self.candidate()
            unchanged = (checked.signature(page=True) == current.signature(page=True)
                         and checked.signature() == current.signature())
        except (TypeError, ValueError):
            unchanged = False
        if not unchanged:
            outcome, login_form, srun_evidence, evidence = "settings_changed", None, None, None
        if login_form is not None and not checked.enabled:
            try:
                cfg = checked.with_observation(login_form=login_form)
                self._commit_profiles(self.profiles.with_config(cfg).with_auto_switch(keep_authorization))
            except (OSError, ValueError):
                outcome, login_form, srun_evidence, evidence = "configuration_save_failed", None, None, None

        if srun_evidence is not None:
            code = srun_evidence.status.value
            detail = report_explanation(code)
        else:
            code = outcome or inspection_code(evidence.code.value, evidence.detail)
            detail = report_explanation(outcome or evidence.detail or code)
        if checked.enabled:
            detail += " 本次仅自检，不更改守护设置。"
        elif login_form is not None:
            if self.config.prechecked and not login_form:
                detail = ("已确认校园网会话。" if srun_evidence else
                          f"网卡、直连路由和 {len(checked.probes)} 项联网检查均通过。")
                detail += "可直接开启；首次登录前会自动核对站点和表单，匹配后才会提交密码。"
            elif self.config.prechecked:
                detail = "已确认登录表单。可以开启自动重连，登录后将自动复查外网。"
            else:
                detail = "登录页和连接设置已就绪，可以继续保存账号。本次未测试密码。"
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
        self.ui.update_guard_status(self.last_guard_status)
        if self.ui.active_page == "reports":
            self.ui.refresh_reports_list()

    def _finish_setup(self, checked):
        # A queued observation must never revive a paused or replaced profile.
        if self._stopping or checked is not self.config or not checked.enabled or not checked.prechecked:
            return
        cfg = checked.with_observation(login_form=not checked.page_verified)
        try:
            self._commit_profiles(self.profiles.with_config(cfg))
        except OSError:
            self.report_var.set("自动核验结果未能保存，后续会重新核验。")
            return
        if not self.verify_running:
            self._reset_page_result()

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
            if enable:
                # A successful write alone doesn't guarantee that this build can read it back.
                saved = profile_vault(cfg).get()
                if editing and (saved.username != username or saved.password != password):
                    raise ValueError("credential_readback_failed")
                del saved
        except Exception as exc:
            self.password.set("")
            self.error(credential_error_code(exc))
            return
        finally:
            del password

        try:
            profiles = self.profiles.with_config(cfg)
            if editing:
                profiles = profiles.with_auto_switch(False)
            self._commit_profiles(profiles, clear=enable)
        except OSError:
            self.error("configuration_save_failed")
            return
        if self.watches_networks:
            self._hold_automatic()
            if enable:
                self.auto_switch.release(self.profiles.binding)
        self._refresh_account()
        self._reset_page_result()
        self.connection_message = "已开启自动重连。" if enable else "已保存设置，自动重连已暂停。"
        self.ui.update_guard_status(self.last_guard_status)

    def resume(self):
        if self.connection_busy:
            return
        try:
            dataclasses.replace(self.config, enabled=True).validate()
            if not self.profiles.binding.ready(self.profiles.access):
                raise ValueError("setup_not_verified")
        except ValueError:
            self.root.deiconify()
            self.root.lift()
            self.ui.open_connection_step(0 if not self.profiles.binding.ready(self.profiles.access) else 1)
            return
        self.save_connection(enable=True, use_form=False)

    def pause(self):
        self._hold_automatic(pause_current=True)
        self.binding_status.set("")
        self.connection_message = ""
        if not self.active_enabled:
            self.ui.refresh_networks()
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

    def run_simulation(self):
        if self._stopping or self.simulation_future is not None:
            return
        from .smoke import simulate_reconnect
        self.ui.simulate_button.configure(text="演练中…", state="disabled")
        self.simulation_status.set("正在启动本机模拟门户…")
        operation = simulate_reconnect(lambda text: self.events.put(("simulation_progress", text)))
        self.simulation_future = asyncio.run_coroutine_threadsafe(asyncio.wait_for(operation, 60), self.loop)
        self.simulation_future.add_done_callback(lambda f: self.events.put(("simulation_done", f)))

    def _finish_simulation(self, future):
        self.simulation_future = None
        self.ui.simulate_button.configure(text="再次演练", state="normal")
        try:
            passed = future.result()
        except TimeoutError:
            self.simulation_status.set("演练超时。请关闭占用资源的程序后重试。")
            return
        except Exception:
            passed = False
        self.simulation_status.set(
            "演练通过：已识别模拟掉线、登录并还原模拟代理。未测试真实门户和密码。" if passed else
            "演练未通过。请检查运行包是否完整、浏览器是否可启动。无需修改真实密码。")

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
        restart = "下次启动时，已勾选自动切换的网络会重新开启守护。" if self.watches_networks else "下次启动时也会保持暂停。"
        if messagebox.askyesno("退出", "退出前会还原临时代理并暂停自动重连。" + restart, parent=self.root):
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
        if self.watches_networks or (visible and self.ui.active_page in ("overview", "connect")):
            self.refresh_networks()
        self.root.after(4000, self._auto_telemetry_tick)

    def refresh_status(self):
        self.loop.call_soon_threadsafe(self.guard.wake.set)
        self.request_telemetry_refresh()
        self.refresh_networks()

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
                elif kind == "detected" and not self._stopping:
                    self._detecting = False
                    try:
                        result = value.result()
                    except Exception:
                        result = Discovery(hints=("暂时无法识别网络，请刷新重试。",), uncertain=frozenset(("wired", "wifi")))
                    pending = self.auto_switch.pending
                    self._observe_networks(result)
                    changed = self.discovery != result and not self._binding_running
                    if changed:
                        self.discovery = result
                        self.auto_notice = ""
                    if changed or pending != self.auto_switch.pending:
                        self.ui.refresh_networks()
                elif kind == "auto_ready" and not self._stopping:
                    self._finish_automatic(*value)
                elif kind == "auto_done" and not self._stopping:
                    original, choice, future = value
                    self._auto_future = None
                    self.auto_switch.pending = None
                    try:
                        message = future.result()
                    except Exception:
                        message = "无法确认网络或代理状态，请检查后手动开启。"
                    if message and self.profiles is original:
                        self._automatic_failed(choice.binding, message)
                    else:
                        self.ui.refresh_networks()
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
                    self.refresh_networks()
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
                elif kind == "setup_verified":
                    self._finish_setup(value)
                elif kind == "simulation_progress" and not self._stopping:
                    self.simulation_status.set(value)
                elif kind == "simulation_done" and not self._stopping:
                    self._finish_simulation(value)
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
