import asyncio
import dataclasses
import os
import queue
import threading
import time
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
from .system_proxy import WinInetProxy


class DesktopApp:
    VERIFY_TIMEOUT = 60

    def __init__(self, directory: Path):
        import tkinter as tk
        import pystray
        from PIL import Image, ImageDraw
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
        self.events = queue.Queue()
        self.root = tk.Tk()
        self.root.title("Internet Guard 网络守护 " + __version__)
        self.root.geometry("790x830")
        self.root.minsize(740, 790)
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)
        self.status_var = tk.StringVar(value="正在启动本地守护…")
        self.detail_var = tk.StringVar(value="首次使用保持自动认证关闭；所有恢复逻辑均在本机运行。")
        self.vars = {}
        self.verify_running = False
        self.verify_future = None
        self.verify_started = 0
        self.verify_phase = ""
        self.verify_timer = None
        self.verify_id = 0
        self.verify_evidence = None
        self.build_settings()
        self.loop = asyncio.new_event_loop()
        self.network = WindowsNetwork()
        coordinator = ProxyCoordinator(WinInetProxy(), ClashClient(self.config.clash_config_path),
                                        JournalStore(directory / "proxy-recovery.dpapi"))
        self.guard = Guard(self.config, self.network, Connectivity(self.config),
                           BrowserAuthenticator(self.config, directory / "browser-profile"),
                           coordinator, self.vault, lambda value: self.events.put(("status", value)))
        if invalid_config:
            self.guard.blocked = "invalid_saved_configuration"
            self.detail_var.set("配置文件损坏，自动认证已关闭；仍会优先尝试恢复临时代理。请检查 config.json。")
        self.thread = threading.Thread(target=self.worker, daemon=False, name="local-network-guard")
        self.thread.start()
        self.Image, self.ImageDraw = Image, ImageDraw
        self.icon = pystray.Icon("InternetGuard", self.draw_icon("#64748b"), "Internet Guard",
            menu=pystray.Menu(
                pystray.MenuItem("状态与设置", lambda *_: self.events.put(("show", None)), default=True),
                pystray.MenuItem("暂停守护", lambda *_: self.events.put(("pause", None))),
                pystray.MenuItem("恢复守护 / 清除人工处理状态", lambda *_: self.events.put(("resume", None))),
                pystray.MenuItem("人工登录（专属直连浏览器）", lambda *_: self.events.put(("manual", None))),
                pystray.MenuItem("打开日志", lambda *_: self.events.put(("logs", None))),
                pystray.MenuItem("打开检查报告文件夹", lambda *_: self.events.put(("reports", None))),
                pystray.MenuItem("退出（先恢复临时代理）", lambda *_: self.events.put(("quit", None))),
        ))
        self.icon.run_detached()
        self.root.after(100, self.poll)
        if not invalid_config and (self.config.enabled or self.store.path.exists()):
            self.root.withdraw()

    def draw_icon(self, color):
        image = self.Image.new("RGBA", (64, 64))
        draw = self.ImageDraw.Draw(image)
        draw.rounded_rectangle((8, 8, 56, 56), radius=12, fill=color)
        draw.line((20, 33, 29, 42, 45, 23), fill="white", width=6)
        return image

    def build_settings(self):
        from tkinter import ttk
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="本地网络守护", font=("Microsoft YaHei UI", 16)).pack(anchor="w")
        ttk.Label(outer, textvariable=self.status_var).pack(anchor="w", pady=(8, 4))
        ttk.Label(outer, textvariable=self.detail_var, wraplength=720).pack(anchor="w", pady=(0, 12))
        form = ttk.Frame(outer)
        form.pack(fill="x")
        fields = [("ssid", "目标 Wi-Fi"), ("interface_guid", "目标网卡 GUID"),
                  ("portal_origin", "可信认证站点（协议和主机）"), ("entry_url", "认证参考地址"),
                  ("username_selector", "用户名定位规则"),
                  ("password_selector", "密码定位规则"), ("submit_selector", "登录按钮定位规则")]
        fields.append(("auth_path", "认证流程路径（非自助页）"))
        for row, (key, label) in enumerate(fields):
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=3)
            variable = self.tk.StringVar(value=getattr(self.config, key))
            self.vars[key] = variable
            ttk.Entry(form, textvariable=variable).grid(row=row, column=1, sticky="ew", pady=3)
        form.columnconfigure(1, weight=1)
        buttons = ttk.Frame(outer)
        buttons.pack(fill="x", pady=8)
        ttk.Button(buttons, text="读取并绑定当前 WLAN", command=self.bind_network).pack(side="left", padx=(0, 8))
        self.verify_button = ttk.Button(buttons, text="验证登录页面（不提交）", command=self.verify_page)
        self.verify_button.pack(side="left")
        self.report_button = ttk.Button(buttons, text="打开检查报告文件夹", command=self.open_reports)
        self.report_button.pack(side="left", padx=(8, 0))
        self.verify_progress = ttk.Progressbar(outer, mode="indeterminate")
        self.verify_progress.pack(fill="x", pady=(3, 5))
        self.page_var = self.tk.StringVar(value="页面规则已验证" if self.config.page_verified else "页面规则尚未验证")
        ttk.Label(outer, textvariable=self.page_var, wraplength=720).pack(anchor="w")
        self.page_detail_var = self.tk.StringVar(value="检查在后台运行，不会弹出浏览器窗口，也不会填写或提交密码。")
        ttk.Label(outer, textvariable=self.page_detail_var, wraplength=720).pack(anchor="w", pady=(3, 5))
        self.report_var = self.tk.StringVar(value="每次检查会在本机保存脱敏报告，断网时也能保存；不包含账号、密码或截图。")
        ttk.Label(outer, textvariable=self.report_var, wraplength=720).pack(anchor="w", pady=(0, 5))
        self.probes_var = self.tk.BooleanVar(value=self.config.probes_verified)
        ttk.Checkbutton(outer, text="我已按说明验证探测地址：认证前受限、认证后可达", variable=self.probes_var).pack(anchor="w", pady=5)
        ttk.Label(outer, text="探测地址可在 config.json 中配置；更改后需重新完成认证前后验证。", wraplength=710).pack(anchor="w")
        credentials = ttk.LabelFrame(outer, text="账号只保存到 Windows 凭据管理器", padding=8)
        credentials.pack(fill="x", pady=10)
        self.username = self.tk.StringVar()
        self.password = self.tk.StringVar()
        ttk.Label(credentials, text="账号").grid(row=0, column=0, padx=5)
        ttk.Entry(credentials, textvariable=self.username).grid(row=0, column=1, sticky="ew")
        ttk.Label(credentials, text="密码").grid(row=1, column=0, padx=5)
        ttk.Entry(credentials, textvariable=self.password, show="●").grid(row=1, column=1, sticky="ew")
        ttk.Button(credentials, text="保存凭据", command=self.save_credentials).grid(row=0, column=2, rowspan=2, padx=8)
        credentials.columnconfigure(1, weight=1)
        self.adjust_var = self.tk.BooleanVar(value=self.config.allow_proxy_adjustment)
        ttk.Checkbutton(outer, text="允许必要时临时关闭系统代理 / TUN，并恢复原状态", variable=self.adjust_var).pack(anchor="w")
        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=12)
        for label, command in [("保存设置（仍暂停）", self.save_settings), ("启用 / 恢复守护", self.resume),
                               ("暂停", self.pause), ("人工登录", self.manual), ("打开日志", self.open_logs)]:
            ttk.Button(actions, text=label, command=command).pack(side="left", padx=(0, 5))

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
        self.loop.call_soon_threadsafe(self.guard.update, cfg, clear)

    def candidate(self):
        cfg = dataclasses.replace(self.config, enabled=False)
        for key, variable in self.vars.items():
            value = variable.get().strip()
            if value != getattr(cfg, key):
                cfg.page_verified = False
                if key in ("ssid", "interface_guid"):
                    cfg.probes_verified = False
            setattr(cfg, key, value)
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
            "invalid_configuration": "设置格式无效，请检查认证入口、认证流程路径和探测设置。",
            "report_folder_unavailable": "无法打开检查报告文件夹，请检查本地目录权限或存储空间。",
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
        codes = {"invalid_auth_path", "invalid_portal_configuration", "persisted_entry_contains_transient_credentials"}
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

    def save_settings(self):
        try:
            cfg = self.candidate()
            self.store.save(cfg)
            self.dispatch_config(cfg)
            self.probes_var.set(cfg.probes_verified)
            self.page_var.set("页面规则已验证" if cfg.page_verified else "页面规则尚未验证")
            self.detail_var.set("设置已保存，自动认证仍关闭。")
        except Exception as exc:
            self.configuration_error(exc)

    def verify_page(self):
        if self.verify_running:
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
        self.page_detail_var.set("本次检查在后台运行，不会弹出浏览器窗口，不会填写或提交密码。")
        self.report_var.set("本次检查完成后会自动保存新的本地报告，不会覆盖之前的检查报告。")
        async def verify():
            async with self.guard.busy:
                self.events.put(("verify_phase", (check_id, "检查代理恢复状态")))
                result = await self.guard.coordinator.restore()
                if not result.complete:
                    return None
                return await inspect_current_login(cfg, self.network, self.guard.probes, self.guard.auth,
                    lambda text: self.events.put(("verify_phase", (check_id, text))))
        async def bounded():
            return await asyncio.wait_for(verify(), self.VERIFY_TIMEOUT)
        operation = bounded()
        try:
            self.verify_future = asyncio.run_coroutine_threadsafe(operation, self.loop)
            self.verify_future.add_done_callback(lambda f: self.events.put(("verified", (check_id, f, cfg))))
            self.verification_tick()
        except Exception:
            operation.close()
            self.finish_verification("检查失败：本地检查线程不可用", "请从托盘退出程序后重新启动；自动认证保持关闭。")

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

    def finish_verification(self, summary, detail, *, outcome=None):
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
        try:
            path = self.reports.save(self.verify_evidence, outcome=outcome,
                                     duration=time.monotonic() - self.verify_started)
            self.report_var.set("检查报告已保存：" + path.name + "。点击“打开检查报告文件夹”查看。")
        except Exception:
            # The inspection result and controls remain usable even if storage
            # fails. Never leak a raw exception or claim the report was saved.
            self.report_var.set("检查报告保存失败：请检查本地存储空间或目录权限。本次检查结果仍显示在上方。")

    def verified_result(self, check_id, future, checked):
        if check_id != self.verify_id or not self.verify_running:
            return
        try:
            result = future.result()
            self.verify_evidence = result
        except TimeoutError:
            self.finish_verification("检查超时：未能在时限内完成", "已停止本次检查；可能在等待其他任务或页面加载。未提交密码，自动认证保持关闭。", outcome="timeout")
            return
        except Exception:
            self.finish_verification("检查失败：本地浏览器检查异常", "本次没有提交密码。请保持暂停，检查运行目录的 _internal 是否完整。")
            return
        try:
            same_settings = (checked.signature(page=True) == self.config.signature(page=True)
                             and checked.signature(page=True) == self.candidate().signature(page=True))
        except Exception:
            same_settings = False
        if not same_settings:
            self.finish_verification("检查结果已丢弃：设置发生变化", "请先保存当前设置，再重新检查；旧结果不会批准新的入口或定位规则。", outcome="settings_changed")
            return
        if result is None:
            self.finish_verification("检查停止：代理恢复待处理", "请先处理尚未恢复的代理状态；本次没有打开登录流程或提交密码。", outcome="restore_pending")
            return
        if result.ready:
            try:
                cfg = dataclasses.replace(self.config, enabled=False, page_verified=True)
                self.store.save(cfg)
                self.dispatch_config(cfg)
            except Exception:
                self.finish_verification("检查完成，但验证结果未能保存", "自动认证保持关闭。请检查配置目录权限后重试。", outcome="configuration_save_failed")
                return
            self.finish_verification("检查完成：登录控件已验证（未提交密码）", "找到唯一可用的账号框、密码框和登录按钮。自动认证仍关闭，还需确认认证前后的探测表现。")
        elif result.detail in {"already_online", "network_identity_not_confirmed", "physical_route_not_confirmed",
                              "fresh_entry_unavailable", "untrusted_entry", "network_changed"}:
            outcomes = {
                "already_online": ("检查完成：当前已经联网", "联网时通常不会出现登录表单；本次未批准页面规则。等下次需要网页认证时再检查，不用现在主动断网。"),
                "network_identity_not_confirmed": ("检查停止：目标网络未确认", "请确认连接的是已绑定的 Wi-Fi，且网卡已有 IP；必要时点击“读取并绑定当前 WLAN”。未打开认证页面。"),
                "physical_route_not_confirmed": ("检查停止：直连物理网卡未确认", "VPN / TUN 可能影响认证路由。本次没有调整代理或 TUN，也没有提交密码。"),
                "fresh_entry_unavailable": ("检查完成：未获取到本次认证入口", "直连请求未取得可信认证跳转；没有用保存的末端地址猜测登录流程。可能是 DNS、代理通路或普通网络故障，请保持暂停。"),
                "untrusted_entry": ("检查停止：入口跳转到非可信站点", "本次未跟随该跳转，也没有填写密码。请核对设置中填写的可信认证站点。"),
                "network_changed": ("检查已取消：网络发生变化", "本次流程和结果已丢弃；请在目标 Wi-Fi 与 IP 稳定后重新检查。"),
            }
            self.finish_verification(*outcomes[result.detail])
        elif result.detail == "navigation_away":
            self.finish_verification("检查完成：网页跳离了认证站点", "可能已经联网，门户转到了其他页面。程序已阻止在其他站点填写凭据；这不代表账号或密码错误。")
        else:
            outcomes = {
                AuthCode.PAGE_CHANGED: ("检查完成：未找到符合规则的登录表单", "可能已经联网后页面跳转，也可能入口或定位规则不匹配。未提交密码，请不要凭此更改密码或关闭 Clash。"),
                AuthCode.UNREACHABLE: ("检查完成：无法打开或检查认证页面", "可能是入口不可达、浏览器启动失败或页面加载异常。未提交密码，自动认证保持关闭。"),
                AuthCode.CAPTCHA: ("检查完成：页面要求验证码", "需要人工处理。本次检查没有填写或提交凭据。"),
                AuthCode.CREDENTIAL_ERROR: ("检查完成：页面显示账号或密码错误提示", "这是网页已有提示，本次检查没有提交密码。请保持暂停并检查实际登录页面。"),
                AuthCode.ACCOUNT_RESTRICTED: ("检查完成：页面显示账号限制提示", "需要人工处理；本次检查没有提交凭据。"),
            }
            self.finish_verification(*outcomes.get(result.code, ("检查完成：页面规则尚未验证", "本次没有填写或提交密码。请保持暂停。")))

    def save_credentials(self):
        try:
            self.vault.set(self.username.get(), self.password.get())
            self.password.set("")
            self.detail_var.set("凭据已保存。密码不会写入配置、日志或发送给模型。")
        except Exception as exc:
            self.password.set("")
            self.error(credential_error_code(exc))

    def resume(self):
        try:
            cfg = self.candidate()
            cfg.enabled = True
            cfg.validate()
        except Exception:
            self.error("请先绑定网卡、验证页面与探测地址，并保存凭据")
            return
        try:
            self.vault.get()
        except Exception as exc:
            self.error(credential_error_code(exc))
            return
        try:
            self.store.save(cfg)
            self.dispatch_config(cfg, True)
        except Exception:
            self.error("configuration_save_failed")

    def pause(self):
        cfg = dataclasses.replace(self.config, enabled=False)
        self.store.save(cfg)
        self.dispatch_config(cfg)

    def manual(self):
        if self.verify_running:
            self.page_detail_var.set("页面检查仍在进行，请等待检查完成后再打开人工登录窗口。")
            return
        self.pause()
        async def action():
            async with self.guard.busy:
                result = await self.guard.coordinator.restore()
                if not result.complete:
                    raise RuntimeError("restore_pending")
                snapshot = await self.guard._network()
                if not snapshot.index or snapshot.route_index != snapshot.index:
                    raise RuntimeError("physical_route_not_confirmed")
                fresh = await self.guard.probes.discover_entry(snapshot)
                if not fresh.portal_url or not self.config.trusted(fresh.portal_url):
                    raise RuntimeError("fresh_entry_unavailable")
                current = await self.guard._network()
                if current.identity != snapshot.identity or not self.config.target(current):
                    raise RuntimeError("network_changed")
                await self.guard.auth.manual(self.guard.stop_event, entry=fresh.portal_url)
        future = asyncio.run_coroutine_threadsafe(action(), self.loop)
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

    def quit(self):
        from tkinter import messagebox
        if messagebox.askyesno("退出", "退出前会恢复临时代理并暂停守护。下次登录后也保持暂停。", parent=self.root):
            self.pause()
            self.loop.call_soon_threadsafe(self.guard.stop)
            self.detail_var.set("正在停止并恢复代理，请稍候…")

    def poll(self):
        from tkinter import messagebox
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "status":
                    label = LABELS[value.state]
                    self.status_var.set(label)
                    reason = REASONS.get(value.reason, value.reason)
                    if not self.verify_running:
                        self.detail_var.set(reason or (REASONS.get(self.guard.blocked) if self.guard.blocked == "invalid_saved_configuration"
                            else "自动认证已关闭；可以进行不提交密码的页面检查。" if value.state == State.PAUSED
                            else "本机自动运行，无需模型连接。"))
                    self.icon.title = "Internet Guard — " + label
                    color = "#16a34a" if value.state == State.ONLINE else (
                        "#dc2626" if value.state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT)
                        else "#64748b" if value.state == State.PAUSED else "#d97706")
                    self.icon.icon = self.draw_icon(color)
                    if value.state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT):
                        self.icon.notify(label + "：" + reason, "Internet Guard")
                elif kind == "show":
                    self.root.deiconify()
                    self.root.lift()
                elif kind in ("pause", "resume", "manual", "logs", "reports", "quit"):
                    {"pause": self.pause, "resume": self.resume, "manual": self.manual,
                     "logs": self.open_logs, "reports": self.open_reports, "quit": self.quit}[kind]()
                elif kind == "verified":
                    self.verified_result(*value)
                elif kind == "verify_phase":
                    check_id, phase = value
                    if self.verify_running and check_id == self.verify_id:
                        self.verify_phase = phase
                elif kind == "manual_done":
                    if value.exception():
                        self.error("manual_browser_failed")
                elif kind == "stopped":
                    pending = (not self.guard.final_restore.complete if self.guard.final_restore is not None
                               else self.guard.status.state == State.RESTORE_PENDING)
                    if pending:
                        messagebox.showwarning("代理恢复未完成", "已保留加密恢复记录。请检查 Clash；下次启动会优先恢复。", parent=self.root)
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
            if self.thread.is_alive() and not self.loop.is_closed():
                self.loop.call_soon_threadsafe(self.guard.stop)
                self.thread.join(timeout=90)
