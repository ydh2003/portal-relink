"""Structured workspace pages for Portal Relink DesktopApp."""
from __future__ import annotations

import json
import tkinter as tk
from datetime import datetime, timezone
from tkinter import filedialog

from . import __version__
from .models import AuthCode, LABELS, REASONS, State
from .profiles import ACCESS_LABELS, AUTH_LABELS
from .reports import MAX_REPORT_BYTES, sanitize_structure
from .ui_theme import ThemePalette, draw_app_emblem
from .ui_widgets import (
    Card,
    ModernButton,
    ModernCheckbutton,
    NavItem,
    ScrollableFrame,
    SmoothProgressBar,
    StatusPill,
    StyledEntry,
    ThemeBinder,
    tone_colors,
    ui_font,
)

from PIL import ImageTk


_OUTCOME_LABELS = {
    AuthCode.READY.value: ("已识别登录页", "success"),
    AuthCode.SESSION_ACTIVE.value: ("当前已在线", "success"),
    AuthCode.LOGIN_UNCONFIRMED.value: ("登录结果待确认", "warning"),
    AuthCode.PAGE_CHANGED.value: ("未匹配到登录表单", "warning"),
    AuthCode.CAPTCHA.value: ("网页要求验证码", "warning"),
    AuthCode.CREDENTIAL_ERROR.value: ("网页提示账号或密码错误", "danger"),
    AuthCode.ACCOUNT_RESTRICTED.value: ("网页提示账号受限", "danger"),
    AuthCode.UNREACHABLE.value: ("无法打开登录页", "danger"),
    "cancelled": ("本次检查已结束", "neutral"),
    "already_online": ("当前已在线 · 预检通过", "success"),
    "navigation_away": ("网页已跳离认证站点", "warning"),
    "authenticated": ("已确认校园网会话", "success"),
    "login_required": ("已识别登录页", "success"),
    "captcha_required": ("网页要求验证码", "warning"),
    "unrecognized_page": ("未匹配到登录表单", "warning"),
    "invalid_srun_entry": ("深澜入口网址有误", "danger"),
    "wired_route_not_confirmed": ("登录页的直连路由未确认", "danger"),
    "portal_unavailable": ("无法打开登录页", "danger"),
    "network_identity_not_confirmed": ("未连上已绑定的网络", "warning"),
    "physical_route_not_confirmed": ("登录页未确认直连", "warning"),
    "fresh_entry_unavailable": ("外网检查未通过，未发现登录页", "warning"),
    "untrusted_entry": ("登录页跳转到了其他站点", "warning"),
    "network_changed": ("检查期间网络发生变化", "warning"),
    "timeout": ("检查超时", "danger"),
    "inspection_error": ("检查失败", "danger"),
    "settings_changed": ("设置已变更，请重新检查", "warning"),
    "restore_pending": ("待还原临时代理设置", "danger"),
    "configuration_save_failed": ("检查结果保存失败", "danger"),
}

_DETAIL_LABELS = {
    "cancelled": "检查已取消，未提交账号密码。",
    "ready": "已找到唯一可用的账号框、密码框和登录按钮。",
    "navigation_away": "网页已跳离认证站点，请确认登录网址或当前联网状态。",
    "already_online": "绑定网络、直连路由和外网检查均通过。未打开登录页，未验证密码。",
    "authenticated": "校园网会话有效，本次未测试登录表单或密码。",
    "login_required": "已找到校园网登录表单。本次未测试密码。",
    "network_identity_not_confirmed": "请接入绑定的网络，并等待系统获取 IP 和网关。",
    "physical_route_not_confirmed": REASONS["physical_route_not_confirmed"],
    "wired_route_not_confirmed": REASONS["physical_route_not_confirmed"],
    "fresh_entry_unavailable": "请先确认能否正常上网。能上网时，检查高级设置中的探测网址；否则请核对官方登录网址。",
    "untrusted_entry": "登录跳转到了其他站点，请核对可信站点源。",
    "network_changed": "检查期间网络发生变化，请在连接稳定后重试。",
    "captcha": REASONS["captcha"],
    "captcha_required": REASONS["captcha"],
    "credential_error": "检查只读取到网页提示，请打开登录页确认账号状态。",
    "account_restricted": REASONS["account_restricted"],
    "page_changed": REASONS["page_changed"],
    "unrecognized_page": REASONS["page_changed"],
    "portal_unavailable": "请检查登录网址，以及当前网络是否能访问该地址。",
    "unreachable": "请检查登录网址、本机浏览器和当前网络。",
    "settings_changed": "配置发生变化，请用当前设置重新检查。",
    "restore_pending": REASONS["proxy_restore_failed"],
    "timeout": "登录页未在时限内加载完成，请确认网络和登录网址后重试。",
    "inspection_error": "请检查浏览器运行文件，也可以在日志中查看本地错误。",
    "configuration_save_failed": "请检查数据目录权限和可用空间后重试。",
}


def report_conclusion(code):
    return _OUTCOME_LABELS.get(code, ("检查结果待确认", "neutral"))


def report_explanation(code):
    return _DETAIL_LABELS.get(code, "无附加说明。")


def format_local_timestamp(value):
    if not isinstance(value, str):
        return "时间未记录"
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return "时间未记录"


def _read_report(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("report_too_large")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("invalid_report")
    return result


def inspection_code(outcome, detail):
    if isinstance(detail, str) and detail in _OUTCOME_LABELS:
        return detail
    return outcome if isinstance(outcome, str) else "inspection_error"


def _report_code(data):
    return inspection_code(data.get("outcome") or data.get("status"), data.get("detail"))


class PortalRelinkUI:
    """Composes the sidebar shell and workspace views."""

    def __init__(self, app, binder: ThemeBinder):
        self.app = app
        self.binder = binder
        self.root = app.root
        self.nav_items: dict[str, NavItem] = {}
        self.pages: dict[str, ScrollableFrame] = {}
        self.active_page = "overview"
        self.step_cards: list[dict] = []
        self.telemetry_labels: dict[str, tk.Label] = {}
        self.report_items: list = []
        self.selected_report_path = None
        self.report_list_widgets: list[dict] = []
        self._details_attention = None
        self.update_notice = None
        self._build_shell()
        self.switch_page("overview", refresh=False)

    def _build_shell(self):
        b = self.binder
        self.shell = tk.Frame(self.root, bd=0, highlightthickness=0)
        self.shell.pack(fill="both", expand=True)

        # Left Sidebar
        self.sidebar = tk.Frame(self.shell, width=b.px(218), bd=0, highlightthickness=0)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.sidebar_border = tk.Frame(self.shell, width=1, bd=0, highlightthickness=0)
        self.sidebar_border.pack(side="left", fill="y")

        # Brand Header
        self.brand_box = tk.Frame(self.sidebar, bd=0, highlightthickness=0)
        self.brand_box.pack(fill="x", padx=b.px(16), pady=(b.px(18), b.px(12)))

        emblem_px = b.px(34)
        self._emblem_img = ImageTk.PhotoImage(draw_app_emblem(emblem_px))
        self.brand_icon = tk.Label(self.brand_box, image=self._emblem_img, bd=0)
        self.brand_icon.pack(side="left", padx=(0, b.px(10)))

        brand_text = tk.Frame(self.brand_box, bd=0, highlightthickness=0)
        brand_text.pack(side="left", fill="x", expand=True)
        self._brand_text = brand_text
        self.brand_title = tk.Label(brand_text, text="Portal Relink", font=ui_font(11, "bold"), anchor="w")
        self.brand_title.pack(anchor="w")
        self.brand_sub = tk.Label(brand_text, text=f"网络守护 v{__version__}", font=ui_font(8), anchor="w")
        self.brand_sub.pack(anchor="w")

        # Compact status pill in sidebar
        self.side_pill_wrap = tk.Frame(self.sidebar, bd=0, highlightthickness=0)
        self.side_pill_wrap.pack(fill="x", padx=b.px(16), pady=(0, b.px(16)))
        b.register(lambda p: self.side_pill_wrap.configure(bg=p.sidebar_bg))
        self.side_status_pill = StatusPill(self.side_pill_wrap, b, "启动中", "neutral", font_size=8)
        self.side_status_pill.pack(anchor="w")

        # Navigation items
        self.nav_wrap = tk.Frame(self.sidebar, bd=0, highlightthickness=0)
        self.nav_wrap.pack(fill="x", padx=b.px(10))
        nav_specs = [
            ("overview", "运行状态", "dashboard"),
            ("connect", "连接与认证", "network"),
            ("settings", "代理与设置", "proxy"),
            ("reports", "诊断与日志", "reports"),
        ]
        for key, title, icon in nav_specs:
            item = NavItem(self.nav_wrap, b, key, title, icon, self.switch_page)
            item.pack(fill="x", pady=b.px(2))
            self.nav_items[key] = item

        # Sidebar spacer + footer
        self.side_spacer = tk.Frame(self.sidebar, bd=0, highlightthickness=0)
        self.side_spacer.pack(fill="both", expand=True)

        self.side_footer = tk.Frame(self.sidebar, bd=0, highlightthickness=0)
        self.side_footer.pack(fill="x", padx=b.px(14), pady=b.px(14))

        self.offline_badge = tk.Label(
            self.side_footer,
            text="配置与账号仅保存于本机",
            font=ui_font(8),
            anchor="w",
        )
        self.offline_badge.pack(anchor="w", pady=(0, b.px(10)))

        self.update_btn = ModernButton(
            self.side_footer, b, text="检查更新", icon="refresh", variant="secondary", height=30,
            font_size=8, command=self.app.update_action,
        )
        self.update_btn.pack(fill="x", pady=(0, b.px(4)))
        self.update_detail = tk.Label(self.side_footer, textvariable=self.app.update_var,
                                      font=ui_font(8), wraplength=b.px(170), justify="left", anchor="w")
        self.update_detail.pack(fill="x", pady=(0, b.px(8)))

        footer_btns = tk.Frame(self.side_footer, bd=0, highlightthickness=0)
        footer_btns.pack(fill="x")
        self._footer_btns = footer_btns

        # Ensure sidebar/workspace container backgrounds update before child buttons/pills query master.cget("bg").
        b.register(self._on_shell_containers_theme)

        self.theme_btn = ModernButton(
            footer_btns,
            b,
            text="深色" if not b.palette.is_dark else "浅色",
            icon="moon" if not b.palette.is_dark else "sun",
            variant="secondary",
            height=30,
            font_size=8,
            command=self.app.toggle_theme,
        )
        self.theme_btn.pack(side="left", padx=(0, b.px(6)))

        self.quit_btn = ModernButton(
            footer_btns,
            b,
            text="退出",
            variant="ghost",
            height=30,
            font_size=8,
            command=self.app.quit,
        )
        self.quit_btn.pack(side="right")

        # Right Workspace Container
        self.workspace = tk.Frame(self.shell, bd=0, highlightthickness=0)
        self.workspace.pack(side="left", fill="both", expand=True)

        # Page container
        self.pages_host = tk.Frame(self.workspace, bd=0, highlightthickness=0)
        self.pages_host.pack(fill="both", expand=True)

        b.register(self._on_workspace_theme)

        for key in self.nav_items:
            self.pages[key] = ScrollableFrame(self.pages_host, b)

        self._build_overview_page(self.pages["overview"].content)
        self._build_connection_page(self.pages["connect"].content)
        self._build_settings_page(self.pages["settings"].content)
        self._build_reports_page(self.pages["reports"].content)

        b.register(self._on_theme)

    def _on_shell_containers_theme(self, p: ThemePalette):
        self.shell.configure(bg=p.bg)
        self.sidebar.configure(bg=p.sidebar_bg)
        self.sidebar_border.configure(bg=p.border)
        self.brand_box.configure(bg=p.sidebar_bg)
        self.brand_icon.configure(bg=p.sidebar_bg)
        self._brand_text.configure(bg=p.sidebar_bg)
        self.brand_title.configure(bg=p.sidebar_bg, fg=p.text)
        self.brand_sub.configure(bg=p.sidebar_bg, fg=p.text_muted)
        self.side_pill_wrap.configure(bg=p.sidebar_bg)
        self.nav_wrap.configure(bg=p.sidebar_bg)
        self.side_spacer.configure(bg=p.sidebar_bg)
        self.side_footer.configure(bg=p.sidebar_bg)
        self.offline_badge.configure(bg=p.sidebar_bg, fg=p.text_muted)
        self.update_detail.configure(bg=p.sidebar_bg, fg=p.text_secondary)
        self._footer_btns.configure(bg=p.sidebar_bg)

    def _on_workspace_theme(self, p: ThemePalette):
        self.workspace.configure(bg=p.bg)
        self.pages_host.configure(bg=p.bg)

    def show_update_notice(self, version, *, can_install):
        self.dismiss_update_notice()
        b = self.binder
        window = self.update_notice = tk.Toplevel(self.root)
        window.withdraw()
        window.title("Portal Relink 更新")
        window.transient(self.root)
        window.resizable(False, False)
        window.protocol("WM_DELETE_WINDOW", self.dismiss_update_notice)
        window.bind("<Escape>", lambda _event: self.dismiss_update_notice())
        panel = self._surface_frame(window)
        panel.pack(fill="both", expand=True, ipadx=b.px(18), ipady=b.px(14))
        self._surface_label(panel, f"发现新版本 v{version}", bold=True).pack(anchor="w", padx=b.px(20))
        detail = (f"当前版本为 v{__version__}。更新完成后，Portal Relink 会自动重启。" if can_install
                  else f"当前版本为 v{__version__}。可在 GitHub 发布页查看版本说明和下载文件。")
        self._surface_label(panel, detail, muted=True, wrap=315).pack(anchor="w", padx=b.px(20),
                                                                   pady=(b.px(7), b.px(15)))
        actions = self._surface_frame(panel)
        actions.pack(fill="x", padx=b.px(20))
        ModernButton(actions, b, text="更新并重启" if can_install else "打开发布页", variant="primary",
                     command=self.app.update_action).pack(side="right")
        ModernButton(actions, b, text="稍后", variant="secondary", command=self.dismiss_update_notice
                     ).pack(side="right", padx=(0, b.px(8)))

        window.update_idletasks()
        left = self.root.winfo_rootx() + (self.root.winfo_width() - window.winfo_reqwidth()) // 2
        top = self.root.winfo_rooty() + (self.root.winfo_height() - window.winfo_reqheight()) // 2
        window.geometry(f"+{max(0, left)}+{max(0, top)}")
        window.deiconify()
        window.lift()

    def dismiss_update_notice(self):
        if self.update_notice is not None:
            self.update_notice.destroy()
            self.update_notice = None

    def _on_theme(self, p: ThemePalette):
        self.theme_btn.configure(
            text="浅色" if p.is_dark else "深色",
            icon="sun" if p.is_dark else "moon",
        )
        self.update_guard_status(self.app.last_guard_status)
        self._highlight_selected_report()
        if self.active_page == "reports":
            self._render_report_detail(self.selected_report_path)

    def switch_page(self, key: str, refresh: bool = True):
        if key not in self.pages:
            return
        for name, frame in self.pages.items():
            frame.pack_forget()
            self.nav_items[name].set_active(name == key)
        self.pages[key].pack(fill="both", expand=True)
        self.pages[key].scroll_top()
        self.active_page = key
        if refresh and key == "reports":
            self.refresh_reports_list()
        elif refresh and key == "overview":
            self._refresh_hero_tone(self.app.last_guard_status)
            self._refresh_step_cards()
            self.app.request_telemetry_refresh()
            self.app.refresh_networks()
        elif key == "connect":
            self.refresh_connection()
            self.app.refresh_networks()

    def active_scroller(self) -> ScrollableFrame | None:
        return self.pages.get(self.active_page)

    def _page_header(self, parent, title: str, subtitle: str, top_pad: int = 18, bottom_pad: int = 12):
        b = self.binder
        wrap = tk.Frame(parent, bd=0, highlightthickness=0)
        wrap.pack(fill="x", padx=b.px(24), pady=(b.px(top_pad), b.px(bottom_pad)))
        t_lbl = tk.Label(wrap, text=title, font=ui_font(16, "bold"), anchor="w")
        t_lbl.pack(anchor="w")
        s_lbl = tk.Label(wrap, text=subtitle, font=ui_font(9), anchor="w", wraplength=b.px(660), justify="left")
        if subtitle:
            s_lbl.pack(anchor="w", pady=(b.px(3), 0))
        def apply(p: ThemePalette):
            wrap.configure(bg=p.bg)
            t_lbl.configure(bg=p.bg, fg=p.text)
            s_lbl.configure(bg=p.bg, fg=p.text_muted)
        b.register(apply)
        return wrap

    def _section_wrap(self, parent, bottom: int = 14):
        b = self.binder
        wrap = tk.Frame(parent, bd=0, highlightthickness=0)
        wrap.pack(fill="x", padx=b.px(24), pady=(0, b.px(bottom)))
        b.register(lambda p: wrap.configure(bg=p.bg))
        return wrap

    # ------------------------------------------------------------------
    # Page 1: Overview
    # ------------------------------------------------------------------
    def _build_overview_page(self, parent):
        b = self.binder
        self._page_header(parent, "运行状态", "", top_pad=16, bottom_pad=10)

        # Hero Status Card
        hero_wrap = self._section_wrap(parent, bottom=11)
        self.hero_card = Card(hero_wrap, b, pad_x=18, pad_y=15)
        self.hero_card.pack(fill="x")

        top_row = tk.Frame(self.hero_card.body, bd=0, highlightthickness=0)
        top_row.pack(fill="x")
        self._hero_top_row = top_row

        left = tk.Frame(top_row, bd=0, highlightthickness=0)
        top_row.columnconfigure(0, weight=1)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, b.px(12)))
        self._hero_left = left

        badge_row = tk.Frame(left, bd=0, highlightthickness=0)
        badge_row.pack(anchor="w", pady=(0, b.px(6)))
        self._hero_badge_row = badge_row

        right = tk.Frame(top_row, bd=0, highlightthickness=0)
        right.grid(row=0, column=1, sticky="ne")
        self._hero_right = right

        b.register(self._apply_hero_containers)

        self.hero_pill = StatusPill(badge_row, b, "正在初始化", "neutral")
        self.hero_pill.pack(side="left", padx=(0, b.px(10)))
        self.hero_meta_lbl = tk.Label(left, text="", font=ui_font(8), anchor="w", wraplength=b.px(280), justify="left")
        self.hero_meta_lbl.pack(anchor="w", pady=(0, b.px(4)))

        self.hero_title_lbl = tk.Label(
            left, textvariable=self.app.status_var, font=ui_font(15, "bold"), anchor="w", justify="left", wraplength=b.px(280),
        )
        self.hero_title_lbl.pack(anchor="w")
        self.hero_detail_lbl = tk.Label(
            left, textvariable=self.app.detail_var, font=ui_font(9), anchor="w", justify="left", wraplength=b.px(280),
        )
        self.hero_detail_lbl.pack(anchor="w", pady=(b.px(5), 0))

        self.hero_toggle_btn = ModernButton(
            right, b, text="开启自动重连", icon="shield", variant="primary", height=36, bold=True, command=self.app.resume,
        )
        self.hero_toggle_btn.pack(fill="x", pady=(0, b.px(8)))

        btn_sub = tk.Frame(right, bd=0, highlightthickness=0)
        btn_sub.pack(fill="x")
        self._hero_btn_sub = btn_sub
        b.register(lambda p: btn_sub.configure(bg=p.surface))
        self.hero_manual_btn = ModernButton(
            btn_sub, b, text="手动打开登录页", variant="secondary", height=31, command=self.app.manual,
        )
        self.hero_manual_btn.pack(side="left", padx=(0, b.px(6)))
        self.hero_refresh_btn = ModernButton(
            btn_sub, b, text="刷新状态", icon="refresh", variant="secondary", height=31, command=self.app.refresh_status,
        )
        self.hero_refresh_btn.pack(side="left")

        b.register(self._apply_hero_theme)

        # 3-Step Readiness Strip
        steps_wrap = self._section_wrap(parent, bottom=11)
        steps_grid = tk.Frame(steps_wrap, bd=0, highlightthickness=0)
        steps_grid.pack(fill="x")
        b.register(lambda p: steps_grid.configure(bg=p.bg))

        step_defs = ("1. 绑定网络", "2. 认证方式与检查", "3. 账号与开启")
        for idx, title in enumerate(step_defs):
            steps_grid.columnconfigure(idx, weight=1, uniform="steps")
            card = tk.Frame(steps_grid, bd=0, highlightthickness=1, cursor="hand2")
            padx = (0, b.px(10)) if idx < 2 else (0, 0)
            card.grid(row=0, column=idx, sticky="nsew", padx=padx)

            inner = tk.Frame(card, bd=0, highlightthickness=0, cursor="hand2")
            inner.pack(fill="both", expand=True, padx=b.px(14), pady=b.px(12))

            hdr = tk.Frame(inner, bd=0, highlightthickness=0, cursor="hand2")
            hdr.pack(fill="x")
            title_lbl = tk.Label(hdr, text=title, font=ui_font(9, "bold"), anchor="w", cursor="hand2")
            title_lbl.pack(side="left")
            dot = tk.Label(hdr, text="●", font=ui_font(9), cursor="hand2")
            dot.pack(side="right")

            val_lbl = tk.Label(inner, text="检查中…", font=ui_font(8), anchor="w", justify="left", wraplength=b.px(185), cursor="hand2")
            val_lbl.pack(anchor="w", pady=(b.px(5), 0))

            link = tk.Label(inner, text="去设置 ›", font=ui_font(8, "bold"), cursor="hand2")
            link.pack(anchor="w", pady=(b.px(5), 0))
            card.configure(takefocus=True)
            card.bind("<Return>", lambda _e, index=idx: self.open_connection_step(index))
            for widget in (card, inner, hdr, title_lbl, dot, val_lbl, link):
                widget.bind("<Button-1>", lambda _e, index=idx: self.open_connection_step(index))
            self.step_cards.append({"card": card, "inner": inner, "hdr": hdr, "title": title_lbl,
                                    "dot": dot, "value": val_lbl, "link": link})

        details_wrap = self._section_wrap(parent, bottom=11)
        summary = Card(details_wrap, b, pad_x=16, pad_y=10)
        summary.pack(fill="x")
        self.details_button = ModernButton(summary.body, b, text="展开详情 ▾", variant="secondary", height=29,
                                           command=lambda: self.set_details_open(not self.details_open))
        self.details_button.pack(side="right")
        title_box = self._surface_frame(summary.body)
        title_box.pack(side="left", fill="x", expand=True, padx=(0, b.px(8)))
        self._surface_label(title_box, "网络与代理详情", bold=True).pack(anchor="w")
        self.details_summary = self._surface_label(title_box, "正在读取网络和代理状态…", muted=True, wrap=365)
        self.details_summary.pack(fill="x")
        self.details_open = False
        grid = self.details_grid = tk.Frame(details_wrap, bd=0, highlightthickness=0)
        grid.columnconfigure(0, weight=1, uniform="telemetry")
        grid.columnconfigure(1, weight=1, uniform="telemetry")
        b.register(lambda p: grid.configure(bg=p.bg))

        net_card = Card(grid, b, title="当前网络详情")
        net_card.grid(row=0, column=0, sticky="nsew", padx=(0, b.px(8)))
        self._add_kv_rows(net_card.body, [
            ("net_ssid", "接入方式"),
            ("net_adapter", "网卡名称"),
            ("net_ipv4", "IPv4 地址"),
            ("net_gateway", "默认网关"),
            ("net_route", "直连路由"),
            ("probe_summary", "连通性检查"),
        ])

        proxy_card = Card(grid, b, title="代理与还原状态")
        proxy_card.grid(row=0, column=1, sticky="nsew", padx=(b.px(8), 0))
        self._add_kv_rows(proxy_card.body, [
            ("sys_proxy", "系统代理 (WinINet)"),
            ("clash_ctrl", "Clash 本地控制"),
            ("clash_tun", "Clash TUN 模式"),
            ("journal_state", "临时设置还原"),
            ("adjust_policy", "临时代理调整"),
        ])

        # Timeline & Quick Links Card
        hist_wrap = self._section_wrap(parent, bottom=16)
        hist_card = Card(hist_wrap, b, title="最近自动重连记录", subtitle="显示最近的连接状态变化，详细日志可在“诊断与日志”中查看。", pad_x=18, pad_y=14)
        hist_card.pack(fill="x")

        self.overview_timeline_box = tk.Frame(hist_card.body, bd=0, highlightthickness=0)
        self.overview_timeline_box.pack(fill="x")
        b.register(lambda p: self.overview_timeline_box.configure(bg=p.surface))

    def _apply_hero_containers(self, p: ThemePalette):
        for w in (self._hero_top_row, self._hero_left, self._hero_badge_row, self._hero_right):
            w.configure(bg=p.surface)

    def _apply_hero_theme(self, p: ThemePalette):
        self.hero_title_lbl.configure(bg=p.surface, fg=p.text)
        self.hero_detail_lbl.configure(bg=p.surface, fg=p.text_secondary)
        self.hero_meta_lbl.configure(bg=p.surface, fg=p.text_muted)

    def _add_kv_rows(self, parent, specs: list[tuple[str, str]]):
        b = self.binder
        rows = []
        for idx, (key, label) in enumerate(specs):
            row = tk.Frame(parent, bd=0, highlightthickness=0)
            row.pack(fill="x", pady=(0 if idx == 0 else b.px(6), 0))
            k_lbl = tk.Label(row, text=label, font=ui_font(8), anchor="w")
            k_lbl.pack(side="left")
            v_lbl = tk.Label(row, text="读取中…", font=ui_font(8, "bold"), anchor="e", justify="right", wraplength=b.px(195))
            v_lbl.pack(side="right")
            self.telemetry_labels[key] = v_lbl
            rows.append((row, k_lbl, v_lbl))

        def apply(p: ThemePalette):
            for row, k_lbl, v_lbl in rows:
                row.configure(bg=p.surface)
                k_lbl.configure(bg=p.surface, fg=p.text_muted)
                tone = getattr(v_lbl, "_tone", "default")
                if tone == "default":
                    v_lbl.configure(bg=p.surface, fg=p.text)
                else:
                    accent, _, _, _ = tone_colors(p, tone)
                    v_lbl.configure(bg=p.surface, fg=accent)
        b.register(apply)

    def set_kv(self, key: str, value: str, tone: str = "default"):
        lbl = self.telemetry_labels.get(key)
        if not lbl:
            return
        lbl._tone = tone
        p = self.binder.palette
        if tone == "default":
            fg = p.text
        else:
            fg, _, _, _ = tone_colors(p, tone)
        lbl.configure(text=value, fg=fg)

    # ------------------------------------------------------------------
    def set_details_open(self, expanded):
        if self.details_open == expanded:
            return
        self.details_open = expanded
        if expanded:
            self.details_grid.pack(fill="x", pady=(self.binder.px(8), 0))
        else:
            self.details_grid.pack_forget()
        self.details_button.configure(text="收起详情 ▴" if expanded else "展开详情 ▾")

    def _surface_frame(self, parent):
        frame = tk.Frame(parent, bd=0, highlightthickness=0)
        self.binder.register(lambda p: frame.configure(bg=p.surface))
        return frame

    def _surface_label(self, parent, text="", *, variable=None, bold=False, muted=False, wrap=0):
        label = tk.Label(parent, text=text, textvariable=variable, font=ui_font(9, "bold" if bold else "normal"),
                         anchor="w", justify="left", wraplength=self.binder.px(wrap) if wrap else 0)
        self.binder.register(lambda p: label.configure(bg=p.surface, fg=p.text_muted if muted else p.text))
        return label

    def _choice_row(self, parent, options, select):
        b = self.binder
        row = self._surface_frame(parent)
        row.pack(fill="x", pady=(0, b.px(12)))
        buttons = {}
        for column, (key, label) in enumerate(options.items()):
            row.columnconfigure(column, weight=1, uniform="choices")
            button = ModernButton(row, b, text=label, variant="secondary", height=34,
                                  command=lambda key=key: select(key))
            button.grid(row=0, column=column, sticky="ew", padx=(0, b.px(6)) if column + 1 < len(options) else 0)
            buttons[key] = button
        return buttons

    def _build_connection_page(self, parent):
        app, b = self.app, self.binder
        self._page_header(parent, "连接与认证", "联网时就能完成设置，无需断网或退出账号。")
        self.connection_steps = [self._section_wrap(parent) for _ in range(3)]
        bind = Card(self.connection_steps[0], b, title="第一步 · 选择要守护的网络")
        bind.pack(fill="x")
        toolbar = self._surface_frame(bind.body)
        toolbar.pack(fill="x")
        self.scan_button = ModernButton(toolbar, b, text="重新识别", icon="refresh", variant="ghost", height=29,
                                        command=app.refresh_networks)
        self.scan_button.pack(side="right")
        self.scan_label = self._surface_label(toolbar, "正在读取当前网络…", bold=True, wrap=330)
        self.scan_label.pack(side="left", fill="x", expand=True)
        self.detected_box = self._surface_frame(bind.body)
        self.detected_box.pack(fill="x")
        self.detected_rows = []
        self.scan_hint = self._surface_label(bind.body, muted=True, wrap=465)
        self.scan_hint.pack(fill="x")
        self.bound_name = self._surface_label(bind.body, bold=True, wrap=470)
        self.bound_name.pack(fill="x", pady=(b.px(5), 0))
        self._surface_label(bind.body, variable=app.binding_status, muted=True, wrap=470).pack(fill="x")
        options = self._surface_frame(bind.body)
        options.pack(fill="x", pady=(b.px(4), 0))
        self.manage_button = ModernButton(options, b, variant="secondary", height=30, command=self.toggle_networks)
        self.manage_button.pack(side="left", padx=(0, b.px(8)))
        self.manual_bind_button = ModernButton(options, b, variant="ghost", height=30, command=self.toggle_manual_bind)
        self.manual_bind_button.pack(side="left")
        self.saved_box = self._surface_frame(bind.body)
        self.saved_rows = []
        self.manual_box = self._surface_frame(bind.body)
        self.access_buttons = self._choice_row(self.manual_box, ACCESS_LABELS, lambda access: app.select_profile(access=access))
        self.bind_button = ModernButton(self.manual_box, b, variant="secondary", height=32, command=app.bind_network)
        self.bind_button.pack(anchor="w")
        self.bound_details = self._surface_label(self.manual_box, muted=True, wrap=480)
        self.bound_details.pack(fill="x")

        portal = Card(self.connection_steps[1], b, title="第二步 · 选择认证方式")
        portal.pack(fill="x")
        self.auth_buttons = self._choice_row(portal.body, AUTH_LABELS, lambda auth: app.select_profile(authentication=auth))
        self.auth_hint = self._surface_label(portal.body, muted=True, wrap=475)
        self.auth_hint.pack(fill="x", pady=(0, b.px(10)))
        self.entry_box = self._surface_frame(portal.body)
        self.entry_url = self._labeled_entry_pack(self.entry_box, "官方登录页网址", app.vars["entry_url"], mono=True)

        self.portal_checks = self._surface_frame(portal.body)
        self.portal_checks.pack(fill="x")
        check_actions = self._surface_frame(self.portal_checks)
        check_actions.pack(fill="x")
        self.verify_button = ModernButton(check_actions, b, variant="primary", height=33, command=app.verify_page)
        self.verify_button.pack(side="left", padx=(0, b.px(8)))
        self.next_button = ModernButton(check_actions, b, text="下一步：账号与开启 ›", variant="primary", height=33,
                                        command=lambda: self.open_connection_step(2))
        self.cancel_button = ModernButton(check_actions, b, text="取消检查", variant="secondary", height=33,
                                          command=app.cancel_verification)
        self.page_summary_lbl = self._surface_label(self.portal_checks, variable=app.page_var, bold=True, wrap=470)
        self.page_summary_lbl.pack(fill="x", pady=(b.px(8), b.px(3)))
        self._surface_label(self.portal_checks, variable=app.page_detail_var, muted=True, wrap=470).pack(fill="x")
        self.verify_progress = SmoothProgressBar(self.portal_checks, b)
        report_bar = self._surface_frame(self.portal_checks)
        report_bar.pack(fill="x", pady=(b.px(5), 0))
        self.report_button = ModernButton(report_bar, b, text="打开诊断报告目录", variant="ghost", height=29,
                                          font_size=8, command=app.open_reports)
        self.report_button.pack(side="right")
        self._surface_label(report_bar, variable=app.report_var, muted=True, wrap=275).pack(side="left")

        self.advanced_button = ModernButton(portal.body, b, variant="secondary", height=30, command=self.toggle_advanced)
        self.advanced_button.pack(anchor="w", pady=(b.px(8), 0))
        self.advanced_box = self._surface_frame(portal.body)
        self.advanced_open = False
        self.srun_advanced = self._surface_frame(self.advanced_box)
        self.srun_entry_url = self._labeled_entry_pack(self.srun_advanced, "深澜入口地址", app.vars["entry_url"], mono=True)
        self.generic_advanced = self._surface_frame(self.advanced_box)
        self.advanced_entries = []
        for label, name in (
            ("可信站点源（留空则采用登录页所在站点）", "portal_origin"),
            ("登录页认证路径", "auth_path"), ("账号输入框选择器", "username_selector"),
            ("密码输入框选择器", "password_selector"), ("登录按钮选择器", "submit_selector"),
        ):
            self.advanced_entries.append(self._labeled_entry_pack(self.generic_advanced, label, app.vars[name], mono=True))

        self._surface_label(self.generic_advanced, "连通性检查网址", bold=True).pack(anchor="w", pady=(b.px(4), 0))
        probes = self._surface_frame(self.generic_advanced)
        probes.pack(fill="x", pady=(b.px(4), b.px(8)))
        for column, (label, weight) in enumerate((("网址", 5), ("预期状态", 1), ("预期正文（HTTP 必填）", 3))):
            probes.columnconfigure(column, weight=weight)
            self._surface_label(probes, label, muted=True, wrap=120).grid(row=0, column=column, sticky="w")
        for row, fields in enumerate(app.probe_rows, 1):
            for column, variable in enumerate(fields):
                control = StyledEntry(probes, b, variable, mono=True, font_size=8)
                control.entry.configure(width=(22, 5, 13)[column])
                control.grid(row=row, column=column, sticky="ew", padx=(0, b.px(5)), pady=(b.px(4), 0))
                self.advanced_entries.append(control)
        self.data_dir_button = ModernButton(self.generic_advanced, b, text="打开 config.json 所在目录",
                                            variant="ghost", height=30, command=app.open_data_dir)
        self.data_dir_button.pack(anchor="w")

        account = Card(self.connection_steps[2], b, title="第三步 · 账号与开启")
        account.pack(fill="x")
        self.account_label = self._surface_label(account.body, bold=True, wrap=470)
        self.account_label.pack(fill="x")
        self.account_switch = ModernButton(account.body, b, variant="ghost", height=30,
                                           command=lambda: app.change_credentials(not app.changing_credentials))
        self.account_switch.pack(anchor="w")
        self.account_fields = self._surface_frame(account.body)
        for column in range(2):
            self.account_fields.columnconfigure(column, weight=1, uniform="account")
        self.account_input = self._labeled_entry(self.account_fields, "账号", app.username, row=0, col=0, padx=(0, b.px(8)))
        self.password_entry = self._labeled_entry(self.account_fields, "密码", app.password, row=0, col=1,
                                                 show="●", password_toggle=True)
        self.auto_check = ModernCheckbutton(
            account.body, b, text="连接到此网络时，自动切换到该方案并开启守护",
            variable=app.auto_var, subtitle="先检查连接并保存账号。", command=app.toggle_auto_switch)
        self.auto_check.pack(fill="x", pady=(b.px(10), 0))
        self.connection_actions = self._surface_frame(account.body)
        self.connection_actions.pack(fill="x", pady=(b.px(12), 0))
        self.connection_toggle = ModernButton(self.connection_actions, b, icon="shield", variant="primary", height=36)
        self.connection_toggle.pack(side="left", padx=(0, b.px(8)))
        self.connection_save = ModernButton(self.connection_actions, b, text="仅保存设置（暂不开启）",
                                            variant="secondary", height=36, command=app.save_connection)
        self.connection_save.pack(side="left")
        self.pause_to_edit = ModernButton(self.connection_actions, b, text="暂停自动重连", variant="secondary",
                                          height=36, command=app.pause)
        self.connection_notice = self._surface_label(account.body, muted=True, wrap=470)
        self.connection_notice.pack(fill="x", pady=(b.px(5), 0))

    def open_connection_step(self, step):
        self.switch_page("connect")
        self.pages["connect"].scroll_to(self.connection_steps[step])

    def toggle_advanced(self):
        self.advanced_open = not self.advanced_open
        self.refresh_connection()

    def toggle_networks(self):
        if self.saved_box.winfo_manager():
            self.saved_box.pack_forget()
        else:
            self.manual_box.pack_forget()
            self.saved_box.pack(fill="x", pady=(self.binder.px(8), 0))
        self._render_networks()

    def toggle_manual_bind(self):
        if self.manual_box.winfo_manager():
            self.manual_box.pack_forget()
        else:
            self.saved_box.pack_forget()
            self.manual_box.pack(fill="x", pady=(self.binder.px(8), 0))
        self._render_networks()

    def _network_row(self, index, *, saved=False):
        # Reuse widgets across periodic scans instead of accumulating theme listeners.
        b = self.binder
        rows = self.saved_rows if saved else self.detected_rows
        if index == len(rows):
            frame = self._surface_frame(self.saved_box if saved else self.detected_box)
            labels = self._surface_frame(frame)
            title = self._surface_label(labels, bold=True, wrap=220 if saved else 320)
            title.pack(fill="x")
            subtitle = self._surface_label(labels, muted=True, wrap=220 if saved else 320)
            subtitle.pack(fill="x")
            row = dict(frame=frame, title=title, subtitle=subtitle)
            for key, text in ([("forget", "移除"), ("rename", "改名")] if saved else []) + [("use", "选择")]:
                button = ModernButton(frame, b, text=text, variant="ghost", height=30, font_size=8)
                button.pack(side="right", padx=(b.px(3), 0))
                row[key] = button
            labels.pack(side="left", fill="x", expand=True)
            rows.append(row)
        row = rows[index]
        row["frame"].pack(fill="x", pady=self.binder.px(4))
        return row

    def _render_networks(self):
        app = self.app
        profiles, result = app.profiles, app.discovery
        editable = not (app.active_enabled or app.connection_busy)
        state = "normal" if editable else "disabled"
        choices = result.choices if result else ()
        suggested = result.suggestion(profiles) if result else None
        self.scan_label.configure(text="正在读取当前网络…" if result is None else
                                  f"发现 {len(choices)} 个可用网络" if choices else "暂未发现可绑定的网络")
        for i, choice in enumerate(choices):
            known = profiles.find(choice.binding)
            selected = known is profiles.current
            row = self._network_row(i)
            title = known.title if known else choice.binding.title
            row["title"].configure(text=("推荐 · " if choice == suggested else "") + title)
            info = AUTH_LABELS[known.authentication] if known else "新网络 · 选择后设置认证方式"
            if known and known.name:
                info = f"{choice.binding.title} · {info}"
            if known and known.auto_switch:
                info += " · 自动守护"
            if choice.binding.detail:
                info += f" · {choice.binding.detail}"
            row["subtitle"].configure(text=info)
            row["use"].configure(text="已选用" if selected else "切换到此方案" if known else "使用此网络",
                                 variant="primary" if choice == suggested else "secondary",
                                 state="disabled" if selected else state,
                                 command=lambda item=choice: app.bind_network(item))
        for row in self.detected_rows[len(choices):]:
            row["frame"].pack_forget()
        hint = " ".join(result.hints) if result else ""
        if app.auto_notice:
            hint = app.auto_notice
        elif app.active_enabled:
            hint = "自动重连正在运行，如需手动切换或管理网络，请先暂停。"
        elif result and not choices and not hint:
            hint = "请连接 Wi-Fi 或插入网线。也可以先选择已保存的方案。"
        elif len(choices) > 1 and not hint:
            hint = "多个网络同时连接，仅在系统首选网络已授权时自动开启。" if app.watches_networks else "多个网络同时连接，请选择一个。"
        self.scan_hint.configure(text=hint)
        count = len(profiles.saved)
        if not count:
            self.saved_box.pack_forget()
        expanded = bool(self.saved_box.winfo_manager())
        self.manage_button.configure(text=f"已保存的网络（{count}）" + ("▴" if expanded else "▾"),
                                     state="normal" if count else "disabled")
        self.manual_bind_button.configure(text="收起手动选择 ▴" if self.manual_box.winfo_manager() else "手动选择 ▾")
        if not expanded:
            return
        for i, item in enumerate(profiles.saved):
            row = self._network_row(i, saved=True)
            connected = result and result.match(item.binding)
            row["title"].configure(text=item.title)
            info = [item.binding.title if item.name else "", item.binding.detail, AUTH_LABELS[item.authentication],
                    "已连接" if connected else "未检测到", "自动守护" if item.auto_switch else ""]
            row["subtitle"].configure(text=" · ".join(filter(None, info)))
            selected = item is profiles.current
            row["use"].configure(text="当前" if selected else "切换", variant="secondary",
                                 state="disabled" if selected else state,
                                 command=lambda binding=item.binding: app.use_saved_network(binding))
            row["rename"].configure(state=state, command=lambda binding=item.binding: app.rename_network(binding))
            row["forget"].configure(state=state, command=lambda binding=item.binding: app.forget_network(binding))
        for row in self.saved_rows[count:]:
            row["frame"].pack_forget()

    def refresh_networks(self):
        self._render_networks()
        self._refresh_hero_tone(self.app.last_guard_status)

    def refresh_connection(self):
        app, b = self.app, self.binder
        access, auth = app.profiles.access, app.profiles.authentication
        busy, enabled = app.connection_busy, app.active_enabled
        state = "disabled" if busy or enabled else "normal"
        labels = {**ACCESS_LABELS, **AUTH_LABELS}
        for key, button in (*self.access_buttons.items(), *self.auth_buttons.items()):
            selected = key in (access, auth)
            button.configure(text=f"✓ {labels[key]}" if selected else labels[key],
                             variant="primary" if selected else "secondary", state=state)
        binding = app.profiles.binding
        ready = binding.ready(access)
        self._render_networks()
        self.bound_name.configure(text=f"当前方案：{app.profiles.current.title}" if ready else "请选择上方网络，或手动选择接入方式。")
        self.bound_details.configure(text=f"网卡标识 {binding.guid}" if ready else "")
        self.bind_button.configure(text="读取并绑定当前 Wi-Fi" if access == "wifi" else "检测并绑定有线网口", state=state)
        self.auth_hint.configure(text={
            "srun": "使用内置深澜入口。已登录时会识别当前校园网会话。",
            "telecom": "填写电信官方登录网址，不要使用带有临时会话参数的跳转链接。",
            "custom": "填写官方登录页或同站点入口的完整网址，不要使用临时跳转链接。",
        }[auth])
        if auth == "srun":
            self.generic_advanced.pack_forget()
            self.entry_box.pack_forget()
            self.srun_advanced.pack(fill="x")
        else:
            self.srun_advanced.pack_forget()
            self.generic_advanced.pack(fill="x")
            self.entry_box.pack(before=self.portal_checks, fill="x")
        self.advanced_button.configure(text="收起高级设置 ▴" if self.advanced_open else "高级设置 ▾")
        if self.advanced_open:
            self.advanced_box.pack(fill="x", pady=(b.px(8), 0))
        else:
            self.advanced_box.pack_forget()
        checked = ready and app.form_ready
        self.verify_button.configure(
            text="正在检查…" if app.verify_running else "运行只读自检" if enabled else
                 "重新检查" if checked else "检查连接（不提交密码）",
            variant="secondary" if checked and not enabled else "primary",
            state="normal" if ready and not busy else "disabled")
        if checked and not busy and not enabled:
            self.next_button.pack(side="left")
        else:
            self.next_button.pack_forget()
        if app.verify_running:
            self.cancel_button.pack(side="left")
            self.verify_progress.pack(fill="x", pady=(b.px(6), 0))
        else:
            self.cancel_button.pack_forget()
            self.verify_progress.pack_forget()
        for entry in (self.entry_url, self.srun_entry_url, *self.advanced_entries, self.account_input, self.password_entry):
            entry.entry.configure(state=state)
        saved = app.saved_username
        self.account_label.configure(text=f"当前已保存账号：{saved} · 密码已加密保存在本机"
                                     if saved else "尚未保存账号密码")
        self.account_switch.configure(text="使用已保存账号" if app.changing_credentials else "更换账号或密码",
                                      state=state)
        if saved:
            self.account_switch.pack(before=self.auto_check, anchor="w")
        else:
            self.account_switch.pack_forget()
        if not enabled and (not saved or app.changing_credentials):
            self.account_fields.pack(before=self.auto_check, fill="x", pady=(b.px(4), 0))
        else:
            self.account_fields.pack_forget()
        if not app.password.get():
            self.password_entry.set_password_hidden(True)
        authorized = app.profiles.current.auto_switch
        app.auto_var.set(authorized)
        eligible = checked and saved and not app.changing_credentials
        self.auto_check.set_enabled(not busy and bool(authorized or eligible))
        if not eligible:
            subtitle = "先检查连接并保存账号。已联网时也可检查，无需断网。"
        elif authorized:
            subtitle = "托盘运行时也生效。手动暂停后，本次连接不再自动开启。取消勾选不会暂停正在运行的守护。"
        elif app.config.prechecked and not app.config.page_verified:
            subtitle = "在线预检已通过。勾选后立即生效，首次登录前仍会核对站点和表单。"
        else:
            subtitle = "只对当前方案生效。勾选后，如已连接此网络，确认连接稳定后会开启守护。"
        self.auto_check.sub.configure(text=subtitle)
        button, command, variant = self._reconnect_action(app.last_guard_status, from_form=True)
        self.connection_toggle.configure(text=button, command=command, variant=variant,
                                          state="disabled" if busy else "normal")
        self.connection_save.configure(state=state if ready else "disabled")
        if button == "恢复自动重连":
            self.connection_save.pack_forget()
            self.pause_to_edit.pack(side="left")
        else:
            self.pause_to_edit.pack_forget()
            self.connection_save.pack(side="left")
        notice = app.connection_message
        if enabled:
            notice = "自动重连已开启。暂停后可以修改连接设置。"
        elif not checked and not notice:
            notice = "请先绑定要守护的网络。" if not ready else "请先检查连接。无需断网，也可以先保存设置。"
        elif not notice and app.config.prechecked and not app.config.page_verified:
            notice = "开启后，首次需要登录时会自动检查登录表单，匹配后才会提交密码。"
        self.connection_notice.configure(text=notice)

    def _build_settings_page(self, parent):
        app, b = self.app, self.binder
        self._page_header(parent, "代理与设置", "这里的设置适用于所有接入方式和认证方式。")
        proxy = Card(self._section_wrap(parent), b, title="Clash 与系统代理")
        proxy.pack(fill="x")
        ModernCheckbutton(
            proxy.body, b, text="重连时若打不开登录页，允许临时绕过系统代理或关闭 Clash TUN，完成后自动还原",
            subtitle="调整前会加密记录原状态。登录成功、失败或退出时，程序都会优先还原。",
            variable=app.adjust_var,
        ).pack(fill="x", pady=(0, b.px(12)))
        self._surface_label(proxy.body, "Clash 配置文件路径", bold=True).pack(anchor="w")
        self._surface_label(proxy.body, "留空时使用 Clash Verge 的 clash-verge.yaml。", muted=True).pack(anchor="w")
        row = self._surface_frame(proxy.body)
        row.pack(fill="x", pady=(b.px(5), 0))
        ModernButton(row, b, text="恢复默认", variant="ghost", height=34,
                     command=lambda: app.clash_path_var.set("")).pack(side="right")
        ModernButton(row, b, text="选择文件…", variant="secondary", height=34,
                     command=self._browse_clash_yaml).pack(side="right", padx=(0, b.px(5)))
        StyledEntry(row, b, app.clash_path_var, mono=True).pack(side="left", fill="x", expand=True, padx=(0, b.px(8)))

        timing = Card(self._section_wrap(parent), b, title="检测频率与重试策略")
        timing.pack(fill="x")
        for label, variable in (
            ("网络检测间隔（秒，5–300）", app.interval_var),
            ("连续几次检测失败后触发重连（1–10）", app.threshold_var),
            ("单次登录最长等待时间（秒，10–120）", app.auth_timeout_var),
        ):
            entry = self._labeled_entry_pack(timing.body, label, variable, mono=True)
            entry.entry.configure(width=10)
        actions = self._surface_frame(timing.body)
        actions.pack(fill="x", pady=(b.px(5), 0))
        self.settings_save = ModernButton(actions, b, text="保存设置", variant="primary", height=34, command=app.save_settings)
        self.settings_save.pack(side="left", padx=(0, b.px(8)))
        self._surface_label(actions, variable=app.settings_status, muted=True, wrap=350).pack(side="left", fill="x")

    def _browse_clash_yaml(self):
        selected = filedialog.askopenfilename(
            parent=self.root,
            title="选择 Clash / Mihomo 配置文件",
            filetypes=[("YAML 配置", "*.yaml *.yml"), ("所有文件", "*.*")],
        )
        if selected:
            self.app.clash_path_var.set(selected)

    # ------------------------------------------------------------------
    # Page 4: Reports & Logs
    # ------------------------------------------------------------------
    def _build_reports_page(self, parent):
        b = self.binder
        self._page_header(parent, "诊断与日志", "无需断网即可演练重连流程。真实网络的检查结果见下方报告。")

        simulation = Card(self._section_wrap(parent, bottom=10), b, pad_x=16, pad_y=12)
        simulation.pack(fill="x")
        self.simulate_button = ModernButton(simulation.body, b, text="模拟重连", variant="primary", height=33,
                                             command=self.app.run_simulation)
        self.simulate_button.pack(side="right", padx=(b.px(10), 0))
        explanation = self._surface_frame(simulation.body)
        explanation.pack(side="left", fill="x", expand=True)
        self._surface_label(explanation, "本机演练 · 不测试真实账号", bold=True).pack(anchor="w")
        self._surface_label(explanation, variable=self.app.simulation_status, muted=True, wrap=365).pack(anchor="w")

        # Top Action Card
        w1 = self._section_wrap(parent)
        c1 = Card(w1, b, pad_x=16, pad_y=12)
        c1.pack(fill="x")
        bar = tk.Frame(c1.body, bd=0, highlightthickness=0)
        bar.pack(fill="x")
        b.register(lambda p: bar.configure(bg=p.surface))

        ModernButton(bar, b, text="刷新列表", icon="refresh", variant="secondary", height=32, command=self.refresh_reports_list).pack(side="left", padx=(0, b.px(8)))
        ModernButton(bar, b, text="打开诊断报告目录", icon="folder", variant="secondary", height=32, command=self.app.open_reports).pack(side="left", padx=(0, b.px(8)))
        ModernButton(bar, b, text="打开日志目录", icon="folder", variant="secondary", height=32, command=self.app.open_logs).pack(side="left", padx=(0, b.px(8)))
        ModernButton(bar, b, text="暂停并手动登录", variant="secondary", height=32, command=self.app.manual).pack(side="left")

        # Reports Browser + Detail Viewer
        w2 = self._section_wrap(parent)
        split = tk.Frame(w2, bd=0, highlightthickness=0)
        split.pack(fill="x")
        split.columnconfigure(0, weight=2, uniform="rep")
        split.columnconfigure(1, weight=3, uniform="rep")
        b.register(lambda p: split.configure(bg=p.bg))

        list_card = Card(split, b, title="检查报告列表")
        list_card.grid(row=0, column=0, sticky="nsew", padx=(0, b.px(8)))
        self.reports_list_box = tk.Frame(list_card.body, bd=0, highlightthickness=0)
        self.reports_list_box.pack(fill="both", expand=True)
        b.register(lambda p: self.reports_list_box.configure(bg=p.surface))

        detail_card = Card(split, b, title="报告详情")
        detail_card.grid(row=0, column=1, sticky="nsew", padx=(b.px(8), 0))
        self.report_detail_box = tk.Frame(detail_card.body, bd=0, highlightthickness=0)
        self.report_detail_box.pack(fill="both", expand=True)
        b.register(lambda p: self.report_detail_box.configure(bg=p.surface))

        # Full Activity History Card
        w3 = self._section_wrap(parent, bottom=24)
        hist_card = Card(w3, b, title="本次运行状态记录")
        hist_card.pack(fill="x")
        self.full_timeline_box = tk.Frame(hist_card.body, bd=0, highlightthickness=0)
        self.full_timeline_box.pack(fill="x")
        b.register(lambda p: self.full_timeline_box.configure(bg=p.surface))

    def refresh_reports_list(self):
        b = self.binder
        for child in self.reports_list_box.winfo_children():
            child.destroy()
        self.report_list_widgets.clear()
        directory = self.app.reports.directory
        try:
            paths = sorted((path for path in directory.glob("*inspection-*.json")
                            if path.is_file() and path.name.startswith(("inspection-", "srun-inspection-"))),
                           key=lambda path: path.name.split("inspection-", 1)[1], reverse=True)[:12]
        except OSError:
            paths = []
        self.report_items = paths
        if not paths:
            lbl = tk.Label(
                self.reports_list_box,
                text="暂无检查报告。可以在“连接与认证”中检查登录页。",
                font=ui_font(8),
                anchor="w",
                justify="left",
                wraplength=b.px(210),
            )
            lbl.pack(anchor="w", pady=b.px(6))
            lbl.configure(bg=b.palette.surface, fg=b.palette.text_muted)
            self.selected_report_path = None
            self._render_report_detail(None)
            return

        if self.selected_report_path not in paths:
            self.selected_report_path = paths[0]

        for path in paths:
            try:
                data = _read_report(path)
            except (OSError, ValueError):
                data = {}
            label_text, tone = report_conclusion(_report_code(data))
            meta_txt = format_local_timestamp(data.get("created_utc"))

            row = tk.Frame(self.reports_list_box, bd=0, highlightthickness=1, cursor="hand2")
            row.pack(fill="x", pady=b.px(3))
            inner = tk.Frame(row, bd=0, highlightthickness=0, cursor="hand2")
            inner.pack(fill="x", padx=b.px(10), pady=b.px(8))
            t_lbl = tk.Label(inner, text=label_text, font=ui_font(9, "bold"), anchor="w", cursor="hand2")
            t_lbl.pack(anchor="w")
            m_lbl = tk.Label(inner, text=meta_txt, font=ui_font(8), anchor="w", cursor="hand2")
            m_lbl.pack(anchor="w", pady=(b.px(2), 0))

            for w in (row, inner, t_lbl, m_lbl):
                w.bind("<Button-1>", lambda _e, target=path: self._select_report(target))
            self.report_list_widgets.append(
                {"path": path, "row": row, "inner": inner, "title": t_lbl, "meta": m_lbl, "tone": tone}
            )
        self._highlight_selected_report()
        self._render_report_detail(self.selected_report_path)

    def _select_report(self, path):
        self.selected_report_path = path
        self._highlight_selected_report()
        self._render_report_detail(path)

    def _highlight_selected_report(self):
        p = self.binder.palette
        for item in self.report_list_widgets:
            selected = item["path"] == self.selected_report_path
            bg = p.accent_soft if selected else p.surface_alt
            border = p.accent if selected else p.border
            accent, _, _, _ = tone_colors(p, item["tone"])
            item["row"].configure(bg=bg, highlightbackground=border, highlightcolor=border)
            item["inner"].configure(bg=bg)
            item["title"].configure(bg=bg, fg=accent if not selected else p.accent_text)
            item["meta"].configure(bg=bg, fg=p.text_muted)

    def _render_report_detail(self, path):
        b, box = self.binder, self.report_detail_box
        p = b.palette
        for child in box.winfo_children():
            child.destroy()

        def line(parent, text, *, bold=False, muted=False, surface=None, pad=2):
            tk.Label(parent, text=text, font=ui_font(8, "bold" if bold else "normal"), justify="left", anchor="w",
                     wraplength=b.px(268), bg=surface or p.surface, fg=p.text_muted if muted else p.text
                     ).pack(anchor="w", pady=b.px(pad), fill="x")

        if not path:
            line(box, "选择左侧报告查看详情。", muted=True)
            return
        try:
            data = _read_report(path)
        except (OSError, ValueError):
            line(box, "无法读取所选报告。", muted=True)
            return

        outcome = _report_code(data)
        detail = data.get("detail")
        source = data.get("entry_source")
        entry_source = ("由系统联网检测重定向发现" if source == "network_redirect" else
                        "由深澜官方入口获取" if source == "srun_entry" or
                        data.get("check") == "wired_srun_page_without_submission" else "未记录")
        duration = data.get("duration_seconds")
        submitted = data.get("credentials_submitted")
        for label, value in (
            ("检查结论", report_conclusion(outcome)[0]),
            ("附加说明", report_explanation(detail if isinstance(detail, str) and detail else outcome)),
            ("入口来源", entry_source),
            ("检查时间", format_local_timestamp(data.get("created_utc"))),
            ("耗时", f"{duration} 秒" if type(duration) in (int, float) and 0 <= duration <= 86400 else "未记录"),
            ("安全确认", "未提交账号密码" if submitted is False else "报告未确认"),
        ):
            line(box, f"{label}：{value}", bold=label == "检查结论")

        frames = sanitize_structure(data.get("structure"))
        if not frames:
            line(box, "本次检查未记录登录表单结构。", muted=True, pad=7)
            return
        for frame in frames:
            group = tk.Frame(box, bg=p.surface_alt, highlightbackground=p.border, highlightthickness=1,
                             padx=b.px(8), pady=b.px(6))
            group.pack(fill="x", pady=(b.px(8), 0))
            label = {"main": "主页面", "iframe": "内嵌页面", "popup": "弹出的登录窗口"}[frame["frame_kind"]]
            matched = frame["auth_path_matches"] or any(
                button["form_auth_path_matches"] for button in frame["visible_buttons"])
            line(group, f"{label} · {'登录路径匹配 ✓' if matched else '未匹配登录路径'}",
                 bold=True, surface=p.surface_alt)
            for name, label in (("username", "账号输入框"), ("password", "密码输入框"), ("submit", "登录按钮")):
                rule = frame["rule_matches"][name]
                detail = "定位规则无法使用" if rule["selector_error"] else f"找到 {rule['usable']} 个可用"
                line(group, f"{label}：{detail}", surface=p.surface_alt)
            if frame["frame_path"]:
                line(group, f"页面路径 {frame['frame_path']}", muted=True, surface=p.surface_alt)
            if frame["controls_truncated"] or any(rule["scan_truncated"] for rule in frame["rule_matches"].values()):
                line(group, "报告仅保留部分表单控件。", muted=True, surface=p.surface_alt)

    # ------------------------------------------------------------------
    # Helpers & Live State Updates
    # ------------------------------------------------------------------
    def _labeled_entry(self, parent, label: str, var: tk.StringVar, *, row: int, col: int,
                       mono: bool = False, show: str = "", password_toggle: bool = False, padx=(0, 0)):
        b = self.binder
        cell = tk.Frame(parent, bd=0, highlightthickness=0)
        cell.grid(row=row, column=col, sticky="ew", padx=padx)
        lbl = tk.Label(cell, text=label, font=ui_font(9, "bold"), anchor="w")
        lbl.pack(anchor="w", pady=(0, b.px(4)))
        entry = StyledEntry(cell, b, var, show=show, mono=mono, password_toggle=password_toggle)
        entry.pack(fill="x")
        b.register(lambda p: (cell.configure(bg=p.surface), lbl.configure(bg=p.surface, fg=p.text)))
        return entry

    def _labeled_entry_pack(self, parent, label: str, var: tk.StringVar, *, mono: bool = False, pady_bottom: int = 10):
        b = self.binder
        box = tk.Frame(parent, bd=0, highlightthickness=0)
        box.pack(fill="x", pady=(0, b.px(pady_bottom)))
        lbl = tk.Label(box, text=label, font=ui_font(9, "bold"), anchor="w")
        lbl.pack(anchor="w", pady=(0, b.px(4)))
        entry = StyledEntry(box, b, var, mono=mono)
        entry.pack(fill="x")
        b.register(lambda p: (box.configure(bg=p.surface), lbl.configure(bg=p.surface, fg=p.text)))
        return entry

    def update_guard_status(self, status):
        self._refresh_hero_tone(status)
        self._refresh_step_cards()
        self._refresh_timeline()
        self.refresh_connection()

    def _reconnect_action(self, status, *, from_form=False):
        app = self.app
        if not from_form and app.auto_switch.pending and not app.active_enabled:
            return "本次暂不开启", app.pause, "secondary"
        if app.active_enabled:
            if not from_form and status and status.state == State.WRONG_NETWORK and app.discovery and app.discovery.choices:
                return "暂停并选择网络", self._pause_and_choose, "secondary"
            if status and status.state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT):
                return "恢复自动重连", app.resume, "primary"
            return "暂停自动重连", app.pause, "secondary"
        if not from_form and app.discovery and not app.invalid_config:
            suggested = app.discovery.suggestion(app.profiles)
            if suggested:
                return ("切换到已存方案" if app.profiles.find(suggested.binding) else "使用推荐网络",
                        lambda: app.bind_network(suggested), "primary")
            if app.discovery.choices and not app.discovery.match(app.profiles.binding):
                return "选择网络", lambda: self.open_connection_step(0), "primary"
        if not app.profiles.binding.ready(app.profiles.access):
            return "去绑定网络", lambda: self.open_connection_step(0), "primary"
        if not app.form_ready:
            return "去检查连接", lambda: self.open_connection_step(1), "primary"
        if from_form:
            return "保存并开启自动重连", lambda: app.save_connection(enable=True), "primary"
        if not app.saved_username or app.changing_credentials:
            return "去填写账号", lambda: self.open_connection_step(2), "primary"
        return "开启自动重连", app.resume, "primary"

    def _pause_and_choose(self):
        if self.app.pause():
            self.open_connection_step(0)

    def _refresh_hero_tone(self, status):
        app = self.app
        auth = AUTH_LABELS[app.profiles.authentication]
        state = status.state if status else State.PAUSED
        reason = status.reason if status else ""
        attention = state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT)
        needs_details = state in (State.RESTORE_PENDING, State.PROXY_FAULT) or reason in (
            "physical_route_not_confirmed", "manual_proxy_change_preserved")
        alert = (state, reason) if needs_details else None
        if alert and alert != self._details_attention:
            self.set_details_open(True)
        self._details_attention = alert

        if app.invalid_config:
            title, badge, short, tone = "保存的配置无法读取", "需要处理", "检查设置", "danger"
            detail = REASONS["invalid_saved_configuration"]
        elif state == State.RESTORE_PENDING or (attention and app.active_enabled):
            title, badge, short, tone = LABELS[state], "需要处理", "需要处理", "danger"
            detail = REASONS.get(reason, "请查看诊断与日志。")
            if reason == "captcha":
                title = "需要处理：网页要求验证码"
        elif not app.active_enabled:
            title, badge, short, tone = LABELS[State.PAUSED], "已暂停", "已暂停", "neutral"
            suggested = app.discovery.suggestion(app.profiles) if app.discovery else None
            if suggested:
                known = app.profiles.find(suggested.binding)
                title = f"发现已保存的网络：{known.title}" if known else f"发现网络：{suggested.binding.title}"
                detail = (f"可直接载入{AUTH_LABELS[known.authentication]}设置。切换后仍保持暂停。" if known else
                          "确认后保存为独立方案，再选择认证方式。不会自动登录。")
                if suggested.access == "wired" and not known and app.profiles.binding.guid == suggested.binding.guid:
                    detail = "同一网口的网关已变化。确认后将新建方案，不会覆盖原来的账号和设置。"
                elif len(app.discovery.choices) > 1 and suggested.binding.detail:
                    detail = f"{suggested.binding.detail} · {detail}"
            elif app.discovery and app.discovery.choices and not app.discovery.match(app.profiles.binding):
                title, detail = "发现多个可用网络", "请选择要守护的网络，已有方案不会被覆盖。"
            elif not app.profiles.binding.ready(app.profiles.access):
                detail = "先绑定要守护的网线或 Wi-Fi。已联网也可以设置。"
            elif not app.form_ready:
                detail = "选择认证方式并检查连接，无需断网或退出账号。"
            elif not app.saved_username or app.changing_credentials:
                detail = "连接检查已通过。填写账号密码后即可开启自动重连。"
            elif app.config.prechecked and not app.config.page_verified:
                detail = "可以开启自动重连，首次登录前会自动核对表单。"
            else:
                detail = "可随时开启自动重连。"
        elif state == State.ONLINE:
            title, badge, short, tone = "网络正常，自动重连已开启", "守护中", "在线", "success"
            detail = ("预检通过。首次需要登录时会自动核对表单，匹配后才会提交密码。"
                      if app.config.prechecked and not app.config.page_verified else
                      "连接断开后，程序会自动检查并尝试重新登录。")
        else:
            title = "正在检测网络连通性" if state == State.PAUSED else LABELS[state]
            badge, short, tone = "正在处理", "检测中", "warning"
            detail = REASONS.get(reason, "自动重连已开启。")

        if not attention and app.auto_notice:
            detail = app.auto_notice
        elif not attention and app.auto_switch.pending:
            choice, _ = app.auto_switch.pending
            target = app.profiles.find(choice.binding)
            if target and target.auto_switch:
                title = f"即将开启守护：{target.title}"
                badge, short, tone = "确认中", "确认中", "warning"
                detail = "正在确认网络，连接稳定后将自动使用已授权的方案。"
        elif (not attention and not app.active_enabled and app.profiles.current.auto_switch
              and app.profiles.binding.key in app.auto_switch.held and app.discovery and app.discovery.match(app.profiles.binding)):
            detail = "本次连接已暂停。可手动开启，或等下次接入时自动开启守护。"
        app.status_var.set(title)
        app.detail_var.set(detail)
        self.hero_pill.set(badge, tone)
        access = "有线" if app.profiles.access == "wired" else "Wi-Fi"
        self.side_status_pill.set(f"{short} · {access}" if app.profiles.current.bound else short, tone)
        suffix = f" · 已连续检测失败 {status.failures} 次" if status and (
            status.failures > 0 or state == State.BACKOFF) else ""
        self.hero_meta_lbl.configure(text=f"当前方案：{app.profiles.current.title} · {auth}{suffix}"
                                     if app.profiles.current.bound else "尚未选择网络")
        button, command, variant = self._reconnect_action(status)
        self.hero_manual_btn.configure(text="暂停并手动登录" if app.active_enabled else "手动打开登录页")
        self.hero_toggle_btn.configure(text=button, command=command, variant=variant,
                                       state="disabled" if app.connection_busy else "normal")

    def _refresh_step_cards(self):
        app, p = self.app, self.binder.palette
        binding, access = app.profiles.binding, app.profiles.access
        auth = AUTH_LABELS[app.profiles.authentication]
        network_ready = binding.ready(access)
        auth_ready = app.form_ready
        auth_status = "待检查连接"
        if auth_ready:
            auth_status = "已就绪"
            if app.config.prechecked:
                auth_status = "待复查外网" if app.config.page_verified else "预检通过"
        network_name = app.profiles.current.title
        steps = (
            (f"已绑定：{network_name}" if network_ready else "待绑定网络", network_ready),
            (f"{auth}（{auth_status}）", auth_ready),
            (f"已保存账号：{app.saved_username}" if app.saved_username else "待填写账号密码", bool(app.saved_username)),
        )
        for item, (value, ready) in zip(self.step_cards, steps):
            accent, _, border, _ = tone_colors(p, "success" if ready else "neutral")
            color = border if ready else p.border
            item["card"].configure(bg=p.surface, highlightbackground=color, highlightcolor=p.accent)
            for key in ("inner", "hdr"):
                item[key].configure(bg=p.surface)
            item["title"].configure(bg=p.surface, fg=p.text)
            item["dot"].configure(bg=p.surface, fg=accent)
            item["value"].configure(text=value, bg=p.surface, fg=p.text_secondary)
            item["link"].configure(text="查看 ›" if ready else "去设置 ›", bg=p.surface, fg=p.accent_text)

    def _refresh_timeline(self):
        events = list(reversed(self.app.history[-8:]))
        self._render_timeline_into(self.overview_timeline_box, events[:5])
        self._render_timeline_into(self.full_timeline_box, list(reversed(self.app.history[-25:])))

    def _render_timeline_into(self, container, items):
        b = self.binder
        p = b.palette
        for child in container.winfo_children():
            child.destroy()
        if not items:
            lbl = tk.Label(container, text="暂无状态变更记录。", font=ui_font(8), anchor="w")
            lbl.pack(anchor="w", pady=b.px(4))
            lbl.configure(bg=p.surface, fg=p.text_muted)
            return
        for ts, state, reason_text in items:
            row = tk.Frame(container, bd=0, highlightthickness=0)
            row.pack(fill="x", pady=b.px(3))
            if state == State.ONLINE:
                tone = "success"
            elif state == State.PAUSED:
                tone = "neutral"
            elif state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT):
                tone = "danger"
            else:
                tone = "warning"
            dot_color, _, _, _ = tone_colors(p, tone)
            time_str = datetime.fromtimestamp(ts).strftime("%m-%d %H:%M:%S")
            dot = tk.Label(row, text="●", font=ui_font(8), bg=p.surface, fg=dot_color)
            dot.pack(side="left", padx=(0, b.px(8)))
            tm = tk.Label(row, text=time_str, font=ui_font(8, mono=True), bg=p.surface, fg=p.text_muted)
            tm.pack(side="left", padx=(0, b.px(10)))
            title = tk.Label(row, text=LABELS[state], font=ui_font(8, "bold"), bg=p.surface, fg=p.text)
            title.pack(side="left", padx=(0, b.px(8)))
            if reason_text:
                rs = tk.Label(row, text=reason_text, font=ui_font(8), bg=p.surface, fg=p.text_secondary, anchor="w", justify="left", wraplength=b.px(265))
                rs.pack(side="left", fill="x", expand=True)
            row.configure(bg=p.surface)

    def update_telemetry(self, cfg, snapshot, sys_proxy, clash_state, pending_recovery):
        wired = self.app.profiles.access == "wired"
        connected = snapshot.connected and cfg.target(snapshot)
        access = "有线" if wired else "Wi-Fi"
        route_ok = bool(snapshot.index and snapshot.route_index == snapshot.index)
        network = snapshot.alias if wired else snapshot.ssid
        self.set_kv("net_ssid", ACCESS_LABELS[self.app.profiles.access])
        self.set_kv("net_adapter", snapshot.alias or cfg.interface_alias or "未绑定")
        self.set_kv("net_ipv4", snapshot.ipv4 or "未获取", "success" if snapshot.ipv4 else "neutral")
        self.set_kv("net_gateway", snapshot.gateway or "未获取")
        self.set_kv("net_route", "已确认直连" if route_ok else "未确认", "success" if route_ok else "warning")
        self.set_kv("probe_summary", f"{len(cfg.probes)} 条规则（含 HTTPS）", "success" if cfg.probes_verified else "neutral")

        self.set_kv("sys_proxy", "读不到状态" if sys_proxy is None else "已开启" if sys_proxy.active else "未启用")
        clash = bool(clash_state and clash_state.available)
        self.set_kv("clash_ctrl", "已连接" if clash else "未连接", "success" if clash else "neutral")
        self.set_kv("clash_tun", ("已开启" if clash_state.tun_enabled else "已关闭") if clash else "未知")
        self.set_kv("journal_state", "尚待还原" if pending_recovery else "无需还原",
                    "danger" if pending_recovery else "success")
        self.set_kv("adjust_policy", "允许按需临时调整" if cfg.allow_proxy_adjustment else "保持代理设置")

        online = f"{network or access}已连接" if connected else f"{access}未连接到绑定网络"
        status = self.app.last_guard_status
        if pending_recovery:
            proxy = "临时代理待还原"
        elif status and status.state == State.PROXY_FAULT:
            proxy = "Clash 代理通道异常"
        elif clash:
            proxy = "Clash 已连接 · 登录页直连已确认" if route_ok else "Clash 已连接"
        else:
            proxy = "Clash 未连接"
        self.details_summary.configure(text=f"{online} · {proxy}")
