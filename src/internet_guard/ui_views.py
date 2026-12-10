"""Structured workspace pages for Portal Relink DesktopApp."""
from __future__ import annotations

import json
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, ttk
from urllib.parse import urlsplit

from . import __version__
from .models import AuthCode, LABELS, State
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
    AuthCode.READY.value: ("控件就绪（未提交）", "success"),
    "session_active": ("门户会话仍有效", "warning"),
    "login_unconfirmed": ("登录结果未确认", "danger"),
    AuthCode.PAGE_CHANGED.value: ("未匹配登录表单", "warning"),
    AuthCode.CAPTCHA.value: ("需要验证码", "warning"),
    AuthCode.CREDENTIAL_ERROR.value: ("网页提示账号或密码错误", "danger"),
    AuthCode.ACCOUNT_RESTRICTED.value: ("账号受限或欠费", "danger"),
    AuthCode.UNREACHABLE.value: ("页面不可达", "danger"),
    AuthCode.CANCELLED.value: ("流程取消或已联网", "neutral"),
    "authenticated": ("有线门户已认证", "success"),
    "login_required": ("有线门户待登录", "warning"),
    "captcha_required": ("有线门户要求验证码", "warning"),
    "unrecognized_page": ("未识别有线门户页", "warning"),
    "wired_route_not_confirmed": ("有线路由未确认", "danger"),
    "portal_unavailable": ("有线门户不可达", "danger"),
    "timeout": ("检查超时", "danger"),
    "inspection_error": ("本地检查异常", "danger"),
    "settings_changed": ("设置变更已丢弃", "warning"),
    "restore_pending": ("代理恢复待处理", "danger"),
    "configuration_save_failed": ("结果保存失败", "danger"),
}

_DETAIL_LABELS = {
    "navigation_away": "网页跳离了可信认证站点",
    "already_online": "当前已经联网，未打开认证页",
    "network_identity_not_confirmed": "目标网络或 IP 未确认",
    "physical_route_not_confirmed": "直连物理路由未确认（可能受 VPN/TUN 影响）",
    "fresh_entry_unavailable": "未获取到本次新鲜认证跳转",
    "untrusted_entry": "入口跳转到非可信站点",
    "network_changed": "检查期间网络发生变化",
}

_USE_SAVED_ACCOUNT = "使用已保存的账号"
_CHANGE_WIRED_ACCOUNT = "更换账号或密码"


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
        self.timeline_rows: list[dict] = []
        self.report_items: list = []
        self.selected_report_path = None
        self.report_list_widgets: list[dict] = []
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
            ("overview", "概览监控", "dashboard"),
            ("wired", "有线校园网", "proxy"),
            ("portal", "门户与校准", "portal"),
            ("security", "凭据与代理", "key"),
            ("reports", "报告与日志", "reports"),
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
            text="纯本地运行 · 无模型依赖",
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
        self._build_wired_page(self.pages["wired"].content)
        self._build_portal_page(self.pages["portal"].content)
        self._build_security_page(self.pages["security"].content)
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

    def _on_theme(self, p: ThemePalette):
        self.theme_btn.configure(
            text="浅色" if p.is_dark else "深色",
            icon="sun" if p.is_dark else "moon",
        )
        self._refresh_step_cards()
        self._refresh_timeline()
        self._refresh_hero_tone(self.app.last_guard_status)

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
            self.app.request_telemetry_refresh()
        elif key == "wired":
            self.refresh_wired_controls()

    def active_scroller(self) -> ScrollableFrame | None:
        return self.pages.get(self.active_page)

    def _page_header(self, parent, title: str, subtitle: str, top_pad: int = 18, bottom_pad: int = 12):
        b = self.binder
        wrap = tk.Frame(parent, bd=0, highlightthickness=0)
        wrap.pack(fill="x", padx=b.px(24), pady=(b.px(top_pad), b.px(bottom_pad)))
        t_lbl = tk.Label(wrap, text=title, font=ui_font(16, "bold"), anchor="w")
        t_lbl.pack(anchor="w")
        s_lbl = tk.Label(wrap, text=subtitle, font=ui_font(9), anchor="w", wraplength=b.px(660), justify="left")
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
        self._page_header(parent, "网络守护概览", "查看实时连接状态、校准就绪进度与 Clash 代理恢复安全状态。", top_pad=16, bottom_pad=10)

        # Hero Status Card
        hero_wrap = self._section_wrap(parent, bottom=11)
        self.hero_card = Card(hero_wrap, b, pad_x=18, pad_y=15)
        self.hero_card.pack(fill="x")

        top_row = tk.Frame(self.hero_card.body, bd=0, highlightthickness=0)
        top_row.pack(fill="x")
        self._hero_top_row = top_row

        left = tk.Frame(top_row, bd=0, highlightthickness=0)
        left.pack(side="left", fill="both", expand=True, padx=(0, b.px(16)))
        self._hero_left = left

        badge_row = tk.Frame(left, bd=0, highlightthickness=0)
        badge_row.pack(anchor="w", pady=(0, b.px(6)))
        self._hero_badge_row = badge_row

        right = tk.Frame(top_row, bd=0, highlightthickness=0)
        right.pack(side="right", anchor="ne")
        self._hero_right = right

        b.register(self._apply_hero_containers)

        self.hero_pill = StatusPill(badge_row, b, "正在初始化", "neutral")
        self.hero_pill.pack(side="left", padx=(0, b.px(10)))
        self.hero_meta_lbl = tk.Label(badge_row, text="自动认证默认关闭", font=ui_font(8), anchor="w")
        self.hero_meta_lbl.pack(side="left")

        self.hero_title_lbl = tk.Label(
            left, textvariable=self.app.status_var, font=ui_font(15, "bold"), anchor="w", justify="left",
        )
        self.hero_title_lbl.pack(anchor="w")
        self.hero_detail_lbl = tk.Label(
            left, textvariable=self.app.detail_var, font=ui_font(9), anchor="w", justify="left", wraplength=b.px(430),
        )
        self.hero_detail_lbl.pack(anchor="w", pady=(b.px(5), 0))

        self.hero_toggle_btn = ModernButton(
            right, b, text="启用 / 恢复守护", icon="shield", variant="primary", height=36, bold=True, command=self.app.resume,
        )
        self.hero_toggle_btn.pack(fill="x", pady=(0, b.px(8)))

        btn_sub = tk.Frame(right, bd=0, highlightthickness=0)
        btn_sub.pack(fill="x")
        self._hero_btn_sub = btn_sub
        b.register(lambda p: btn_sub.configure(bg=p.surface))
        self.hero_manual_btn = ModernButton(
            btn_sub, b, text="人工登录", variant="secondary", height=31, command=self.app.manual,
        )
        self.hero_manual_btn.pack(side="left", padx=(0, b.px(6)))
        self.hero_refresh_btn = ModernButton(
            btn_sub, b, text="刷新状态", icon="refresh", variant="secondary", height=31, command=self.app.request_telemetry_refresh,
        )
        self.hero_refresh_btn.pack(side="left")

        b.register(self._apply_hero_theme)

        # 3-Step Readiness Strip
        steps_wrap = self._section_wrap(parent, bottom=11)
        steps_grid = tk.Frame(steps_wrap, bd=0, highlightthickness=0)
        steps_grid.pack(fill="x")
        b.register(lambda p: steps_grid.configure(bg=p.bg))

        step_defs = [
            ("1. 目标网络绑定", "portal"),
            ("2. 页面与探测校准", "portal"),
            ("3. 凭据与代理策略", "security"),
        ]
        for idx, (title, target_page) in enumerate(step_defs):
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

            for w in (card, inner, hdr, title_lbl, dot, val_lbl):
                w.bind("<Button-1>", lambda _e, page=target_page: self.switch_page(
                    "wired" if self.app.active_mode == "wired" else page))
            self.step_cards.append(
                {"card": card, "inner": inner, "hdr": hdr, "title": title_lbl, "wifi_title": title,
                 "dot": dot, "value": val_lbl, "tone": "neutral"}
            )

        # 2-Column Live Telemetry Grid
        grid_wrap = self._section_wrap(parent, bottom=11)
        grid = tk.Frame(grid_wrap, bd=0, highlightthickness=0)
        grid.pack(fill="x")
        grid.columnconfigure(0, weight=1, uniform="telemetry")
        grid.columnconfigure(1, weight=1, uniform="telemetry")
        b.register(lambda p: grid.configure(bg=p.bg))

        net_card = Card(grid, b, title="本机网络快照", subtitle="绑定网卡与物理直连路由")
        net_card.grid(row=0, column=0, sticky="nsew", padx=(0, b.px(8)))
        self._add_kv_rows(net_card.body, [
            ("net_ssid", "目标网络"),
            ("net_adapter", "网卡接口"),
            ("net_ipv4", "IPv4 地址"),
            ("net_gateway", "默认网关"),
            ("net_route", "物理直连路由"),
            ("net_eth", "有线网卡状态"),
        ])

        proxy_card = Card(grid, b, title="Clash 与代理恢复", subtitle="调整前先加密写日志，优先恢复原状")
        proxy_card.grid(row=0, column=1, sticky="nsew", padx=(b.px(8), 0))
        self._add_kv_rows(proxy_card.body, [
            ("sys_proxy", "系统代理 (WinINet)"),
            ("clash_ctrl", "Clash 本地控制"),
            ("clash_tun", "Clash TUN 模式"),
            ("journal_state", "加密恢复记录"),
            ("adjust_policy", "临时代理调整"),
            ("probe_summary", "探测策略"),
        ])

        # Timeline & Quick Links Card
        hist_wrap = self._section_wrap(parent, bottom=16)
        hist_card = Card(hist_wrap, b, title="最近状态动态", subtitle="仅保留状态机标签与脱敏原因，不记录敏感数据", pad_x=18, pad_y=14)
        hist_card.pack(fill="x")

        quick_row = hist_card.header_right
        ModernButton(quick_row, b, text="打开日志", variant="ghost", height=28, font_size=8, command=self.app.open_logs).pack(side="left", padx=(0, b.px(4)))
        ModernButton(quick_row, b, text="检查报告", variant="ghost", height=28, font_size=8, command=self.app.open_reports).pack(side="left")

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
    def _build_wired_page(self, parent):
        b = self.binder
        self._page_header(parent, "有线校园网", "电子科技大学 · 清水河校区")

        connection = Card(self._section_wrap(parent), b, title="网络与门户")
        connection.pack(fill="x")
        self.wired_status_pill = StatusPill(connection.header_right, b, "未启用", "neutral", font_size=8)
        self.wired_status_pill.pack(anchor="e")
        check_label = tk.Label(connection.body, textvariable=self.app.wired_check_var, font=ui_font(9),
                               anchor="w", justify="left", wraplength=b.px(480))
        check_label.pack(fill="x", pady=(0, b.px(10)))
        b.register(lambda p: check_label.configure(bg=p.surface, fg=p.text_secondary))
        self.wired_bind_btn = ModernButton(connection.body, b, text="检查并绑定", icon="refresh",
                                            variant="secondary", command=self.app.check_wired)
        self.wired_bind_btn.pack(anchor="w")

        account = Card(self._section_wrap(parent, bottom=22), b, title="校园网账号",
                       subtitle="使用统一身份认证账号，凭据保存在本机 Windows 凭据管理器。")
        account.pack(fill="x")
        self.wired_saved_account = tk.Frame(account.body, bd=0, highlightthickness=0)
        self.wired_account_label = tk.Label(self.wired_saved_account, font=ui_font(9), anchor="w", justify="left")
        self.wired_account_label.pack(fill="x", pady=(0, b.px(6)))
        self.wired_account_picker = ttk.Combobox(self.wired_saved_account, state="readonly",
                                                values=(_USE_SAVED_ACCOUNT, _CHANGE_WIRED_ACCOUNT),
                                                width=22, font=ui_font(9), style="Wired.TCombobox")
        self.wired_account_picker.pack(anchor="w")
        self.wired_account_picker.bind("<<ComboboxSelected>>", self._select_wired_account)
        b.register(self._apply_wired_account_theme)

        inputs = tk.Frame(account.body, bd=0, highlightthickness=0)
        self.wired_inputs = inputs
        inputs.columnconfigure(0, weight=1, uniform="wired-credentials")
        inputs.columnconfigure(1, weight=1, uniform="wired-credentials")
        b.register(lambda p: inputs.configure(bg=p.surface))
        for index, (label, variable, mask) in enumerate((
            ("账号", self.app.wired_username, ""), ("密码", self.app.wired_password, "●"),
        )):
            pad = (0, b.px(10)) if index == 0 else (0, 0)
            field_label = tk.Label(inputs, text=label, font=ui_font(9, "bold"), anchor="w")
            field_label.grid(row=0, column=index, sticky="w", padx=pad, pady=(0, b.px(4)))
            b.register(lambda p, label=field_label: label.configure(bg=p.surface, fg=p.text))
            field = StyledEntry(inputs, b, variable, show=mask)
            field.grid(row=1, column=index, sticky="ew", padx=pad)
            if index == 0:
                self.wired_username_entry = field.entry
            else:
                self.wired_password_entry = field.entry
        self.wired_password_entry.bind("<Return>", lambda _e: self.wired_start_btn.invoke())

        actions = tk.Frame(account.body, bd=0, highlightthickness=0)
        actions.pack(fill="x")
        self.wired_actions = actions
        b.register(lambda p: actions.configure(bg=p.surface))
        self.wired_start_btn = ModernButton(actions, b, text="保存账号并启用", icon="shield",
                                             variant="primary", command=self.app.resume_wired)
        self.wired_start_btn.pack(side="left", padx=(0, b.px(8)))
        self.wired_pause_btn = ModernButton(actions, b, text="暂停守护", variant="secondary", command=self.app.pause)
        self.wired_pause_btn.pack(side="left")
        state_label = tk.Label(account.body, textvariable=self.app.wired_state_var, font=ui_font(9),
                               anchor="w", justify="left", wraplength=b.px(480))
        state_label.pack(fill="x", pady=(b.px(10), 0))
        b.register(lambda p: state_label.configure(bg=p.surface, fg=p.text_secondary))
        self.refresh_wired_controls()

    def _apply_wired_account_theme(self, palette):
        self.wired_saved_account.configure(bg=palette.surface)
        self.wired_account_label.configure(bg=palette.surface, fg=palette.text)
        self.app.ttk_style.configure("Wired.TCombobox", padding=self.binder.px(5),
                                     foreground=palette.text, arrowcolor=palette.text,
                                     background=palette.surface_alt)
        self.app.ttk_style.map("Wired.TCombobox", fieldbackground=[("readonly", palette.input_bg)])

    def _select_wired_account(self, _event):
        changing = self.wired_account_picker.get() == _CHANGE_WIRED_ACCOUNT
        self.app.change_wired_credentials(changing)
        if self.app.wired_changing_credentials:
            self.wired_password_entry.focus_set()

    def refresh_wired_controls(self):
        app = self.app
        bound = app.wired_binding is not None
        running = app.wired_enabled
        status = app.last_guard_status if running else None
        needs_action = status is not None and status.state in (
            State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT)
        checking = app._wired_checking or app._switching
        saved = app.wired_saved_username
        editing = app.wired_changing_credentials or not saved
        if saved:
            if not self.wired_saved_account.winfo_manager():
                self.wired_saved_account.pack(fill="x", pady=(0, self.binder.px(12)), before=self.wired_actions)
            self.wired_account_label.configure(text=f"当前账号：{saved} · 密码已保存")
            self.wired_account_picker.set(_CHANGE_WIRED_ACCOUNT if editing else _USE_SAVED_ACCOUNT)
            self.wired_account_picker.configure(state="disabled" if checking else "readonly")
        else:
            self.wired_saved_account.pack_forget()
        if editing and not self.wired_inputs.winfo_manager():
            self.wired_inputs.pack(fill="x", pady=(0, self.binder.px(12)), before=self.wired_actions)
        elif not editing:
            self.wired_inputs.pack_forget()
        self.wired_bind_btn.configure(
            state="disabled" if checking or running else "normal",
            text="正在检查…" if app._wired_checking else "重新检查并绑定" if bound else "检查并绑定",
        )
        if running:
            text = "恢复有线守护" if needs_action else "守护已启用"
        else:
            text = "保存账号并启用" if editing else "启用有线守护"
        self.wired_start_btn.configure(text=text, state="normal" if bound and not checking and (
            not running or needs_action
        ) else "disabled")
        self.wired_pause_btn.configure(state="normal" if running else "disabled")
        for entry in (self.wired_username_entry, self.wired_password_entry):
            entry.configure(state="normal" if bound and not running and not checking else "disabled")
        if status and status.state == State.ONLINE:
            self.wired_status_pill.set("在线守护中", "success")
        elif needs_action:
            self.wired_status_pill.set("需要处理", "warning")
        elif running:
            self.wired_status_pill.set("守护已启用", "accent")
        elif bound:
            self.wired_status_pill.set("已绑定", "neutral")
        else:
            self.wired_status_pill.set("未绑定", "neutral")

    # ------------------------------------------------------------------
    # Page 2: Portal & Calibration
    # ------------------------------------------------------------------
    def _build_portal_page(self, parent):
        b = self.binder
        self._page_header(parent, "门户与探测校准", "绑定目标 Wi-Fi、填写官方认证入口，并在不提交密码的情况下验证登录控件。")

        # Card 1: Network Binding
        w1 = self._section_wrap(parent)
        c1 = Card(w1, b, title="目标网络绑定", subtitle="仅在已绑定的 WLAN 与网卡下工作，避免误入公共热点门户")
        c1.pack(fill="x")
        ModernButton(
            c1.header_right, b, text="读取并绑定当前 WLAN", icon="wifi", variant="primary", height=32, command=self.app.bind_network,
        ).pack()

        net_grid = tk.Frame(c1.body, bd=0, highlightthickness=0)
        net_grid.pack(fill="x")
        net_grid.columnconfigure(0, weight=1, uniform="netb")
        net_grid.columnconfigure(1, weight=1, uniform="netb")
        b.register(lambda p: net_grid.configure(bg=p.surface))

        self._labeled_entry(net_grid, "目标 Wi-Fi (SSID)", self.app.vars["ssid"], row=0, col=0, padx=(0, b.px(10)))
        self._labeled_entry(net_grid, "目标网卡 GUID", self.app.vars["interface_guid"], mono=True, row=0, col=1)

        # Card 2: Official Portal Origin & Path
        w2 = self._section_wrap(parent)
        c2 = Card(w2, b, title="官方认证入口", subtitle="将示例 portal.example 替换为官方站点，勿填微软 /redirect 或含临时 session 参数的链接")
        c2.pack(fill="x")

        origin_wrap = tk.Frame(c2.body, bd=0, highlightthickness=0)
        origin_wrap.pack(fill="x", pady=(0, b.px(10)))
        b.register(lambda p: origin_wrap.configure(bg=p.surface))

        origin_hdr = tk.Frame(origin_wrap, bd=0, highlightthickness=0)
        origin_hdr.pack(fill="x", pady=(0, b.px(4)))
        origin_lbl = tk.Label(origin_hdr, text="可信认证站点（协议与主机，必要时含端口）", font=ui_font(9, "bold"), anchor="w")
        origin_lbl.pack(side="left")
        b.register(lambda p: (origin_hdr.configure(bg=p.surface), origin_lbl.configure(bg=p.surface, fg=p.text)))
        self.scheme_pill = StatusPill(origin_hdr, b, "HTTP 明文", "warning", font_size=8)
        self.scheme_pill.pack(side="right")

        StyledEntry(origin_wrap, b, self.app.vars["portal_origin"], mono=True).pack(fill="x")
        self.app.vars["portal_origin"].trace_add("write", lambda *_a: self._update_scheme_pill())
        self._update_scheme_pill()

        url_grid = tk.Frame(c2.body, bd=0, highlightthickness=0)
        url_grid.pack(fill="x")
        url_grid.columnconfigure(0, weight=2)
        url_grid.columnconfigure(1, weight=1)
        b.register(lambda p: url_grid.configure(bg=p.surface))

        self._labeled_entry(url_grid, "认证参考地址（同源稳定入口）", self.app.vars["entry_url"], mono=True, row=0, col=0, padx=(0, b.px(10)))
        self._labeled_entry(url_grid, "认证流程路径（非自助页）", self.app.vars["auth_path"], mono=True, row=0, col=1)

        # Card 3: Selectors & Verification Runner
        w3 = self._section_wrap(parent)
        c3 = Card(w3, b, title="登录控件定位与页面检查", subtitle="支持同源 iframe 与 CAS 弹窗；检查全程后台运行，绝不填写或提交密码")
        c3.pack(fill="x")

        self._labeled_entry_pack(c3.body, "用户名定位规则", self.app.vars["username_selector"], mono=True)
        self._labeled_entry_pack(c3.body, "密码定位规则", self.app.vars["password_selector"], mono=True)
        self._labeled_entry_pack(c3.body, "登录按钮定位规则", self.app.vars["submit_selector"], mono=True, pady_bottom=14)

        runner = tk.Frame(c3.body, bd=0, highlightthickness=1)
        runner.pack(fill="x")
        runner_inner = tk.Frame(runner, bd=0, highlightthickness=0)
        runner_inner.pack(fill="x", padx=b.px(14), pady=b.px(14))

        action_bar = tk.Frame(runner_inner, bd=0, highlightthickness=0)
        action_bar.pack(fill="x")

        b.register(lambda p: (
            runner.configure(bg=p.surface_alt, highlightbackground=p.border, highlightcolor=p.border),
            runner_inner.configure(bg=p.surface_alt),
            action_bar.configure(bg=p.surface_alt),
        ))

        self.app.verify_button = ModernButton(
            action_bar, b, text="验证登录页面（不提交）", icon="shield", variant="primary", height=34, bold=True, command=self.app.verify_page,
        )
        self.app.verify_button.pack(side="left", padx=(0, b.px(8)))

        self.app.report_button = ModernButton(
            action_bar, b, text="打开检查报告文件夹", icon="folder", variant="secondary", height=34, command=self.app.open_reports,
        )
        self.app.report_button.pack(side="left", padx=(0, b.px(8)))

        ModernButton(
            action_bar, b, text="查看报告详情", variant="ghost", height=34, command=lambda: self.switch_page("reports"),
        ).pack(side="left")

        self.app.verify_progress = SmoothProgressBar(runner_inner, b, height=7)
        self.app.verify_progress.pack(fill="x", pady=(b.px(12), b.px(10)))

        self.page_summary_lbl = tk.Label(
            runner_inner, textvariable=self.app.page_var, font=ui_font(9, "bold"), anchor="w", justify="left", wraplength=b.px(610),
        )
        self.page_summary_lbl.pack(anchor="w")

        self.page_detail_lbl = tk.Label(
            runner_inner, textvariable=self.app.page_detail_var, font=ui_font(8), anchor="w", justify="left", wraplength=b.px(610),
        )
        self.page_detail_lbl.pack(anchor="w", pady=(b.px(3), 0))

        self.report_note_lbl = tk.Label(
            runner_inner, textvariable=self.app.report_var, font=ui_font(8), anchor="w", justify="left", wraplength=b.px(610),
        )
        self.report_note_lbl.pack(anchor="w", pady=(b.px(4), 0))

        def apply_runner(p: ThemePalette):
            self.page_summary_lbl.configure(bg=p.surface_alt, fg=p.text)
            self.page_detail_lbl.configure(bg=p.surface_alt, fg=p.text_secondary)
            self.report_note_lbl.configure(bg=p.surface_alt, fg=p.text_muted)
        b.register(apply_runner)

        # Card 4: Connectivity Probes & Confirmation
        w4 = self._section_wrap(parent)
        c4 = Card(w4, b, title="连通性探测确认", subtitle="全部探测点通过才判定在线；HTTP 必须校验精确正文，HTTPS 校验完整证书")
        c4.pack(fill="x")
        ModernButton(
            c4.header_right, b, text="打开配置目录", icon="folder", variant="secondary", height=30, font_size=8, command=self.app.open_data_dir,
        ).pack()

        self.probes_list_box = tk.Frame(c4.body, bd=0, highlightthickness=0)
        self.probes_list_box.pack(fill="x", pady=(0, b.px(12)))
        b.register(lambda p: self.probes_list_box.configure(bg=p.surface))
        self.render_probes_list()

        ModernCheckbutton(
            c4.body,
            b,
            text="我已按说明验证探测地址：认证前受限、认证后可达",
            subtitle="探测地址可在 config.json 中配置；更改后需重新完成认证前后验证。",
            variable=self.app.probes_var,
        ).pack(fill="x")

        # Bottom Save / Enable Bar
        footer = self._section_wrap(parent, bottom=24)
        bar = tk.Frame(footer, bd=0, highlightthickness=0)
        bar.pack(fill="x")
        b.register(lambda p: bar.configure(bg=p.bg))
        ModernButton(bar, b, text="保存设置（仍暂停）", variant="secondary", height=36, command=self.app.save_settings).pack(side="left", padx=(0, b.px(10)))
        ModernButton(bar, b, text="启用 Wi-Fi 守护", icon="shield", variant="primary", height=36, bold=True, command=self.app.resume_wifi).pack(side="left")

    def _update_scheme_pill(self):
        url = self.app.vars["portal_origin"].get().strip().lower()
        if url.startswith("https://"):
            self.scheme_pill.set("HTTPS 加密站点", "success")
        elif url.startswith("http://"):
            self.scheme_pill.set("HTTP 明文提示", "warning")
        else:
            self.scheme_pill.set("待填写完整协议", "neutral")

    def render_probes_list(self):
        b = self.binder
        for child in self.probes_list_box.winfo_children():
            child.destroy()
        for spec in self.app.config.probes:
            row = tk.Frame(self.probes_list_box, bd=0, highlightthickness=1)
            row.pack(fill="x", pady=b.px(3))
            inner = tk.Frame(row, bd=0, highlightthickness=0)
            inner.pack(fill="x", padx=b.px(10), pady=b.px(8))
            scheme = urlsplit(spec.url).scheme.upper() or "URL"
            tag = tk.Label(inner, text=scheme, font=ui_font(8, "bold", mono=True), padx=b.px(6), pady=b.px(2))
            tag.pack(side="left", padx=(0, b.px(8)))
            url_lbl = tk.Label(inner, text=spec.url, font=ui_font(8, mono=True), anchor="w")
            url_lbl.pack(side="left", fill="x", expand=True)
            exp_text = f"HTTP {spec.status}" + (f" · 正文=\"{spec.body}\"" if spec.body is not None else " · 证书校验")
            exp_lbl = tk.Label(inner, text=exp_text, font=ui_font(8), anchor="e")
            exp_lbl.pack(side="right")

            def apply_row(p: ThemePalette, row=row, inner=inner, tag=tag, url_lbl=url_lbl, exp_lbl=exp_lbl, scheme=scheme):
                row.configure(bg=p.surface_alt, highlightbackground=p.border, highlightcolor=p.border)
                inner.configure(bg=p.surface_alt)
                if scheme == "HTTPS":
                    tag.configure(bg=p.success_soft, fg=p.success_text)
                else:
                    tag.configure(bg=p.accent_soft, fg=p.accent_text)
                url_lbl.configure(bg=p.surface_alt, fg=p.text)
                exp_lbl.configure(bg=p.surface_alt, fg=p.text_muted)
            b.register(apply_row)

    # ------------------------------------------------------------------
    # Page 3: Credentials & Proxy Policy
    # ------------------------------------------------------------------
    def _build_security_page(self, parent):
        b = self.binder
        self._page_header(parent, "凭据与代理协同", "管理本机 Windows 凭据存储、Clash 本地控制路径及运行检测节奏。")

        # Card 1: Windows Credential Vault
        w1 = self._section_wrap(parent)
        c1 = Card(w1, b, title="Windows 凭据管理器", subtitle="账号密码仅写入 Windows 凭据管理器 (InternetGuard/portal)，绝不落盘到配置或日志")
        c1.pack(fill="x")

        notice = tk.Frame(c1.body, bd=0, highlightthickness=1)
        notice.pack(fill="x", pady=(0, b.px(12)))
        notice_lbl = tk.Label(
            notice,
            text="安全边界：保存成功后密码框会自动清空，空白输入框不代表已保存密码被删除；程序不会使用明文回退文件。",
            font=ui_font(8),
            anchor="w",
            justify="left",
            wraplength=b.px(610),
        )
        notice_lbl.pack(fill="x", padx=b.px(12), pady=b.px(9))
        b.register(lambda p: (
            notice.configure(bg=p.accent_soft, highlightbackground=p.border, highlightcolor=p.border),
            notice_lbl.configure(bg=p.accent_soft, fg=p.accent_text),
        ))

        cred_grid = tk.Frame(c1.body, bd=0, highlightthickness=0)
        cred_grid.pack(fill="x")
        cred_grid.columnconfigure(0, weight=1, uniform="cred")
        cred_grid.columnconfigure(1, weight=1, uniform="cred")
        b.register(lambda p: cred_grid.configure(bg=p.surface))

        self._labeled_entry(cred_grid, "账号", self.app.username, row=0, col=0, padx=(0, b.px(10)))
        self._labeled_entry(cred_grid, "密码", self.app.password, show="●", password_toggle=True, row=0, col=1)

        cred_act = tk.Frame(c1.body, bd=0, highlightthickness=0)
        cred_act.pack(fill="x", pady=(b.px(14), 0))
        b.register(lambda p: cred_act.configure(bg=p.surface))

        ModernButton(
            cred_act, b, text="保存凭据", icon="key", variant="primary", height=34, bold=True, command=self.app.save_credentials,
        ).pack(side="left", padx=(0, b.px(12)))

        self.cred_status_lbl = tk.Label(cred_act, textvariable=self.app.cred_status_var, font=ui_font(8), anchor="w")
        self.cred_status_lbl.pack(side="left", fill="x", expand=True)
        b.register(lambda p: self.cred_status_lbl.configure(bg=p.surface, fg=p.text_secondary))

        # Card 2: Proxy & Clash Coordination
        w2 = self._section_wrap(parent)
        c2 = Card(w2, b, title="代理与 Clash TUN 协同", subtitle="调整前写入 Windows DPAPI 加密事务日志，成功、失败或退出都会优先恢复原状")
        c2.pack(fill="x")

        ModernCheckbutton(
            c2.body,
            b,
            text="允许必要时临时关闭系统代理 / TUN，并恢复原状态",
            subtitle="仅在直连探测失败且自动认证已启用时按需调整；严格校验 Clash 控制进程身份，只允许本地管道或回环端口。",
            variable=self.app.adjust_var,
        ).pack(fill="x", pady=(0, b.px(14)))

        clash_row = tk.Frame(c2.body, bd=0, highlightthickness=0)
        clash_row.pack(fill="x")
        b.register(lambda p: clash_row.configure(bg=p.surface))
        clash_lbl = tk.Label(clash_row, text="Clash 配置文件路径（留空则默认使用 Clash Verge 的 clash-verge.yaml）", font=ui_font(9, "bold"), anchor="w")
        clash_lbl.pack(anchor="w", pady=(0, b.px(4)))
        b.register(lambda p: clash_lbl.configure(bg=p.surface, fg=p.text))

        clash_input_row = tk.Frame(clash_row, bd=0, highlightthickness=0)
        clash_input_row.pack(fill="x")
        b.register(lambda p: clash_input_row.configure(bg=p.surface))
        StyledEntry(clash_input_row, b, self.app.clash_path_var, mono=True).pack(side="left", fill="x", expand=True, padx=(0, b.px(8)))
        ModernButton(clash_input_row, b, text="选择文件…", variant="secondary", height=34, command=self._browse_clash_yaml).pack(side="left", padx=(0, b.px(6)))
        ModernButton(clash_input_row, b, text="清空默认", variant="ghost", height=34, command=lambda: self.app.clash_path_var.set("")).pack(side="left")

        # Card 3: Timing Policy
        w3 = self._section_wrap(parent)
        c3 = Card(w3, b, title="检测节奏与重试参数", subtitle="修改这些运行参数不会使已验证的页面规则或探测确认失效")
        c3.pack(fill="x")

        timing_grid = tk.Frame(c3.body, bd=0, highlightthickness=0)
        timing_grid.pack(fill="x")
        for col in range(3):
            timing_grid.columnconfigure(col, weight=1, uniform="timing")
        b.register(lambda p: timing_grid.configure(bg=p.surface))

        self._labeled_entry(timing_grid, "检测间隔（秒，5-300）", self.app.interval_var, mono=True, row=0, col=0, padx=(0, b.px(10)))
        self._labeled_entry(timing_grid, "连续失败阈值（1-10）", self.app.threshold_var, mono=True, row=0, col=1, padx=(0, b.px(10)))
        self._labeled_entry(timing_grid, "单次认证超时（秒，10-120）", self.app.auth_timeout_var, mono=True, row=0, col=2)

        footer = self._section_wrap(parent, bottom=24)
        bar = tk.Frame(footer, bd=0, highlightthickness=0)
        bar.pack(fill="x")
        b.register(lambda p: bar.configure(bg=p.bg))
        ModernButton(bar, b, text="保存设置（仍暂停）", variant="secondary", height=36, command=self.app.save_settings).pack(side="left", padx=(0, b.px(10)))
        ModernButton(bar, b, text="启用 Wi-Fi 守护", icon="shield", variant="primary", height=36, bold=True, command=self.app.resume_wifi).pack(side="left")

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
        self._page_header(parent, "检查报告与运行动态", "查看脱敏后的本机页面检查报告（仅含安全结构与规则匹配计数）及守护状态动态。")

        # Top Action Card
        w1 = self._section_wrap(parent)
        c1 = Card(w1, b, pad_x=16, pad_y=12)
        c1.pack(fill="x")
        bar = tk.Frame(c1.body, bd=0, highlightthickness=0)
        bar.pack(fill="x")
        b.register(lambda p: bar.configure(bg=p.surface))

        ModernButton(bar, b, text="刷新报告", icon="refresh", variant="primary", height=32, command=self.refresh_reports_list).pack(side="left", padx=(0, b.px(8)))
        ModernButton(bar, b, text="打开检查报告文件夹", icon="folder", variant="secondary", height=32, command=self.app.open_reports).pack(side="left", padx=(0, b.px(8)))
        ModernButton(bar, b, text="打开日志文件夹", icon="folder", variant="secondary", height=32, command=self.app.open_logs).pack(side="left", padx=(0, b.px(8)))
        ModernButton(bar, b, text="人工登录", variant="secondary", height=32, command=self.app.manual).pack(side="left")

        # Reports Browser + Detail Viewer
        w2 = self._section_wrap(parent)
        split = tk.Frame(w2, bd=0, highlightthickness=0)
        split.pack(fill="x")
        split.columnconfigure(0, weight=2, uniform="rep")
        split.columnconfigure(1, weight=3, uniform="rep")
        b.register(lambda p: split.configure(bg=p.bg))

        list_card = Card(split, b, title="最近检查报告", subtitle="最多保留 50 份 / 7 天")
        list_card.grid(row=0, column=0, sticky="nsew", padx=(0, b.px(8)))
        self.reports_list_box = tk.Frame(list_card.body, bd=0, highlightthickness=0)
        self.reports_list_box.pack(fill="both", expand=True)
        b.register(lambda p: self.reports_list_box.configure(bg=p.surface))

        detail_card = Card(split, b, title="报告结构解析", subtitle="已由白名单脱敏，不含密码、Cookie 与原始网页")
        detail_card.grid(row=0, column=1, sticky="nsew", padx=(b.px(8), 0))
        self.report_detail_box = tk.Frame(detail_card.body, bd=0, highlightthickness=0)
        self.report_detail_box.pack(fill="both", expand=True)
        b.register(lambda p: self.report_detail_box.configure(bg=p.surface))

        # Full Activity History Card
        w3 = self._section_wrap(parent, bottom=24)
        hist_card = Card(w3, b, title="本次运行状态记录", subtitle="按时间倒序显示状态切换；详细轮转日志保存在本地 logs 目录")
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
        paths = []
        if directory.exists():
            paths = sorted(
                (
                    p for p in directory.iterdir()
                    if p.is_file() and (p.name.startswith("inspection-") or p.name.startswith("srun-inspection-")) and p.name.endswith(".json")
                ),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )[:12]
        self.report_items = paths
        if not paths:
            lbl = tk.Label(
                self.reports_list_box,
                text="暂无检查报告。可在“有线校园网”或“门户与校准”中发起检查。",
                font=ui_font(8),
                anchor="w",
                justify="left",
                wraplength=b.px(210),
            )
            lbl.pack(anchor="w", pady=b.px(6))
            b.register(lambda p, lbl=lbl: lbl.configure(bg=p.surface, fg=p.text_muted))
            self._render_report_detail(None)
            return

        if self.selected_report_path not in paths:
            self.selected_report_path = paths[0]

        for path in paths:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            outcome = data.get("outcome") or data.get("status") or "inspection_error"
            label_text, tone = _OUTCOME_LABELS.get(outcome, (outcome, "neutral"))
            created = str(data.get("created_utc", ""))[:19].replace("T", " ")
            dur = data.get("duration_seconds")
            meta_txt = f"{created} UTC · {dur}s" if dur is not None else f"{created} UTC · 有线检查"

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
        b = self.binder
        for child in self.report_detail_box.winfo_children():
            child.destroy()
        if not path or not path.exists():
            lbl = tk.Label(self.report_detail_box, text="选择左侧报告查看解析内容。", font=ui_font(8), anchor="w")
            lbl.pack(anchor="w")
            b.register(lambda p, lbl=lbl: lbl.configure(bg=p.surface, fg=p.text_muted))
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            lbl = tk.Label(self.report_detail_box, text="无法解析所选报告文件。", font=ui_font(8), anchor="w")
            lbl.pack(anchor="w")
            b.register(lambda p, lbl=lbl: lbl.configure(bg=p.surface, fg=p.danger))
            return

        outcome = data.get("outcome") or data.get("status") or ""
        out_label, _ = _OUTCOME_LABELS.get(outcome, (outcome, "neutral"))
        detail_code = data.get("detail", "")
        detail_text = _DETAIL_LABELS.get(detail_code, detail_code or "无附加说明")
        entry_source = "直连重定向 (network_redirect)" if data.get("entry_source") == "network_redirect" else (
            "有线门户采集" if data.get("check") == "wired_srun_page_without_submission" else "未记录跳转入口"
        )

        summary_rows = [
            ("报告文件", path.name),
            ("检查结论", out_label),
            ("附加说明", detail_text),
            ("入口来源", entry_source),
            ("耗时", f"{data.get('duration_seconds')} 秒" if "duration_seconds" in data else "--"),
            ("是否提交凭据", "否（安全只读）" if not data.get("credentials_submitted") else "是"),
        ]
        for k, v in summary_rows:
            row = tk.Frame(self.report_detail_box, bd=0, highlightthickness=0)
            row.pack(fill="x", pady=b.px(2))
            kl = tk.Label(row, text=k, font=ui_font(8), anchor="w")
            kl.pack(side="left")
            vl = tk.Label(row, text=v, font=ui_font(8, "bold"), anchor="e", justify="right", wraplength=b.px(210))
            vl.pack(side="right")
            b.register(lambda p, row=row, kl=kl, vl=vl: (
                row.configure(bg=p.surface), kl.configure(bg=p.surface, fg=p.text_muted), vl.configure(bg=p.surface, fg=p.text)
            ))

        frames = data.get("structure") or []
        if not frames:
            empty = tk.Label(self.report_detail_box, text="\n本次检查未采集到可信框架内的表单结构。", font=ui_font(8), anchor="w", justify="left")
            empty.pack(anchor="w", pady=(b.px(8), 0))
            b.register(lambda p, empty=empty: empty.configure(bg=p.surface, fg=p.text_muted))
            return

        for idx, frame in enumerate(frames):
            f_box = tk.Frame(self.report_detail_box, bd=0, highlightthickness=1)
            f_box.pack(fill="x", pady=(b.px(10), 0))
            f_in = tk.Frame(f_box, bd=0, highlightthickness=0)
            f_in.pack(fill="x", padx=b.px(10), pady=b.px(8))
            f_title = f"框架 #{idx + 1} · {frame.get('frame_kind', 'main')} · {frame.get('frame_path', '')}"
            f_match = "认证路径匹配 ✓" if frame.get("auth_path_matches") else "非认证路径"
            hdr = tk.Label(f_in, text=f"{f_title} ({f_match})", font=ui_font(8, "bold"), anchor="w", wraplength=b.px(320), justify="left")
            hdr.pack(anchor="w")

            rules = frame.get("rule_matches", {})
            rule_parts = []
            for role, cname in (("username", "账号"), ("password", "密码"), ("submit", "按钮")):
                r = rules.get(role, {})
                rule_parts.append(f"{cname}: 总{r.get('total', 0)}/见{r.get('visible', 0)}/用{r.get('usable', 0)}")
            r_lbl = tk.Label(f_in, text="规则匹配 -> " + " | ".join(rule_parts), font=ui_font(8), anchor="w", wraplength=b.px(320), justify="left")
            r_lbl.pack(anchor="w", pady=(b.px(4), b.px(4)))

            inputs = frame.get("visible_inputs", [])
            buttons = frame.get("visible_buttons", [])
            ctrl_lines = []
            for inp in inputs[:8]:
                ctrl_lines.append(f"• input[{inp.get('type')}] name={inp.get('name') or '-'} id={inp.get('id') or '-'}")
            for btn in buttons[:5]:
                ctrl_lines.append(f"• {btn.get('tag')}[{btn.get('type')}] label={btn.get('label') or '-'} pathMatch={btn.get('form_auth_path_matches')}")
            c_lbl = tk.Label(f_in, text="\n".join(ctrl_lines) or "无可见控件", font=ui_font(8, mono=True), anchor="w", justify="left")
            c_lbl.pack(anchor="w")

            b.register(lambda p, f_box=f_box, f_in=f_in, hdr=hdr, r_lbl=r_lbl, c_lbl=c_lbl: (
                f_box.configure(bg=p.surface_alt, highlightbackground=p.border, highlightcolor=p.border),
                f_in.configure(bg=p.surface_alt),
                hdr.configure(bg=p.surface_alt, fg=p.text),
                r_lbl.configure(bg=p.surface_alt, fg=p.accent_text),
                c_lbl.configure(bg=p.surface_alt, fg=p.text_secondary),
            ))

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
        self.refresh_wired_controls()

    def _refresh_hero_tone(self, status):
        wired = self.app.active_mode == "wired"
        name = "有线校园网" if wired else "Wi-Fi"
        if status is None:
            self.hero_pill.set("启动中", "neutral")
            self.side_status_pill.set("启动中", "neutral")
            self.hero_meta_lbl.configure(text=name)
            self.hero_toggle_btn.configure(state="disabled" if self.app._switching else "normal")
            return
        state = status.state
        if state == State.ONLINE:
            pill_text, tone = "在线守护中", "success"
        elif state == State.PAUSED:
            pill_text, tone = "已暂停", "neutral"
        elif state in (State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT):
            pill_text, tone = "需要处理", "danger"
        else:
            pill_text, tone = "正在处理", "warning"

        short_map = {
            State.ONLINE: "网络正常",
            State.PAUSED: "已暂停",
            State.WAIT_NETWORK: "等待网络",
            State.WRONG_NETWORK: "非目标网络",
            State.CHECKING: "检测中",
            State.AUTH_REQUIRED: "识别拦截",
            State.PROXY_ADJUSTING: "调整代理",
            State.AUTHENTICATING: "重新认证",
            State.VERIFYING: "验证恢复",
            State.BACKOFF: "等待重试",
            State.USER_ACTION: "需人工处理",
            State.RESTORE_PENDING: "待恢复代理",
            State.PROXY_FAULT: "代理故障",
        }
        self.hero_pill.set(pill_text, tone)
        self.side_status_pill.set(short_map.get(state, pill_text), tone)

        self.hero_meta_lbl.configure(text=f"{name} · 连续探测失败 {status.failures} 次")
        wants_pause = self.app.active_enabled and state not in (
            State.PAUSED, State.USER_ACTION, State.RESTORE_PENDING, State.PROXY_FAULT)
        button_state = "disabled" if self.app._switching else "normal"
        if wants_pause:
            self.hero_toggle_btn.configure(text="暂停守护", variant="secondary", command=self.app.pause, state=button_state)
        else:
            self.hero_toggle_btn.configure(text="启用 / 恢复守护", variant="primary", command=self.app.resume, state=button_state)

    def _refresh_step_cards(self):
        if len(self.step_cards) < 3:
            return
        cfg = self.app.config
        ssid = self.app.vars["ssid"].get().strip()
        guid = self.app.vars["interface_guid"].get().strip()
        if ssid and guid:
            s1_text, s1_tone = f"已绑定 {ssid}", "success"
        else:
            s1_text, s1_tone = "未绑定 Wi-Fi，点击配置", "warning"

        page_ok = cfg.page_verified
        probe_ok = self.app.probes_var.get()
        if page_ok and probe_ok:
            s2_text, s2_tone = "页面规则与探测均已校准", "success"
        elif page_ok:
            s2_text, s2_tone = "页面已验证，待勾选探测确认", "warning"
        elif probe_ok:
            s2_text, s2_tone = "探测已确认，待验证登录页面", "warning"
        else:
            s2_text, s2_tone = "待完成页面检查与探测确认", "neutral"

        cred_msg = self.app.cred_status_var.get()
        if "已保存" in cred_msg:
            s3_text, s3_tone = "凭据已在本会话写入保险库", "success"
        elif "未" in cred_msg or "失败" in cred_msg or "拒绝" in cred_msg:
            s3_text, s3_tone = cred_msg, "danger"
        else:
            s3_text, s3_tone = "凭据存 Windows 凭据管理器", "neutral"

        titles = [card["wifi_title"] for card in self.step_cards]
        if self.app.active_mode == "wired":
            bound = self.app.wired_binding is not None
            titles = ("有线绑定", "校园网门户", "有线守护")
            s1_text, s1_tone = ("已绑定有线网卡和网关", "success") if bound else ("点击检查并绑定", "warning")
            s2_text, s2_tone = ("已确认校园网门户", "success") if bound else ("待检查校园网门户", "neutral")
            s3_text, s3_tone = ("已启用有线守护", "success") if self.app.wired_enabled else ("点击配置或启用", "neutral")
        p = self.binder.palette
        for card, title, (txt, tone) in zip(self.step_cards, titles, ((s1_text, s1_tone), (s2_text, s2_tone), (s3_text, s3_tone))):
            card["tone"] = tone
            accent, _, border, _ = tone_colors(p, tone)
            card_border = border if tone == "success" else p.border
            card["card"].configure(bg=p.surface, highlightbackground=card_border, highlightcolor=card_border)
            card["inner"].configure(bg=p.surface)
            card["hdr"].configure(bg=p.surface)
            card["title"].configure(text=title, bg=p.surface, fg=p.text)
            card["dot"].configure(bg=p.surface, fg=accent)
            card["value"].configure(bg=p.surface, fg=p.text_secondary)
            card["value"].configure(text=txt)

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
            time_str = datetime.fromtimestamp(ts).strftime("%H:%M:%S")
            dot = tk.Label(row, text="●", font=ui_font(8), bg=p.surface, fg=dot_color)
            dot.pack(side="left", padx=(0, b.px(8)))
            tm = tk.Label(row, text=time_str, font=ui_font(8, mono=True), bg=p.surface, fg=p.text_muted)
            tm.pack(side="left", padx=(0, b.px(10)))
            title = tk.Label(row, text=LABELS[state], font=ui_font(8, "bold"), bg=p.surface, fg=p.text)
            title.pack(side="left", padx=(0, b.px(8)))
            if reason_text:
                rs = tk.Label(row, text=reason_text, font=ui_font(8), bg=p.surface, fg=p.text_secondary, anchor="w")
                rs.pack(side="left", fill="x", expand=True)
            row.configure(bg=p.surface)

    def update_telemetry(self, cfg, snapshot, ethernet, sys_proxy, clash_state, pending_recovery: bool):
        if snapshot is None:
            return
        wired = self.app.active_mode == "wired"
        target_name = "有线校园网" if wired else snapshot.ssid or cfg.ssid or "未连接"
        self.set_kv("net_ssid", target_name, "success" if snapshot.connected and cfg.target(snapshot) else "neutral")
        adapter_txt = snapshot.alias or (cfg.interface_guid[:12] + "…" if cfg.interface_guid else "未绑定")
        self.set_kv("net_adapter", adapter_txt)
        self.set_kv("net_ipv4", snapshot.ipv4 or "未获取", "success" if snapshot.ipv4 else "warning")
        self.set_kv("net_gateway", snapshot.gateway or "--")
        if snapshot.error:
            self.set_kv("net_route", snapshot.error, "warning")
        elif snapshot.index and snapshot.route_index == snapshot.index:
            self.set_kv("net_route", "物理网卡直连 ✓", "success")
        elif snapshot.route_index:
            self.set_kv("net_route", f"非直连路由 (if={snapshot.route_index})", "warning")
        else:
            self.set_kv("net_route", "未确认", "neutral")

        if ethernet and not ethernet.error:
            ready = sum(1 for a in ethernet.adapters if a.status == "link_ready")
            if ready:
                self.set_kv("net_eth", f"{ready} 个有线口已就绪", "accent")
            elif ethernet.adapters:
                self.set_kv("net_eth", f"{len(ethernet.adapters)} 个有线口（未连接）", "neutral")
            else:
                self.set_kv("net_eth", "无物理有线网卡", "neutral")
        else:
            self.set_kv("net_eth", "未检测", "neutral")

        if sys_proxy is None:
            self.set_kv("sys_proxy", "读取受限", "warning")
        elif sys_proxy.active:
            srv = sys_proxy.server or sys_proxy.pac or "已启用"
            self.set_kv("sys_proxy", f"开启 ({srv})", "accent")
        else:
            self.set_kv("sys_proxy", "未启用", "neutral")

        if clash_state and clash_state.available:
            mode = clash_state.mode or "active"
            self.set_kv("clash_ctrl", f"已连接 ({mode})", "success")
            self.set_kv("clash_tun", "已开启" if clash_state.tun_enabled else "已关闭", "accent" if clash_state.tun_enabled else "neutral")
        else:
            self.set_kv("clash_ctrl", "未检测到运行实例", "neutral")
            self.set_kv("clash_tun", "--", "neutral")

        self.set_kv(
            "journal_state",
            "存在待恢复记录！" if pending_recovery else "无待恢复事务（安全）",
            "danger" if pending_recovery else "success",
        )
        self.set_kv(
            "adjust_policy",
            "允许按需临时关闭并恢复" if cfg.allow_proxy_adjustment else "禁止自动调整代理",
            "default",
        )
        self.set_kv("probe_summary", f"共 {len(cfg.probes)} 条（含 HTTPS 校验）", "success" if cfg.probes_verified else "neutral")
        self._refresh_step_cards()
