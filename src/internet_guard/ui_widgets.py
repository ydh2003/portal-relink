"""Theme-aware, high-DPI custom Tkinter widgets for Portal Relink."""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .ui_theme import IconLibrary, ThemePalette, rounded_rect_image


FONT_FAMILY = "Microsoft YaHei UI"
MONO_FAMILY = "Consolas"


def ui_font(size: int, weight: str = "normal", mono: bool = False):
    family = MONO_FAMILY if mono else FONT_FAMILY
    return (family, size, weight) if weight != "normal" else (family, size)


class ThemeBinder:
    """Tracks widgets across a window and propagates palette updates cleanly."""

    def __init__(self, palette: ThemePalette, icons: IconLibrary, scale: float = 1.0):
        self.palette = palette
        self.icons = icons
        self.scale = scale
        self._listeners: list = []

    def px(self, logical: int) -> int:
        return max(1, int(round(logical * self.scale)))

    def register(self, callback):
        self._listeners.append(callback)
        callback(self.palette)

    def apply(self, palette: ThemePalette):
        self.palette = palette
        alive = []
        for cb in self._listeners:
            try:
                cb(palette)
                alive.append(cb)
            except tk.TclError:
                pass
        self._listeners = alive


def _parent_hex_bg(widget, fallback: str) -> str:
    try:
        bg = widget.master.cget("bg")
        return bg if isinstance(bg, str) and bg.startswith("#") else fallback
    except Exception:
        return fallback


def tone_colors(palette: ThemePalette, tone: str) -> tuple[str, str, str, str]:
    """Return (accent, soft_bg, border, text_fg) for a semantic tone."""
    if tone == "success":
        return palette.success, palette.success_soft, palette.success_border, palette.success_text
    if tone == "warning":
        return palette.warning, palette.warning_soft, palette.warning_border, palette.warning_text
    if tone == "danger":
        return palette.danger, palette.danger_soft, palette.danger_border, palette.danger_text
    if tone == "accent":
        return palette.accent, palette.accent_soft, palette.accent, palette.accent_text
    return palette.neutral, palette.neutral_soft, palette.neutral_border, palette.neutral_text


class ModernButton(tk.Canvas):
    """Anti-aliased pill/rounded button implementing standard Tk button semantics."""

    def __init__(
        self,
        parent,
        binder: ThemeBinder,
        text: str = "",
        command=None,
        variant: str = "secondary",
        icon: str | None = None,
        state: str = "normal",
        height: int = 34,
        min_width: int = 0,
        radius: int = 8,
        font_size: int = 9,
        bold: bool = False,
        expand_x: bool = False,
    ):
        self.binder = binder
        self._text = text
        self._command = command
        self._variant = variant
        self._icon_name = icon
        self._state = state
        self._height_logical = height
        self._min_width_logical = min_width
        self._radius_logical = radius
        self._font = ui_font(font_size, "bold" if bold else "normal")
        self._expand_x = expand_x
        self._hovered = False
        self._pressed = False
        self._bg_img = None
        self._parent_bg = binder.palette.surface

        super().__init__(
            parent,
            height=binder.px(height),
            width=max(binder.px(min_width), binder.px(88)),
            bd=0,
            highlightthickness=0,
            cursor="hand2" if state == "normal" else "arrow",
        )
        self._sync_parent_bg()
        self._measure_and_resize()

        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<Configure>", lambda _e: self._redraw())
        binder.register(self._on_theme)

    def _sync_parent_bg(self):
        self._parent_bg = _parent_hex_bg(self, self.binder.palette.surface)
        super().configure(bg=self._parent_bg)

    def _measure_and_resize(self):
        if self._expand_x:
            return
        from tkinter import font as tkfont
        f = tkfont.Font(font=self._font)
        text_w = f.measure(self._text) if self._text else 0
        icon_w = self.binder.px(20) if self._icon_name else 0
        pad_x = self.binder.px(26)
        w = max(self.binder.px(self._min_width_logical), text_w + icon_w + pad_x)
        h = self.binder.px(self._height_logical)
        super().configure(width=w, height=h)

    def _on_theme(self, _palette: ThemePalette):
        self._sync_parent_bg()
        self._redraw()

    def _colors(self) -> tuple[str, str, str | None]:
        p = self.binder.palette
        if self._state == "disabled":
            return p.button_disabled_bg, p.button_disabled_fg, None
        if self._variant == "primary":
            bg = p.accent_pressed if self._pressed else (p.accent_hover if self._hovered else p.accent)
            return bg, "#FFFFFF", None
        if self._variant == "danger":
            bg = p.danger_soft if not self._hovered else p.danger_border
            return bg, p.danger_text, p.danger_border
        if self._variant == "success":
            bg = p.success_soft if not self._hovered else p.success_border
            return bg, p.success_text, p.success_border
        if self._variant == "ghost":
            bg = p.surface_hover if (self._hovered or self._pressed) else self._parent_bg
            return bg, p.text_secondary, None
        # secondary
        bg = p.surface_hover if self._pressed else (p.button_secondary_hover if self._hovered else p.button_secondary_bg)
        return bg, p.button_secondary_fg, p.button_secondary_border

    def _redraw(self):
        if not self.winfo_exists():
            return
        self._sync_parent_bg()
        w = max(self.winfo_width(), self.winfo_reqwidth())
        h = max(self.winfo_height(), self.winfo_reqheight())
        fill, fg, border = self._colors()
        radius = self.binder.px(self._radius_logical)
        self._bg_img = rounded_rect_image(w, h, radius, fill, border=border, border_width=1)
        self.delete("all")
        self.create_image(0, 0, anchor="nw", image=self._bg_img)

        icon_img = self.binder.icons.get(self._icon_name, fg, 15) if self._icon_name else None
        if icon_img and self._text:
            gap = self.binder.px(6)
            from tkinter import font as tkfont
            tw = tkfont.Font(font=self._font).measure(self._text)
            total = icon_img.width() + gap + tw
            start_x = (w - total) // 2
            self.create_image(start_x + icon_img.width() // 2, h // 2, image=icon_img)
            self.create_text(start_x + icon_img.width() + gap, h // 2, anchor="w", text=self._text, fill=fg, font=self._font)
        elif icon_img:
            self.create_image(w // 2, h // 2, image=icon_img)
        else:
            self.create_text(w // 2, h // 2, anchor="center", text=self._text, fill=fg, font=self._font)

    def _on_enter(self, _event):
        if self._state == "normal":
            self._hovered = True
            self._redraw()

    def _on_leave(self, _event):
        self._hovered = False
        self._pressed = False
        self._redraw()

    def _on_press(self, _event):
        if self._state == "normal":
            self._pressed = True
            self._redraw()

    def _on_release(self, event):
        was_pressed = self._pressed
        self._pressed = False
        if self._state == "normal" and was_pressed:
            w, h = self.winfo_width(), self.winfo_height()
            inside = 0 <= event.x <= w and 0 <= event.y <= h
            self._redraw()
            if inside and self._command:
                self._command()
        else:
            self._redraw()

    def invoke(self):
        if self._state == "normal" and self._command:
            return self._command()
        return None

    def configure(self, cnf=None, **kwargs):
        if cnf:
            kwargs = {**cnf, **kwargs}
        handled = False
        if "text" in kwargs:
            self._text = kwargs.pop("text")
            handled = True
        if "state" in kwargs:
            new_state = str(kwargs.pop("state"))
            self._state = "disabled" if new_state == "disabled" else "normal"
            super().configure(cursor="hand2" if self._state == "normal" else "arrow")
            handled = True
        if "command" in kwargs:
            self._command = kwargs.pop("command")
            handled = True
        if "variant" in kwargs:
            self._variant = kwargs.pop("variant")
            handled = True
        if "icon" in kwargs:
            self._icon_name = kwargs.pop("icon")
            handled = True
        if kwargs:
            super().configure(**kwargs)
        if handled:
            self._measure_and_resize()
            self._redraw()

    config = configure

    def cget(self, key):
        if key == "state":
            return self._state
        if key == "text":
            return self._text
        return super().cget(key)


class StatusPill(tk.Canvas):
    """Rounded status badge with a leading indicator dot."""

    def __init__(self, parent, binder: ThemeBinder, text: str = "", tone: str = "neutral", font_size: int = 9):
        self.binder = binder
        self._text = text
        self._tone = tone
        self._font = ui_font(font_size, "bold")
        self._bg_img = None
        super().__init__(parent, height=binder.px(26), width=binder.px(100), bd=0, highlightthickness=0)
        self._measure()
        self.bind("<Configure>", lambda _e: self._redraw())
        binder.register(lambda _p: self._redraw())

    def set(self, text: str, tone: str = "neutral"):
        self._text = text
        self._tone = tone
        self._measure()
        self._redraw()

    def _measure(self):
        from tkinter import font as tkfont
        tw = tkfont.Font(font=self._font).measure(self._text)
        w = tw + self.binder.px(32)
        h = self.binder.px(26)
        super().configure(width=w, height=h)

    def _redraw(self):
        if not self.winfo_exists():
            return
        parent_bg = _parent_hex_bg(self, self.binder.palette.surface)
        super().configure(bg=parent_bg)
        w = max(self.winfo_width(), self.winfo_reqwidth())
        h = max(self.winfo_height(), self.winfo_reqheight())
        dot, soft, border, fg = tone_colors(self.binder.palette, self._tone)
        self._bg_img = rounded_rect_image(w, h, h // 2, soft, border=border, border_width=1)
        self.delete("all")
        self.create_image(0, 0, anchor="nw", image=self._bg_img)
        r = self.binder.px(4)
        cx = self.binder.px(13)
        cy = h // 2
        self.create_oval(cx - r, cy - r, cx + r, cy + r, fill=dot, outline="")
        self.create_text(cx + r + self.binder.px(6), cy, anchor="w", text=self._text, fill=fg, font=self._font)


class SmoothProgressBar(tk.Canvas):
    """Sleek animated pill progress track supporting start()/stop()."""

    def __init__(self, parent, binder: ThemeBinder, height: int = 7):
        self.binder = binder
        self._height_logical = height
        self._running = False
        self._pos = 0.0
        self._after_id = None
        self._track_img = None
        self._bar_img = None
        super().__init__(parent, height=binder.px(height), bd=0, highlightthickness=0)
        self.bind("<Configure>", lambda _e: self._redraw())
        binder.register(lambda _p: self._redraw())

    def start(self, interval: int = 12):
        if self._running:
            return
        self._running = True
        self._pos = 0.0
        self._step(max(16, int(interval * 2)))

    def stop(self):
        self._running = False
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None
        self._pos = 0.0
        self._redraw()

    def _step(self, delay_ms: int):
        if not self._running or not self.winfo_exists():
            return
        self._pos = (self._pos + 0.028) % 1.32
        self._redraw()
        self._after_id = self.after(delay_ms, lambda: self._step(delay_ms))

    def _redraw(self):
        if not self.winfo_exists():
            return
        parent_bg = _parent_hex_bg(self, self.binder.palette.surface)
        super().configure(bg=parent_bg)
        w = max(40, self.winfo_width() if self.winfo_width() > 1 else self.binder.px(320))
        h = self.binder.px(self._height_logical)
        p = self.binder.palette
        self._track_img = rounded_rect_image(w, h, h // 2, p.surface_alt, border=p.border, border_width=1)
        self.delete("all")
        self.create_image(0, 0, anchor="nw", image=self._track_img)
        if self._running:
            seg_w = max(self.binder.px(48), int(w * 0.28))
            left = int((w + seg_w) * (self._pos / 1.32)) - seg_w
            vis_left = max(1, left)
            vis_right = min(w - 1, left + seg_w)
            if vis_right - vis_left >= 8:
                self._bar_img = rounded_rect_image(vis_right - vis_left, max(4, h - 2), h // 2, p.accent)
                self.create_image(vis_left, 1, anchor="nw", image=self._bar_img)


class Card(tk.Frame):
    """Crisp surface card with 1px subtle border and optional header."""

    def __init__(self, parent, binder: ThemeBinder, title: str = "", subtitle: str = "",
                 pad_x: int = 18, pad_y: int = 16, surface_alt: bool = False):
        self.binder = binder
        self._surface_alt = surface_alt
        super().__init__(parent, bd=0, highlightthickness=1)
        self.inner = tk.Frame(self, bd=0, highlightthickness=0)
        self.inner.pack(fill="both", expand=True, padx=binder.px(pad_x), pady=binder.px(pad_y))

        self.header = None
        self.title_label = None
        self.subtitle_label = None
        self.header_right = None
        if title or subtitle:
            self.header = tk.Frame(self.inner, bd=0, highlightthickness=0)
            self.header.pack(fill="x", pady=(0, binder.px(12)))
            left = tk.Frame(self.header, bd=0, highlightthickness=0)
            left.pack(side="left", fill="x", expand=True)
            self._header_left = left
            if title:
                self.title_label = tk.Label(left, text=title, font=ui_font(11, "bold"), anchor="w", justify="left")
                self.title_label.pack(anchor="w")
            if subtitle:
                self.subtitle_label = tk.Label(left, text=subtitle, font=ui_font(9), anchor="w", justify="left", wraplength=binder.px(560))
                self.subtitle_label.pack(anchor="w", pady=(binder.px(2), 0))
            self.header_right = tk.Frame(self.header, bd=0, highlightthickness=0)
            self.header_right.pack(side="right", anchor="ne")

        self.body = tk.Frame(self.inner, bd=0, highlightthickness=0)
        self.body.pack(fill="both", expand=True)
        binder.register(self._on_theme)

    def _on_theme(self, p: ThemePalette):
        bg = p.surface_alt if self._surface_alt else p.surface
        super().configure(bg=bg, highlightbackground=p.border, highlightcolor=p.border)
        self.inner.configure(bg=bg)
        self.body.configure(bg=bg)
        if self.header:
            self.header.configure(bg=bg)
            self._header_left.configure(bg=bg)
            self.header_right.configure(bg=bg)
            if self.title_label:
                self.title_label.configure(bg=bg, fg=p.text)
            if self.subtitle_label:
                self.subtitle_label.configure(bg=bg, fg=p.text_muted)


class StyledEntry(tk.Frame):
    """Airy modern text entry with focus border highlight and optional password eye toggle."""

    def __init__(self, parent, binder: ThemeBinder, textvariable: tk.StringVar,
                 show: str = "", mono: bool = False, password_toggle: bool = False, font_size: int = 9):
        self.binder = binder
        self._focused = False
        self._hidden = bool(show)
        self._mask = show or "●"
        super().__init__(parent, bd=0, highlightthickness=1)

        self.entry = tk.Entry(
            self,
            textvariable=textvariable,
            show=show,
            font=ui_font(font_size, mono=mono),
            bd=0,
            highlightthickness=0,
            relief="flat",
        )
        self.entry.pack(side="left", fill="x", expand=True, padx=(binder.px(10), binder.px(6)), ipady=binder.px(6))

        self._eye_btn = None
        if password_toggle:
            self._eye_btn = tk.Label(self, bd=0, cursor="hand2", padx=binder.px(8))
            self._eye_btn.pack(side="right", fill="y")
            self._eye_btn.bind("<Button-1>", lambda _e: self._toggle_visibility())

        self.entry.bind("<FocusIn>", lambda _e: self._set_focus(True))
        self.entry.bind("<FocusOut>", lambda _e: self._set_focus(False))
        binder.register(self._on_theme)

    def _toggle_visibility(self):
        self.set_password_hidden(not self._hidden)

    def set_password_hidden(self, hidden):
        self._hidden = hidden
        self.entry.configure(show=self._mask if self._hidden else "")
        self._refresh_eye()

    def _set_focus(self, focused: bool):
        self._focused = focused
        self._on_theme(self.binder.palette)

    def _refresh_eye(self):
        if not self._eye_btn:
            return
        p = self.binder.palette
        icon_name = "eye" if self._hidden else "eye_off"
        img = self.binder.icons.get(icon_name, p.text_muted, 16)
        self._eye_btn.configure(image=img, bg=p.input_bg)
        self._eye_btn._img = img

    def _on_theme(self, p: ThemePalette):
        border = p.input_focus if self._focused else p.input_border
        super().configure(bg=p.input_bg, highlightbackground=border, highlightcolor=p.input_focus)
        self.entry.configure(
            bg=p.input_bg,
            fg=p.text,
            insertbackground=p.text,
            selectbackground=p.accent,
            selectforeground="#FFFFFF",
            disabledbackground=p.surface_alt,
            disabledforeground=p.text_muted,
        )
        self._refresh_eye()


class ModernCheckbutton(tk.Frame):
    """Accessible custom checkbox bound cleanly to a tk.BooleanVar."""

    def __init__(self, parent, binder: ThemeBinder, text: str, variable: tk.BooleanVar,
                 subtitle: str = "", command=None):
        self.binder = binder
        self.variable = variable
        self._command = command
        self._enabled = True
        super().__init__(parent, bd=0, highlightthickness=0, cursor="hand2")

        self.box = tk.Canvas(self, width=binder.px(20), height=binder.px(20), bd=0, highlightthickness=0, cursor="hand2")
        self.box.pack(side="left", anchor="nw", padx=(0, binder.px(10)), pady=(binder.px(1), 0))

        text_col = tk.Frame(self, bd=0, highlightthickness=0, cursor="hand2")
        text_col.pack(side="left", fill="x", expand=True)
        self._text_col = text_col

        self.label = tk.Label(text_col, text=text, font=ui_font(9, "bold"), anchor="w", justify="left", wraplength=binder.px(540), cursor="hand2")
        self.label.pack(anchor="w")
        self.sub = None
        if subtitle:
            self.sub = tk.Label(text_col, text=subtitle, font=ui_font(8), anchor="w", justify="left", wraplength=binder.px(540), cursor="hand2")
            self.sub.pack(anchor="w", pady=(binder.px(2), 0))

        self._box_img = None
        for widget in (self, self.box, text_col, self.label, *( (self.sub,) if self.sub else () )):
            widget.bind("<Button-1>", self._toggle)

        self._trace_id = variable.trace_add("write", lambda *_args: self._redraw_box())
        self.bind("<Destroy>", self._cleanup)
        binder.register(self._on_theme)

    def _cleanup(self, event):
        if event.widget is self:
            try:
                self.variable.trace_remove("write", self._trace_id)
            except Exception:
                pass

    def _toggle(self, _event=None):
        if not self._enabled:
            return
        self.variable.set(not bool(self.variable.get()))
        if self._command:
            self._command()

    def _redraw_box(self):
        if not self.box.winfo_exists():
            return
        p = self.binder.palette
        parent_bg = _parent_hex_bg(self, p.surface)
        self.box.configure(bg=parent_bg)
        s = self.binder.px(20)
        checked = bool(self.variable.get())
        self.box.delete("all")
        if checked:
            self._box_img = rounded_rect_image(s, s, self.binder.px(5), p.accent)
            self.box.create_image(0, 0, anchor="nw", image=self._box_img)
            self.box.create_line(
                s * 0.27, s * 0.52, s * 0.44, s * 0.69, s * 0.74, s * 0.34,
                fill="#FFFFFF", width=max(2, self.binder.px(2)), capstyle="round", joinstyle="round",
            )
        else:
            self._box_img = rounded_rect_image(s, s, self.binder.px(5), p.input_bg, border=p.border_strong, border_width=1)
            self.box.create_image(0, 0, anchor="nw", image=self._box_img)

    def _on_theme(self, p: ThemePalette):
        parent_bg = _parent_hex_bg(self, p.surface)
        super().configure(bg=parent_bg)
        self._text_col.configure(bg=parent_bg)
        self.label.configure(bg=parent_bg, fg=p.text if self._enabled else p.text_muted)
        if self.sub:
            self.sub.configure(bg=parent_bg, fg=p.text_muted)
        self._redraw_box()

    def set_enabled(self, enabled):
        self._enabled = enabled
        self._on_theme(self.binder.palette)


class NavItem(tk.Canvas):
    """Sidebar navigation item with rounded highlight pill and crisp icon."""

    def __init__(self, parent, binder: ThemeBinder, key: str, label: str, icon: str, on_select):
        self.binder = binder
        self.key = key
        self._label = label
        self._icon = icon
        self._on_select = on_select
        self._active = False
        self._hovered = False
        self._bg_img = None
        super().__init__(parent, height=binder.px(40), bd=0, highlightthickness=0, cursor="hand2")
        self.bind("<Enter>", lambda _e: self._set_hover(True))
        self.bind("<Leave>", lambda _e: self._set_hover(False))
        self.bind("<Button-1>", lambda _e: self._on_select(self.key))
        self.bind("<Configure>", lambda _e: self._redraw())
        binder.register(lambda _p: self._redraw())

    def set_active(self, active: bool):
        if self._active != active:
            self._active = active
            self._redraw()

    def _set_hover(self, hovered: bool):
        self._hovered = hovered
        self._redraw()

    def _redraw(self):
        if not self.winfo_exists():
            return
        p = self.binder.palette
        super().configure(bg=p.sidebar_bg)
        w = max(self.winfo_width(), self.binder.px(180))
        h = self.binder.px(40)
        self.delete("all")
        if self._active:
            bg = p.nav_active_bg
            fg = p.nav_active_fg
            self._bg_img = rounded_rect_image(w, h, self.binder.px(9), bg)
            self.create_image(0, 0, anchor="nw", image=self._bg_img)
            # Active accent indicator bar
            bar_w = self.binder.px(3)
            self.create_rectangle(self.binder.px(4), self.binder.px(10), self.binder.px(4) + bar_w, h - self.binder.px(10),
                                  fill=p.accent, outline="")
        elif self._hovered:
            fg = p.text
            self._bg_img = rounded_rect_image(w, h, self.binder.px(9), p.surface_hover)
            self.create_image(0, 0, anchor="nw", image=self._bg_img)
        else:
            fg = p.text_secondary

        icon_img = self.binder.icons.get(self._icon, fg, 17)
        self.create_image(self.binder.px(22), h // 2, image=icon_img)
        weight = "bold" if self._active else "normal"
        self.create_text(self.binder.px(40), h // 2, anchor="w", text=self._label, fill=fg, font=ui_font(9, weight))


class ScrollableFrame(tk.Frame):
    """Smoothly scrollable content container tracking viewport width."""

    def __init__(self, parent, binder: ThemeBinder):
        self.binder = binder
        super().__init__(parent, bd=0, highlightthickness=0)
        self.canvas = tk.Canvas(self, bd=0, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.content = tk.Frame(self.canvas, bd=0, highlightthickness=0)

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self._win_id = self.canvas.create_window((0, 0), window=self.content, anchor="nw")
        self.content.bind("<Configure>", self._on_content_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        binder.register(self._on_theme)

    def _on_content_configure(self, _event=None):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        self.canvas.itemconfigure(self._win_id, width=event.width)

    def scroll_by(self, delta: int):
        bbox = self.canvas.bbox("all")
        if not bbox:
            return
        if bbox[3] - bbox[1] <= self.canvas.winfo_height():
            return
        self.canvas.yview_scroll(int(-delta / 120), "units")

    def scroll_top(self):
        self.canvas.yview_moveto(0.0)

    def scroll_to(self, section):
        self.update_idletasks()
        self._on_content_configure()
        height = self.content.winfo_height()
        if height > 1:
            self.canvas.yview_moveto(section.winfo_y() / height)

    def _on_theme(self, p: ThemePalette):
        super().configure(bg=p.bg)
        self.canvas.configure(bg=p.bg)
        self.content.configure(bg=p.bg)
